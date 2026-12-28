//! Unix local UDS client helpers for `solen chat` and online `solen backup`.

use std::io::{BufRead, Write};
use std::path::Path;
use std::time::Duration;

use solen_channels::local_ipc::{LocalIpcClientError, send_local_ipc_request};
use solen_core::config::SolenConfig;
use solen_core::ports::{
    LOCAL_IPC_TURN_TIMEOUT_MS, LocalIpcBackupRequest, LocalIpcChatCode, LocalIpcChatRequest,
    LocalIpcRequest, LocalIpcResponse, local_conversation_key_for_session, local_ipc_socket_path,
};

use crate::CliError;

/// Runs online `solen chat` over the daemon's protected UDS socket.
pub(crate) async fn run_chat_uds(
    loaded: &SolenConfig,
    session: &str,
    model_alias: Option<String>,
    single_message: Option<String>,
    input: &mut impl BufRead,
    out: &mut impl Write,
) -> Result<(), CliError> {
    let conversation_key = local_conversation_key_for_session(session)
        .map_err(|err| CliError::InvalidInput(err.to_string()))?;
    let socket_path = local_ipc_socket_path(&loaded.storage.data_dir);
    if let Some(message) = single_message {
        let trimmed = message.trim();
        if trimmed.is_empty() {
            return Err(CliError::InvalidInput(
                "chat message must not be empty".to_owned(),
            ));
        }
        let result = send_uds_chat_turn(
            &socket_path,
            conversation_key.as_str(),
            trimmed,
            model_alias,
        )
        .await;
        return crate::render_chat_turn(result, out);
    }
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = input.read_line(&mut line)?;
        if bytes == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "/exit" | "/quit") {
            break;
        }
        let result = send_uds_chat_turn(
            &socket_path,
            conversation_key.as_str(),
            trimmed,
            model_alias.clone(),
        )
        .await;
        crate::render_interactive_turn(result, out)?;
    }
    Ok(())
}

async fn send_uds_chat_turn(
    socket_path: &Path,
    conversation_key: &str,
    text: &str,
    model_alias: Option<String>,
) -> Result<String, CliError> {
    let request = LocalIpcRequest::Chat(LocalIpcChatRequest {
        conversation_key: conversation_key.to_owned(),
        text: text.to_owned(),
        model_alias,
        request_id: None,
    });
    let timeout = Duration::from_millis(LOCAL_IPC_TURN_TIMEOUT_MS.saturating_add(5_000));
    let response = send_local_ipc_request(socket_path, &request, timeout)
        .await
        .map_err(|err| CliError::LocalIpc(describe_local_ipc_error(&err, socket_path)))?;
    chat_reply(response)
}

fn chat_reply(response: LocalIpcResponse) -> Result<String, CliError> {
    match response {
        LocalIpcResponse::Chat(chat)
            if chat.code == LocalIpcChatCode::Replied && chat.error_code.is_none() =>
        {
            Ok(chat.reply.unwrap_or_default())
        }
        LocalIpcResponse::Chat(chat) => {
            let mut reason = chat.code.as_str().to_owned();
            if let Some(
                code @ ("delivery_incomplete"
                | "safe_error_delivered"
                | "mailbox_full"
                | "session_queue_full"
                | "queue_full"
                | "turn_timeout"
                | "policy_denied"
                | "internal_error"
                | "permanent"
                | "transient"
                | "internal"),
            ) = chat.error_code.as_deref()
            {
                reason.push_str(" (");
                reason.push_str(code);
                reason.push(')');
                if code == "delivery_incomplete"
                    && let Some(status @ ("uncertain" | "partial_delivered")) =
                        chat.detail.as_deref()
                {
                    reason.push(' ');
                    reason.push_str(status);
                }
            }
            Err(CliError::ChatTurn(reason))
        }
        LocalIpcResponse::Error(err) => Err(CliError::ChatTurn(match err.code.as_str() {
            "unknown_model_alias" | "context_budget_exceeded" => err.code,
            code if solen_core::error::ChatFailure::from_code(code).is_some() => err.code,
            _ => "invalid_request".into(),
        })),
        LocalIpcResponse::Backup(_) | LocalIpcResponse::Doctor(_) => Err(CliError::LocalIpc(
            "unexpected response command for chat request".to_owned(),
        )),
    }
}

fn describe_local_ipc_error(err: &LocalIpcClientError, socket_path: &Path) -> String {
    if err.is_unavailable() {
        format!(
            "solend is not running at {} ({err}); start solend or pass --standalone for offline zero-tool chat",
            socket_path.display()
        )
    } else {
        err.to_string()
    }
}

/// Delegates one hot backup to a running daemon when its UDS socket is connectable.
pub(crate) async fn try_online_backup(
    loaded: &SolenConfig,
    output: &Path,
) -> Option<Result<String, CliError>> {
    let socket_path = local_ipc_socket_path(&loaded.storage.data_dir);
    if !socket_path.exists() {
        return None;
    }
    let target_path = match absolute_backup_target(output) {
        Ok(target) => target,
        Err(err) => return Some(Err(err)),
    };
    let backup = LocalIpcBackupRequest {
        target_path: target_path.clone(),
    };
    if let Err(err) = backup.validate() {
        return Some(Err(CliError::InvalidInput(format!(
            "invalid backup target: {}",
            err.code()
        ))));
    }
    let request = LocalIpcRequest::Backup(backup);
    match send_local_ipc_request(&socket_path, &request, Duration::from_mins(2)).await {
        Ok(LocalIpcResponse::Backup(response)) => Some(Ok(response.target_path)),
        Ok(LocalIpcResponse::Error(err)) => Some(Err(CliError::LocalIpc(format!(
            "online backup failed: {} ({})",
            err.code, err.detail
        )))),
        Ok(LocalIpcResponse::Chat(_) | LocalIpcResponse::Doctor(_)) => Some(Err(
            CliError::LocalIpc("unexpected local IPC response for backup request".to_owned()),
        )),
        Err(err) if err.is_unavailable() => None,
        Err(err) => Some(Err(CliError::LocalIpc(format!(
            "online backup failed: {err}"
        )))),
    }
}

fn absolute_backup_target(output: &Path) -> Result<String, CliError> {
    let absolute = if output.is_absolute() {
        output.to_path_buf()
    } else {
        std::env::current_dir()?.join(output)
    };
    absolute
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| CliError::InvalidInput("backup target path must be valid UTF-8".to_owned()))
}
