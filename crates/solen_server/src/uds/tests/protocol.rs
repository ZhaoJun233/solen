//! UDS protocol dispatch, isolation, backpressure, timeout, cancellation, backup, and doctor tests.

use std::sync::Arc;
use std::time::{Duration, Instant};

use solen_channels::local_ipc::{
    FrameReadOutcome, decode_response_body, encode_request_frame, read_bounded_frame,
};
use solen_core::ports::{
    LocalIpcBackupRequest, LocalIpcChatCode, LocalIpcChatRequest, LocalIpcRequest,
    LocalIpcResponse, OnlineDoctorProbeRequest, OnlineDoctorStatus,
};
use tokio::io::AsyncWriteExt as _;
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::super::chat::handle_chat;
use super::super::{LocalIpcLimits, MAX_QUEUED_PER_SESSION};
use super::support::{
    ManagedServer, MockMode, MockState, chat_request, ipc_request, raw_request, spawn_mock_llm,
    start_server,
};

fn expect_chat(response: LocalIpcResponse) -> solen_core::ports::LocalIpcChatResponse {
    match response {
        LocalIpcResponse::Chat(chat) => chat,
        other @ (LocalIpcResponse::Backup(_)
        | LocalIpcResponse::Doctor(_)
        | LocalIpcResponse::Error(_)) => {
            panic!("expected chat response, got {other:?}")
        }
    }
}

fn expect_error_code(response: LocalIpcResponse) -> String {
    match response {
        LocalIpcResponse::Error(err) => err.code,
        other @ (LocalIpcResponse::Chat(_)
        | LocalIpcResponse::Backup(_)
        | LocalIpcResponse::Doctor(_)) => {
            panic!("expected error response, got {other:?}")
        }
    }
}

fn direct_chat_request(conversation_key: &str, text: &str) -> LocalIpcChatRequest {
    LocalIpcChatRequest {
        conversation_key: conversation_key.to_owned(),
        text: text.to_owned(),
        model_alias: None,
        request_id: None,
    }
}

async fn wait_active_zero(state: &Arc<MockState>) {
    let started = tokio::time::Instant::now();
    while state.active() != 0 {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "mock handler was not cancelled; active={}",
            state.active()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_gate_counts(state: &Arc<super::super::LocalIpcState>, expected: (usize, usize)) {
    let started = tokio::time::Instant::now();
    while state.gate.counts() != expected {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "gate counts {:?} did not reach {expected:?}",
            state.gate.counts()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn stop_with_mock(server: ManagedServer, mock: tokio::task::JoinHandle<()>) {
    server.stop().await;
    mock.abort();
}

#[tokio::test]
async fn stale_model_is_rejected_unless_a_valid_turn_alias_takes_precedence() {
    use solen_core::{
        channel::ConversationKey,
        policy::PrincipalRole,
        ports::{ConversationPatch, ConversationRepo, FieldPatch},
    };
    let (addr, handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("temp");
    let server = start_server(&tmp, addr).await;
    let scope = "local:stale";
    server.allow_session(scope, PrincipalRole::Owner).await;
    let request = chat_request(scope, "hello");
    assert_eq!(
        expect_chat(ipc_request(&server.socket, &request).await).code,
        LocalIpcChatCode::Replied
    );
    server
        .storage
        .patch_conversation(
            &ConversationKey::parse(scope).expect("key"),
            &ConversationPatch {
                model_override: FieldPatch::Set("retired".into()),
                ..Default::default()
            },
        )
        .await
        .expect("seed")
        .expect("conversation");
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &request).await),
        "unknown_model_alias"
    );
    assert_eq!(mock.request_count(), 1);
    let valid = LocalIpcRequest::Chat(LocalIpcChatRequest {
        model_alias: Some("default".into()),
        ..direct_chat_request(scope, "override")
    });
    assert_eq!(
        expect_chat(ipc_request(&server.socket, &valid).await).code,
        LocalIpcChatCode::Replied
    );
    assert_eq!(mock.request_count(), 2);
    stop_with_mock(server, handle).await;
}

#[tokio::test]
async fn hyphenated_session_and_request_ids_do_not_collide() {
    use solen_core::policy::PrincipalRole;
    let explicit = |scope, id: &str| {
        LocalIpcRequest::Chat(LocalIpcChatRequest {
            request_id: Some(id.to_owned()),
            ..direct_chat_request(scope, "explicit")
        })
    };
    let a = explicit("local:task", "a-10001");
    let b = explicit("local:task-a", "10001");
    for (first, second, concurrent, restart) in [
        (&a, &b, false, false),
        (&b, &a, false, false),
        (&a, &b, true, false),
        (&a, &b, false, true),
        (&b, &a, false, true),
    ] {
        let (addr, handle, mock) = spawn_mock_llm(MockMode::Echo {
            delay: Duration::ZERO,
        })
        .await;
        let tmp = tempfile::tempdir().expect("temp");
        let mut server = start_server(&tmp, addr).await;
        for scope in ["local:task", "local:task-a"] {
            server.allow_session(scope, PrincipalRole::Owner).await;
        }
        let (left, right) = if concurrent {
            tokio::join!(
                ipc_request(&server.socket, first),
                ipc_request(&server.socket, second)
            )
        } else {
            let left = ipc_request(&server.socket, first).await;
            if restart {
                server.stop().await;
                server = start_server(&tmp, addr).await;
            }
            (left, ipc_request(&server.socket, second).await)
        };
        for response in [left, right] {
            assert_eq!(expect_chat(response).code, LocalIpcChatCode::Replied);
        }
        for retry in [first, second] {
            assert_eq!(
                expect_chat(ipc_request(&server.socket, retry).await).code,
                LocalIpcChatCode::Duplicate
            );
        }
        assert_eq!(mock.request_count(), 2);
        stop_with_mock(server, handle).await;
    }
}

#[tokio::test]
async fn legacy_local_collision_expires_without_refreshing_or_seeding_v2() {
    use solen_core::channel::ChannelKind;
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::{DedupRepo, DedupStatus};

    let (addr, handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("temp");
    let server = start_server(&tmp, addr).await;
    assert_eq!(
        server
            .storage
            .record_if_new(ChannelKind::Local, "local-uds-local:task-a-10001", 1)
            .await
            .expect("seed legacy event"),
        DedupStatus::Fresh
    );
    let mut requests = Vec::new();
    for (scope, id) in [("local:task", "a-10001"), ("local:task-a", "10001")] {
        server.allow_session(scope, PrincipalRole::Owner).await;
        let request = LocalIpcRequest::Chat(LocalIpcChatRequest {
            request_id: Some(id.to_owned()),
            ..direct_chat_request(scope, "explicit")
        });
        assert_eq!(
            expect_chat(ipc_request(&server.socket, &request).await).code,
            LocalIpcChatCode::Duplicate
        );
        requests.push(request);
    }
    assert_eq!(mock.request_count(), 0);
    assert_eq!(server.storage.prune_before(2).await.expect("prune"), 1);
    for expected in [LocalIpcChatCode::Replied, LocalIpcChatCode::Duplicate] {
        for request in &requests {
            assert_eq!(
                expect_chat(ipc_request(&server.socket, request).await).code,
                expected
            );
        }
    }
    assert_eq!(mock.request_count(), 2);
    stop_with_mock(server, handle).await;
}

#[tokio::test]
async fn rebuilt_listener_separates_anonymous_events_and_preserves_explicit_history() {
    use solen_core::policy::PrincipalRole;
    use solen_core::ports::DedupRepo;
    let (addr, handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("temp");
    let first = start_server(&tmp, addr).await;
    let scope = "local:restart";
    first.allow_session(scope, PrincipalRole::Owner).await;
    let anonymous = chat_request(scope, "same input");
    let explicit = |key| {
        LocalIpcRequest::Chat(LocalIpcChatRequest {
            request_id: Some("stable-1".into()),
            ..direct_chat_request(key, "explicit")
        })
    };
    for _ in 0..2 {
        assert_eq!(
            expect_chat(ipc_request(&first.socket, &anonymous).await).code,
            LocalIpcChatCode::Replied
        );
    }
    assert_eq!(
        expect_chat(ipc_request(&first.socket, &explicit(scope)).await).code,
        LocalIpcChatCode::Replied
    );
    first.stop().await;
    let second = start_server(&tmp, addr).await;
    for _ in 0..3 {
        assert_eq!(
            expect_chat(ipc_request(&second.socket, &anonymous).await).code,
            LocalIpcChatCode::Replied
        );
    }
    assert_eq!(
        expect_chat(ipc_request(&second.socket, &explicit(scope)).await).code,
        LocalIpcChatCode::Duplicate
    );
    assert_eq!(mock.request_count(), 6);
    assert_eq!(
        expect_chat(ipc_request(&second.socket, &explicit(scope)).await).code,
        LocalIpcChatCode::Duplicate
    );
    assert_eq!(mock.request_count(), 6);
    assert_eq!(
        expect_chat(ipc_request(&second.socket, &anonymous).await).code,
        LocalIpcChatCode::Replied
    );
    second
        .allow_session("local:other", PrincipalRole::Owner)
        .await;
    assert_eq!(
        expect_chat(ipc_request(&second.socket, &explicit("local:other")).await).code,
        LocalIpcChatCode::Replied
    );
    assert_eq!(mock.request_count(), 8);
    assert!(second.storage.prune_before(i64::MAX).await.expect("prune") >= 8);
    // Only fresh admissions populate this listener's in-memory cache.
    assert_eq!(
        expect_chat(ipc_request(&second.socket, &explicit("local:other")).await).code,
        LocalIpcChatCode::Duplicate
    );
    assert_eq!(mock.request_count(), 8);
    second.stop().await;
    // The persistent record was pruned above. Restart to drop the in-memory guard too.
    let third = start_server(&tmp, addr).await;
    assert_eq!(
        expect_chat(ipc_request(&third.socket, &explicit(scope)).await).code,
        LocalIpcChatCode::Replied
    );
    assert_eq!(mock.request_count(), 9);
    stop_with_mock(third, handle).await;
}

#[tokio::test]
async fn invalid_frames_and_chat_validation_fail_closed_without_llm_calls() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:cli", solen_core::policy::PrincipalRole::Owner)
        .await;

    let privileged =
        br#"{"command":"chat","conversation_key":"local:cli","text":"hi","role":"owner"}"#;
    assert_eq!(
        expect_error_code(raw_request(&server.socket, privileged).await),
        "invalid_request"
    );
    assert_eq!(
        expect_error_code(raw_request(&server.socket, br#"{"command":"unknown"}"#).await),
        "invalid_request"
    );
    assert_eq!(
        expect_error_code(raw_request(&server.socket, b"{not-json").await),
        "invalid_request"
    );
    let mut oversized = vec![b'x'; 70_000];
    oversized.push(b'\n');
    assert_eq!(
        expect_error_code(raw_request(&server.socket, &oversized).await),
        "request_too_large"
    );

    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &chat_request("group:10001", "hi")).await),
        "invalid_conversation_key"
    );
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &chat_request("local:cli", "   ")).await),
        "empty_message"
    );
    let unknown_alias = LocalIpcRequest::Chat(LocalIpcChatRequest {
        conversation_key: "local:cli".to_owned(),
        text: "hi".to_owned(),
        model_alias: Some("missing-alias".to_owned()),
        request_id: None,
    });
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &unknown_alias).await),
        "unknown_model_alias"
    );

    let denied =
        expect_chat(ipc_request(&server.socket, &chat_request("local:not-allowed", "hi")).await);
    assert_eq!(denied.code, LocalIpcChatCode::PolicyDenied);
    assert_eq!(denied.error_code.as_deref(), Some("unauthorized_scope"));

    server
        .allow_session("*", solen_core::policy::PrincipalRole::Owner)
        .await;
    let wildcard =
        expect_chat(ipc_request(&server.socket, &chat_request("local:global-only", "hi")).await);
    assert_eq!(wildcard.code, LocalIpcChatCode::PolicyDenied);
    assert_eq!(
        mock.request_count(),
        0,
        "rejected requests must not reach the LLM"
    );

    let replied =
        expect_chat(ipc_request(&server.socket, &chat_request("local:cli", "ping")).await);
    assert_eq!(replied.code, LocalIpcChatCode::Replied);
    assert_eq!(replied.reply.as_deref(), Some("echo:ping"));
    assert!(!replied.trace_id.is_empty());
    assert_eq!(mock.request_count(), 1);
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn concurrent_sessions_do_not_crosstalk_and_same_session_is_serialized() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::from_millis(150),
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:session-a", solen_core::policy::PrincipalRole::Owner)
        .await;
    server
        .allow_session("local:session-b", solen_core::policy::PrincipalRole::Owner)
        .await;
    let request_alpha = chat_request("local:session-a", "alpha");
    let request_beta = chat_request("local:session-b", "beta");
    let (outcome_alpha, outcome_beta) = tokio::join!(
        ipc_request(&server.socket, &request_alpha),
        ipc_request(&server.socket, &request_beta)
    );
    let chat_a = expect_chat(outcome_alpha);
    let chat_b = expect_chat(outcome_beta);
    assert_eq!(chat_a.code, LocalIpcChatCode::Replied);
    assert_eq!(chat_a.reply.as_deref(), Some("echo:alpha"));
    assert_eq!(chat_b.code, LocalIpcChatCode::Replied);
    assert_eq!(chat_b.reply.as_deref(), Some("echo:beta"));
    assert!(
        mock.max_active() >= 2,
        "distinct sessions must be able to run concurrently; peak={}",
        mock.max_active()
    );
    let mut texts = mock.user_texts();
    texts.sort();
    assert_eq!(texts, vec!["alpha".to_owned(), "beta".to_owned()]);
    stop_with_mock(server, mock_handle).await;

    let (addr2, mock_handle2, mock2) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::from_millis(150),
    })
    .await;
    let tmp2 = tempfile::tempdir().expect("tempdir2");
    let server2 = start_server(&tmp2, addr2).await;
    server2
        .allow_session("local:serial", solen_core::policy::PrincipalRole::Owner)
        .await;
    let first_request = chat_request("local:serial", "one");
    let second_request = chat_request("local:serial", "two");
    let (first_outcome, second_outcome) = tokio::join!(
        ipc_request(&server2.socket, &first_request),
        ipc_request(&server2.socket, &second_request)
    );
    let chat_one = expect_chat(first_outcome);
    let chat_two = expect_chat(second_outcome);
    assert_eq!(chat_one.reply.as_deref(), Some("echo:one"));
    assert_eq!(chat_two.reply.as_deref(), Some("echo:two"));
    assert_eq!(
        mock2.max_active(),
        1,
        "same-session turns must be serialized"
    );
    stop_with_mock(server2, mock_handle2).await;
}

#[tokio::test]
async fn turn_timeout_cancels_engine_and_returns_timeout_code() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Slow).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:slow", solen_core::policy::PrincipalRole::Owner)
        .await;
    let state = server.direct_state(LocalIpcLimits {
        max_concurrent_turns: 4,
        max_queued_requests: 4,
        turn_timeout_ms: 150,
        ..LocalIpcLimits::default()
    });
    let started = Instant::now();
    let response = handle_chat(
        &state,
        direct_chat_request("local:slow", "slow prompt"),
        CancellationToken::new(),
        "trace-timeout".to_owned(),
    )
    .await;
    let elapsed = started.elapsed();
    let chat = expect_chat(response);
    assert_eq!(chat.code, LocalIpcChatCode::Timeout);
    assert!(elapsed < Duration::from_secs(2), "timeout took {elapsed:?}");
    wait_active_zero(&mock).await;
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn client_cancellation_propagates_to_engine_turn() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Slow).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:cancel", solen_core::policy::PrincipalRole::Owner)
        .await;
    let state = server.direct_state(LocalIpcLimits {
        max_concurrent_turns: 4,
        max_queued_requests: 4,
        turn_timeout_ms: 5_000,
        ..LocalIpcLimits::default()
    });
    let task_state = Arc::clone(&state);
    let token = CancellationToken::new();
    let task_token = token.clone();
    let task = tokio::spawn(async move {
        handle_chat(
            &task_state,
            direct_chat_request("local:cancel", "cancel prompt"),
            task_token,
            "trace-cancel".to_owned(),
        )
        .await
    });
    mock.wait_started().await;
    token.cancel();
    let response = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("cancel response timeout")
        .expect("cancel task join");
    let chat = expect_chat(response);
    assert_eq!(chat.code, LocalIpcChatCode::Cancelled);
    wait_active_zero(&mock).await;
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn backpressure_rejects_when_concurrency_and_queue_are_full() {
    let release = Arc::new(Notify::new());
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Block {
        release: Arc::clone(&release),
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:bp", solen_core::policy::PrincipalRole::Owner)
        .await;
    server
        .allow_session("local:bp-queued", solen_core::policy::PrincipalRole::Owner)
        .await;
    server
        .allow_session(
            "local:bp-overflow",
            solen_core::policy::PrincipalRole::Owner,
        )
        .await;
    let state = server.direct_state(LocalIpcLimits {
        max_concurrent_turns: 1,
        max_queued_requests: 1,
        turn_timeout_ms: 5_000,
        ..LocalIpcLimits::default()
    });
    let token_one = CancellationToken::new();
    let state_one = Arc::clone(&state);
    let token_one_task = token_one.clone();
    let turn_one = tokio::spawn(async move {
        handle_chat(
            &state_one,
            direct_chat_request("local:bp", "blocker"),
            token_one_task,
            "trace-one".to_owned(),
        )
        .await
    });
    mock.wait_started().await;
    let token_two = CancellationToken::new();
    let state_two = Arc::clone(&state);
    let token_two_task = token_two.clone();
    let turn_two = tokio::spawn(async move {
        handle_chat(
            &state_two,
            direct_chat_request("local:bp-queued", "queued"),
            token_two_task,
            "trace-two".to_owned(),
        )
        .await
    });
    wait_gate_counts(&state, (1, 1)).await;
    let overflow = handle_chat(
        &state,
        direct_chat_request("local:bp-overflow", "overflow"),
        CancellationToken::new(),
        "trace-three".to_owned(),
    )
    .await;
    let overflow_chat = expect_chat(overflow);
    assert_eq!(overflow_chat.code, LocalIpcChatCode::Backpressure);
    assert_eq!(overflow_chat.error_code.as_deref(), Some("queue_full"));

    token_one.cancel();
    token_two.cancel();
    let chat_one = expect_chat(
        tokio::time::timeout(Duration::from_secs(3), turn_one)
            .await
            .expect("turn one timeout")
            .expect("turn one join"),
    );
    let chat_two = expect_chat(
        tokio::time::timeout(Duration::from_secs(3), turn_two)
            .await
            .expect("turn two timeout")
            .expect("turn two join"),
    );
    assert_eq!(chat_one.code, LocalIpcChatCode::Cancelled);
    assert_eq!(chat_two.code, LocalIpcChatCode::Cancelled);
    release.notify_waiters();
    wait_gate_counts(&state, (0, 0)).await;
    stop_with_mock(server, mock_handle).await;
}

async fn check_backup_parent_permissions(
    socket: &std::path::Path,
    backups: &std::path::Path,
    request: &LocalIpcRequest,
) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(backups, std::fs::Permissions::from_mode(0o777)).expect("shared");
    let rejected = ipc_request(socket, request).await;
    assert_eq!(expect_error_code(rejected), "invalid_backup_target");
    assert_eq!(std::fs::read_dir(backups).expect("inspect").count(), 0);
    std::fs::set_permissions(backups, std::fs::Permissions::from_mode(0o700)).expect("private");
}

#[tokio::test]
async fn backup_and_doctor_over_uds_commit_verified_artifacts_without_billed_llm_calls() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    let backups = tmp.path().join("backups");
    std::fs::create_dir_all(&backups).expect("backup dir");

    let target = backups.join("hot.db");
    let target_path = target.to_string_lossy().into_owned();
    let request = LocalIpcRequest::Backup(LocalIpcBackupRequest {
        target_path: target_path.clone(),
    });
    check_backup_parent_permissions(&server.socket, &backups, &request).await;
    let receipt = match ipc_request(&server.socket, &request).await {
        LocalIpcResponse::Backup(receipt) => receipt,
        other @ (LocalIpcResponse::Chat(_)
        | LocalIpcResponse::Doctor(_)
        | LocalIpcResponse::Error(_)) => panic!("expected backup receipt, got {other:?}"),
    };
    assert_eq!(receipt.target_path, target_path);
    assert!(receipt.integrity_verified);
    assert!(receipt.size_bytes > 0);
    let meta = std::fs::metadata(&target).expect("backup artifact meta");
    assert_eq!(meta.len(), receipt.size_bytes);

    let again = ipc_request(&server.socket, &request).await;
    assert_eq!(expect_error_code(again), "backup_target_exists");

    let relative = LocalIpcRequest::Backup(LocalIpcBackupRequest {
        target_path: "relative.db".to_owned(),
    });
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &relative).await),
        "invalid_backup_target_path"
    );

    let inside = server.data_dir.join("inside-backup.db");
    let inside_request = LocalIpcRequest::Backup(LocalIpcBackupRequest {
        target_path: inside.to_string_lossy().into_owned(),
    });
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &inside_request).await),
        "backup_target_in_data_dir"
    );

    let link_target = backups.join("link.db");
    std::os::unix::fs::symlink(backups.join("missing-source.db"), &link_target)
        .expect("backup symlink");
    let link_request = LocalIpcRequest::Backup(LocalIpcBackupRequest {
        target_path: link_target.to_string_lossy().into_owned(),
    });
    assert_eq!(
        expect_error_code(ipc_request(&server.socket, &link_request).await),
        "backup_target_symlink"
    );

    let before = mock.request_count();
    let doctor = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::all());
    let report = match ipc_request(&server.socket, &doctor).await {
        LocalIpcResponse::Doctor(report) => report,
        other @ (LocalIpcResponse::Chat(_)
        | LocalIpcResponse::Backup(_)
        | LocalIpcResponse::Error(_)) => panic!("expected doctor report, got {other:?}"),
    };
    assert_eq!(mock.request_count(), before);
    assert_eq!(
        mock.request_count(),
        0,
        "online doctor must not bill LLM calls"
    );
    assert_eq!(report.checks.len(), 3);
    let storage_check = report.checks.first().expect("storage check");
    assert_eq!(storage_check.name, "storage");
    assert_eq!(storage_check.status, OnlineDoctorStatus::Pass);
    let mcp_check = report.checks.get(1).expect("mcp check");
    assert_eq!(
        (mcp_check.name.as_str(), mcp_check.status),
        ("mcp", OnlineDoctorStatus::Pass)
    );
    let model_check = report.checks.get(2).expect("model check");
    assert_eq!(
        (model_check.name.as_str(), model_check.status),
        ("model_probe", OnlineDoctorStatus::Pass)
    );

    let disabled = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::none());
    let disabled_report = match ipc_request(&server.socket, &disabled).await {
        LocalIpcResponse::Doctor(report) => report,
        other @ (LocalIpcResponse::Chat(_)
        | LocalIpcResponse::Backup(_)
        | LocalIpcResponse::Error(_)) => {
            panic!("expected disabled doctor report, got {other:?}")
        }
    };
    assert_eq!(
        disabled_report.checks.get(1).map(|check| check.status),
        Some(OnlineDoctorStatus::Skipped)
    );
    assert_eq!(
        disabled_report.checks.get(2).map(|check| check.status),
        Some(OnlineDoctorStatus::Skipped)
    );
    assert_eq!(mock.request_count(), 0);
    stop_with_mock(server, mock_handle).await;
}

async fn wait_mock_requests(mock: &Arc<MockState>, expected: usize) {
    let started = tokio::time::Instant::now();
    while mock.request_count() < expected {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "mock request count {} did not reach {expected}",
            mock.request_count()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn wait_session_queue_available(
    state: &Arc<super::super::LocalIpcState>,
    key: &str,
    expected: usize,
) {
    let started = tokio::time::Instant::now();
    while state.session_queue_available(key) != Some(expected) {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "session queue permits {:?} did not reach {expected}",
            state.session_queue_available(key)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn slow_session_queue_does_not_block_independent_session_slots() {
    let release = Arc::new(Notify::new());
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::BlockMatching {
        block_prefix: "slow:".to_owned(),
        release: Arc::clone(&release),
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:slow", solen_core::policy::PrincipalRole::Owner)
        .await;
    server
        .allow_session("local:fast", solen_core::policy::PrincipalRole::Owner)
        .await;
    let state = server.direct_state(LocalIpcLimits {
        max_concurrent_turns: 2,
        max_queued_requests: 4,
        turn_timeout_ms: 5_000,
        ..LocalIpcLimits::default()
    });
    let mut slow_tokens = Vec::new();
    let mut slow_tasks = Vec::new();
    for index in 0..4 {
        let token = CancellationToken::new();
        let task_state = Arc::clone(&state);
        let task_token = token.clone();
        slow_tokens.push(token);
        slow_tasks.push(tokio::spawn(async move {
            handle_chat(
                &task_state,
                direct_chat_request("local:slow", &format!("slow:{index}")),
                task_token,
                format!("trace-slow-{index}"),
            )
            .await
        }));
    }
    // First slow turn is active; the other three wait on the session lock without gate permits.
    wait_session_queue_available(
        &state,
        "local:slow",
        MAX_QUEUED_PER_SESSION.saturating_add(1).saturating_sub(4),
    )
    .await;
    wait_gate_counts(&state, (1, 0)).await;
    wait_mock_requests(&mock, 1).await;
    assert_eq!(mock.request_count(), 1);

    let fast = tokio::time::timeout(
        Duration::from_secs(2),
        handle_chat(
            &state,
            direct_chat_request("local:fast", "fast-now"),
            CancellationToken::new(),
            "trace-fast".to_owned(),
        ),
    )
    .await
    .expect("independent session must not be head-of-line blocked");
    let fast_chat = expect_chat(fast);
    assert_eq!(fast_chat.code, LocalIpcChatCode::Replied);
    assert_eq!(fast_chat.reply.as_deref(), Some("echo:fast-now"));
    assert!(
        mock.max_active() >= 2,
        "fast session must share the 2-slot gate with the blocked slow turn; peak={}",
        mock.max_active()
    );

    for token in &slow_tokens {
        token.cancel();
    }
    release.notify_waiters();
    for task in slow_tasks {
        let response = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("slow task timeout")
            .expect("slow task join");
        let chat = expect_chat(response);
        assert!(
            matches!(
                chat.code,
                LocalIpcChatCode::Cancelled | LocalIpcChatCode::Replied
            ),
            "unexpected slow turn code {:?}",
            chat.code
        );
    }
    wait_gate_counts(&state, (0, 0)).await;
    assert_eq!(
        state.session_queue_available("local:slow"),
        Some(MAX_QUEUED_PER_SESSION.saturating_add(1))
    );
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn per_session_queue_depth_is_bounded() {
    let (addr, mock_handle, _mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    let state = server.direct_state(LocalIpcLimits::default());
    let slot = state.session_slot("local:bounded").expect("session slot");
    let mut held = Vec::new();
    for _ in 0..MAX_QUEUED_PER_SESSION.saturating_add(1) {
        held.push(
            Arc::clone(&slot.queue)
                .try_acquire_owned()
                .expect("bounded session permit"),
        );
    }
    assert!(
        Arc::clone(&slot.queue).try_acquire_owned().is_err(),
        "session queue overflow must be rejected"
    );
    drop(held);
    drop(slot);
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn half_closed_newline_frame_still_receives_response() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::from_millis(150),
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:half", solen_core::policy::PrincipalRole::Owner)
        .await;
    let request = chat_request("local:half", "half-close");
    let frame = encode_request_frame(&request).expect("encode request");
    let mut stream = UnixStream::connect(&server.socket)
        .await
        .expect("connect half-close client");
    stream.write_all(&frame).await.expect("write request frame");
    stream.shutdown().await.expect("half-close write half");
    let outcome = tokio::time::timeout(
        Duration::from_secs(3),
        read_bounded_frame(&mut stream, 262_144),
    )
    .await
    .expect("half-closed client response timeout")
    .expect("read response frame");
    let FrameReadOutcome::Frame { body, .. } = outcome else {
        panic!("expected response frame");
    };
    let response = decode_response_body(&body).expect("decode response");
    let chat = expect_chat(response);
    assert_eq!(chat.code, LocalIpcChatCode::Replied);
    assert_eq!(chat.reply.as_deref(), Some("echo:half-close"));
    assert_eq!(mock.request_count(), 1);
    stop_with_mock(server, mock_handle).await;
}

#[tokio::test]
async fn full_peer_close_cancels_active_turn_for_newline_eof_and_half_closed_frames() {
    let (addr, mock_handle, mock) = spawn_mock_llm(MockMode::Slow).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    server
        .allow_session("local:drop", solen_core::policy::PrincipalRole::Owner)
        .await;
    let request = chat_request("local:drop", "cancel-me");
    let frame = encode_request_frame(&request).expect("encode request");
    let body_without_newline = frame.strip_suffix(b"\n").expect("newline-terminated frame");
    for mode in ["newline", "eof", "newline-half-close"] {
        let mut stream = UnixStream::connect(&server.socket)
            .await
            .expect("connect disconnect client");
        match mode {
            "newline" => {
                stream.write_all(&frame).await.expect("write newline frame");
            }
            "eof" => {
                stream
                    .write_all(body_without_newline)
                    .await
                    .expect("write eof frame");
                stream.shutdown().await.expect("half-close eof frame");
            }
            _ => {
                stream.write_all(&frame).await.expect("write newline frame");
                stream.shutdown().await.expect("half-close newline frame");
            }
        }
        let started = tokio::time::Instant::now();
        while mock.active() != 1 {
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "mode {mode}: mock handler never became active"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        drop(stream);
        wait_active_zero(&mock).await;
    }
    assert_eq!(mock.request_count(), 3);
    stop_with_mock(server, mock_handle).await;
}
