//! Linux `0600` UDS local IPC transport for controlled chat, hot backup, and online doctor.
//!
//! The listener lives under `<data_dir>/run/` (mode `0700`, owner-checked), creates
//! `solen.sock` (mode `0600`), validates `SO_PEERCRED` on every accepted connection (same UID or
//! root only), and serves one newline/EOF-delimited JSON request/response per connection.

mod chat;
mod ops;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aster_forge_logging::warn;
use aster_forge_utils::time::TimeSource;
use solen_channels::local_ipc::{
    FrameReadOutcome, LocalIpcWireError, decode_request_body, encode_response_frame,
    read_bounded_frame,
};
use solen_core::config::SolenConfig;
use solen_core::ports::{
    LOCAL_IPC_MAX_CONCURRENT_TURNS, LOCAL_IPC_MAX_QUEUED_REQUESTS, LOCAL_IPC_MAX_REQUEST_BYTES,
    LOCAL_IPC_RUN_DIR_MODE, LOCAL_IPC_SOCKET_MODE, LOCAL_IPC_TURN_TIMEOUT_MS, LocalIpcChatRequest,
    LocalIpcErrorResponse, LocalIpcRequest, LocalIpcResponse, OnlineDoctorProbePort,
    local_ipc_run_dir, local_ipc_socket_path,
};
use solen_engine::EngineRuntime;
use solen_plugins::ToolRegistry;
use solen_providers::ProviderRouter;
use solen_storage::SolenStorage;
use tokio::io::AsyncReadExt;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

use crate::ServerError;
use crate::doctor_probe::ServerDoctorProbe;

/// Hard ceiling on accepted-but-unfinished UDS connections so stalled peers cannot exhaust tasks.
const MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Deadline for receiving one complete request frame before the connection is closed.
const REQUEST_READ_TIMEOUT_MS: u64 = 10_000;
/// Maximum queued chat requests waiting behind one active turn of the same session.
const MAX_QUEUED_PER_SESSION: usize = 8;
/// Interval for confirming whether a half-closed peer also closed its read half.
const PEER_DISCONNECT_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Gate/session/timeout limits for one local IPC server instance.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LocalIpcLimits {
    /// Global concurrent chat turn ceiling.
    pub(crate) max_concurrent_turns: usize,
    /// Bounded waiting queue size before `backpressure` is returned.
    pub(crate) max_queued_requests: usize,
    /// Whole-turn wall-clock deadline in milliseconds.
    pub(crate) turn_timeout_ms: u64,
    /// Maximum accepted connections processing at once.
    pub(crate) max_connections: usize,
    /// Deadline in milliseconds for reading one request frame.
    pub(crate) request_read_timeout_ms: u64,
}

impl Default for LocalIpcLimits {
    fn default() -> Self {
        Self {
            max_concurrent_turns: LOCAL_IPC_MAX_CONCURRENT_TURNS,
            max_queued_requests: LOCAL_IPC_MAX_QUEUED_REQUESTS,
            turn_timeout_ms: LOCAL_IPC_TURN_TIMEOUT_MS,
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            request_read_timeout_ms: REQUEST_READ_TIMEOUT_MS,
        }
    }
}

/// Per-session serialization lock plus bounded waiter semaphore.
pub(super) struct SessionSlot {
    serial: Arc<AsyncMutex<()>>,
    queue: Arc<Semaphore>,
}

/// Shared live state used by every accepted UDS connection.
pub(crate) struct LocalIpcState {
    pub(super) storage: Arc<SolenStorage>,
    pub(super) engine: Arc<EngineRuntime>,
    pub(super) config: Arc<SolenConfig>,
    pub(super) doctor: Arc<dyn OnlineDoctorProbePort>,
    pub(super) gate: TurnGate,
    pub(super) sessions: Mutex<BTreeMap<String, Arc<SessionSlot>>>,
    pub(super) connections: Arc<Semaphore>,
    providers: Arc<ProviderRouter>,
    instance_id: String,
    trace_seq: AtomicU64,
    pub(super) event_seq: AtomicU64,
    pub(super) limits: LocalIpcLimits,
}

impl LocalIpcState {
    /// Builds the live handler state with the frozen production limits.
    pub(crate) fn new(
        storage: Arc<SolenStorage>,
        engine: Arc<EngineRuntime>,
        tools: &Arc<ToolRegistry>,
        providers: &Arc<ProviderRouter>,
        config: Arc<SolenConfig>,
        time_source: &Arc<dyn TimeSource>,
        reload: &Arc<crate::reload::ReloadGate>,
    ) -> Self {
        let doctor = Arc::new(ServerDoctorProbe::new(
            Arc::clone(&storage),
            Arc::clone(tools),
            Arc::clone(providers),
            Arc::clone(&config),
            Arc::clone(time_source),
            reload.mcp_configured_enabled(),
        ));
        let limits = LocalIpcLimits::default();
        Self {
            storage,
            engine,
            config,
            doctor,
            gate: TurnGate::new(limits.max_concurrent_turns, limits.max_queued_requests),
            sessions: Mutex::new(BTreeMap::new()),
            connections: Arc::new(Semaphore::new(limits.max_connections.max(1))),
            providers: Arc::clone(providers),
            instance_id: solen_channels::new_local_instance_id(),
            trace_seq: AtomicU64::new(1),
            event_seq: AtomicU64::new(1),
            limits,
        }
    }

    #[cfg(test)]
    pub(super) fn with_limits(mut self, limits: LocalIpcLimits) -> Self {
        self.gate = TurnGate::new(limits.max_concurrent_turns, limits.max_queued_requests);
        self.connections = Arc::new(Semaphore::new(limits.max_connections.max(1)));
        self.limits = limits;
        self
    }

    #[cfg(test)]
    pub(super) fn available_connections(&self) -> usize {
        self.connections.available_permits()
    }

    #[cfg(test)]
    pub(super) fn tracked_session_count(&self) -> usize {
        self.sessions.lock().map_or(0, |sessions| sessions.len())
    }

    pub(super) fn next_trace_id(&self) -> String {
        let seq = self.trace_seq.fetch_add(1, Ordering::AcqRel);
        format!("uds-{}-{seq}", std::process::id())
    }

    pub(super) fn session_slot(&self, conversation_key: &str) -> Result<Arc<SessionSlot>, ()> {
        let Ok(mut sessions) = self.sessions.lock() else {
            return Err(());
        };
        // Only live guards hold a second strong reference; prune idle per-session locks so
        // unbounded distinct session ids cannot grow daemon memory forever.
        sessions.retain(|_, slot| Arc::strong_count(slot) > 1);
        let slot = sessions
            .entry(conversation_key.to_owned())
            .or_insert_with(|| {
                Arc::new(SessionSlot {
                    serial: Arc::new(AsyncMutex::new(())),
                    queue: Arc::new(Semaphore::new(MAX_QUEUED_PER_SESSION.saturating_add(1))),
                })
            });
        Ok(Arc::clone(slot))
    }

    #[cfg(test)]
    pub(super) fn session_queue_available(&self, conversation_key: &str) -> Option<usize> {
        let sessions = self.sessions.lock().ok()?;
        sessions
            .get(conversation_key)
            .map(|slot| slot.queue.available_permits())
    }
}

/// Running local IPC listener task owned by [`crate::PreparedServer`].
pub(crate) struct LocalIpcRuntime {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

impl LocalIpcRuntime {
    /// Stops accepting, cancels in-flight connections, joins the server task, and removes the socket.
    pub(crate) async fn stop(self) {
        self.cancel.cancel();
        crate::shutdown_join::observe_join(self.task.await, "local_ipc");
    }
}

/// Global bounded turn gate with strict queue ceiling and cancellation-safe queue accounting.
pub(super) struct TurnGate {
    max_concurrent: usize,
    max_queued: usize,
    state: Mutex<GateState>,
    notify: Notify,
}

#[derive(Default)]
struct GateState {
    active: usize,
    queued: usize,
}

struct QueuedSlot<'a> {
    gate: &'a TurnGate,
    armed: bool,
}

impl Drop for QueuedSlot<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut state) = self.gate.state.lock() {
            state.queued = state.queued.saturating_sub(1);
        }
        self.gate.notify.notify_one();
    }
}

pub(super) struct GatePermit<'a> {
    gate: &'a TurnGate,
}

impl Drop for GatePermit<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            state.active = state.active.saturating_sub(1);
        }
        self.gate.notify.notify_one();
    }
}

impl TurnGate {
    fn new(max_concurrent: usize, max_queued: usize) -> Self {
        Self {
            max_concurrent: max_concurrent.max(1),
            max_queued,
            state: Mutex::new(GateState::default()),
            notify: Notify::new(),
        }
    }

    /// Acquires one active turn slot or waits in the bounded queue.
    ///
    /// Returns `Err(())` immediately when the queue is full (`backpressure`); dropping the
    /// returned future while queued releases its queue slot.
    pub(super) async fn acquire(&self) -> Result<GatePermit<'_>, ()> {
        let mut slot: Option<QueuedSlot<'_>> = None;
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let acquired = {
                let Ok(mut state) = self.state.lock() else {
                    return Err(());
                };
                if state.active < self.max_concurrent {
                    state.active = state.active.saturating_add(1);
                    if let Some(queued) = slot.take() {
                        state.queued = state.queued.saturating_sub(1);
                        let mut queued = queued;
                        queued.armed = false;
                        drop(queued);
                    }
                    true
                } else {
                    if slot.is_none() {
                        if state.queued >= self.max_queued {
                            return Err(());
                        }
                        state.queued = state.queued.saturating_add(1);
                        slot = Some(QueuedSlot {
                            gate: self,
                            armed: true,
                        });
                    }
                    false
                }
            };
            if acquired {
                return Ok(GatePermit { gate: self });
            }
            notified.await;
        }
    }

    #[cfg(test)]
    pub(super) fn counts(&self) -> (usize, usize) {
        self.state
            .lock()
            .map_or((0, 0), |state| (state.active, state.queued))
    }
}

/// Removes the socket file on task exit so restarts see a clean endpoint.
struct SocketCleanup {
    path: PathBuf,
}

impl Drop for SocketCleanup {
    fn drop(&mut self) {
        match fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if let Err(err) = fs::remove_file(&self.path) {
                    warn!(error = %err, "failed to remove local IPC socket on shutdown");
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => warn!(error = %err, "failed to inspect local IPC socket on shutdown"),
        }
    }
}

/// Starts the Unix UDS listener and its accept loop bound to `shutdown`.
///
/// # Errors
/// Returns [`ServerError::LocalIpc`] or [`ServerError::Io`] when the private directory or socket
/// fails ownership/permission/type validation, or an active listener already owns the socket.
pub(crate) async fn start_local_ipc(
    state: Arc<LocalIpcState>,
    shutdown: &CancellationToken,
) -> Result<LocalIpcRuntime, ServerError> {
    let data_dir = state.config.storage.data_dir.clone();
    let (listener, cleanup, current_uid) = bind_uds_listener(&data_dir).await?;
    let cancel = shutdown.child_token();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        run_accept_loop(listener, state, task_cancel, cleanup, current_uid).await;
    });
    Ok(LocalIpcRuntime { cancel, task })
}

async fn bind_uds_listener(
    data_dir: &Path,
) -> Result<(UnixListener, SocketCleanup, u32), ServerError> {
    let run_dir = local_ipc_run_dir(data_dir);
    let current_uid = ensure_run_dir(&run_dir)?;
    let socket_path = local_ipc_socket_path(data_dir);
    match fs::symlink_metadata(&socket_path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                return Err(ServerError::LocalIpc(
                    "refusing to replace symlink at solen.sock".to_owned(),
                ));
            }
            if !file_type.is_socket() {
                return Err(ServerError::LocalIpc(
                    "refusing to replace non-socket path at solen.sock".to_owned(),
                ));
            }
            match tokio::time::timeout(
                Duration::from_millis(250),
                UnixStream::connect(&socket_path),
            )
            .await
            {
                Ok(Ok(_active)) => {
                    return Err(ServerError::LocalIpc(
                        "an active local IPC listener already owns solen.sock".to_owned(),
                    ));
                }
                Ok(Err(err))
                    if matches!(
                        err.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(&socket_path).map_err(ServerError::Io)?;
                }
                Ok(Err(_err)) => {
                    return Err(ServerError::LocalIpc(
                        "stale socket probe failed; refusing to replace solen.sock".to_owned(),
                    ));
                }
                Err(_elapsed) => {
                    return Err(ServerError::LocalIpc(
                        "stale socket probe timed out; refusing to replace solen.sock".to_owned(),
                    ));
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(ServerError::Io(err)),
    }
    let listener = UnixListener::bind(&socket_path).map_err(ServerError::Io)?;
    let cleanup = SocketCleanup {
        path: socket_path.clone(),
    };
    fs::set_permissions(&socket_path, Permissions::from_mode(LOCAL_IPC_SOCKET_MODE))
        .map_err(ServerError::Io)?;
    let meta = fs::symlink_metadata(&socket_path).map_err(ServerError::Io)?;
    let mode = meta.permissions().mode() & 0o777;
    if !meta.file_type().is_socket() || meta.uid() != current_uid || mode != LOCAL_IPC_SOCKET_MODE {
        return Err(ServerError::LocalIpc(
            "solen.sock failed 0600 owner verification after bind".to_owned(),
        ));
    }
    Ok((listener, cleanup, current_uid))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RunDirKind {
    Directory,
    Symlink,
    Other,
}

impl RunDirKind {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        if meta.file_type().is_symlink() {
            Self::Symlink
        } else if meta.is_dir() {
            Self::Directory
        } else {
            Self::Other
        }
    }
}

fn validate_run_dir_metadata(
    kind: RunDirKind,
    mode: u32,
    owner_uid: u32,
    current_uid: u32,
) -> Result<(), &'static str> {
    match kind {
        RunDirKind::Symlink => return Err("run directory must not be a symlink"),
        RunDirKind::Directory => {}
        RunDirKind::Other => return Err("run path exists but is not a directory"),
    }
    if mode != LOCAL_IPC_RUN_DIR_MODE {
        return Err("run directory mode must be 0700");
    }
    if owner_uid != current_uid {
        return Err("run directory owner does not match current effective uid");
    }
    Ok(())
}

fn ensure_run_dir(run_dir: &Path) -> Result<u32, ServerError> {
    match fs::symlink_metadata(run_dir) {
        Ok(meta) => {
            validate_run_dir_metadata(
                RunDirKind::from_metadata(&meta),
                meta.permissions().mode() & 0o777,
                meta.uid(),
                meta.uid(),
            )
            .map_err(|detail| ServerError::LocalIpc(detail.to_owned()))?;
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.mode(LOCAL_IPC_RUN_DIR_MODE);
            builder.create(run_dir).map_err(ServerError::Io)?;
            fs::set_permissions(run_dir, Permissions::from_mode(LOCAL_IPC_RUN_DIR_MODE))
                .map_err(ServerError::Io)?;
        }
        Err(err) => return Err(ServerError::Io(err)),
    }
    let current_uid = effective_uid(run_dir)?;
    let meta = fs::symlink_metadata(run_dir).map_err(ServerError::Io)?;
    validate_run_dir_metadata(
        RunDirKind::from_metadata(&meta),
        meta.permissions().mode() & 0o777,
        meta.uid(),
        current_uid,
    )
    .map_err(|detail| ServerError::LocalIpc(detail.to_owned()))?;
    Ok(current_uid)
}

#[cfg(target_os = "linux")]
fn effective_uid(_run_dir: &Path) -> Result<u32, ServerError> {
    let status = fs::read_to_string("/proc/self/status").map_err(ServerError::Io)?;
    parse_effective_uid(&status).ok_or_else(|| {
        ServerError::LocalIpc("cannot determine effective uid from /proc/self/status".to_owned())
    })
}

#[cfg(target_os = "linux")]
fn parse_effective_uid(proc_status: &str) -> Option<u32> {
    for line in proc_status.lines() {
        let Some(rest) = line.strip_prefix("Uid:") else {
            continue;
        };
        let effective = rest.split_whitespace().nth(1)?;
        return effective.parse::<u32>().ok();
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn effective_uid(run_dir: &Path) -> Result<u32, ServerError> {
    let probe = run_dir.join(format!(".uid-probe-{}", std::process::id()));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .map_err(ServerError::Io)?;
    let uid = file.metadata().map_err(ServerError::Io)?.uid();
    drop(file);
    let _removed = fs::remove_file(&probe);
    Ok(uid)
}

const fn peer_uid_allowed(peer_uid: u32, current_uid: u32) -> bool {
    peer_uid == current_uid || peer_uid == 0
}

async fn run_accept_loop(
    listener: UnixListener,
    state: Arc<LocalIpcState>,
    cancel: CancellationToken,
    cleanup: SocketCleanup,
    current_uid: u32,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer_addr)) => {
                        if let Ok(permit) = Arc::clone(&state.connections).try_acquire_owned() {
                            let conn_state = Arc::clone(&state);
                            let conn_cancel = cancel.child_token();
                            connections.spawn(async move {
                                let _permit = permit;
                                handle_connection(stream, conn_state, conn_cancel, current_uid)
                                    .await;
                            });
                        } else {
                            warn!("local IPC connection rejected: connection limit reached");
                            drop(stream);
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        warn!(error = %err, "local IPC accept failed");
                        tokio::select! {
                            () = cancel.cancelled() => break,
                            () = tokio::time::sleep(Duration::from_millis(10)) => {}
                        }
                    }
                }
            }
        }
        while let Some(joined) = connections.try_join_next() {
            log_join(joined);
        }
    }
    let drain = async {
        while let Some(joined) = connections.join_next().await {
            log_join(joined);
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .is_err()
    {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    drop(cleanup);
}

fn log_join(result: Result<(), tokio::task::JoinError>) {
    if let Err(err) = result {
        let reason = if err.is_panic() {
            "task_panic"
        } else {
            "task_cancelled"
        };
        warn!(reason, "local IPC connection task ended abnormally");
    }
}

async fn handle_connection(
    stream: UnixStream,
    state: Arc<LocalIpcState>,
    cancel: CancellationToken,
    current_uid: u32,
) {
    let peer_uid = match stream.peer_cred() {
        Ok(cred) => cred.uid(),
        Err(_err) => {
            warn!("local IPC rejected connection without peer credentials");
            return;
        }
    };
    if !peer_uid_allowed(peer_uid, current_uid) {
        warn!(
            peer_uid,
            current_uid, "local IPC rejected peer uid mismatch"
        );
        return;
    }
    let (mut reader, writer) = stream.into_split();
    let writer = Arc::new(writer);
    let trace_id = state.next_trace_id();
    let read_deadline = Duration::from_millis(state.limits.request_read_timeout_ms.max(1));
    let frame = tokio::select! {
        biased;
        () = cancel.cancelled() => return,
        result = tokio::time::timeout(
            read_deadline,
            read_bounded_frame(&mut reader, LOCAL_IPC_MAX_REQUEST_BYTES),
        ) => match result {
            Ok(outcome) => outcome,
            Err(_elapsed) => {
                warn!("local IPC connection closed: request frame read deadline elapsed");
                return;
            }
        },
    };
    let (body, eof_terminated) = match frame {
        Ok(FrameReadOutcome::Frame {
            body,
            eof_terminated,
        }) => (body, eof_terminated),
        Ok(FrameReadOutcome::EmptyEof) => return,
        Ok(FrameReadOutcome::TooLarge) => {
            write_error(
                &writer,
                "request_too_large",
                "request frame exceeds the byte limit",
                trace_id,
            )
            .await;
            return;
        }
        Err(_err) => return,
    };
    let request = match decode_request_body(&body) {
        Ok(request) => request,
        Err(err) => {
            let code = match err {
                LocalIpcWireError::TooLarge { .. } => "request_too_large",
                LocalIpcWireError::Encode(_) | LocalIpcWireError::InvalidJson => "invalid_request",
            };
            write_error(
                &writer,
                code,
                "request frame is not a valid local IPC request",
                trace_id,
            )
            .await;
            return;
        }
    };
    let response_trace = trace_id.clone();
    let response = match request {
        LocalIpcRequest::Chat(req) => {
            let frame_end = if eof_terminated {
                FrameEnd::Eof
            } else {
                FrameEnd::Newline
            };
            handle_chat_frame(
                &state,
                req,
                reader,
                Arc::clone(&writer),
                cancel,
                frame_end,
                trace_id,
            )
            .await
        }
        LocalIpcRequest::Backup(req) => {
            drop(reader);
            ops::handle_backup(&state, req, trace_id).await
        }
        LocalIpcRequest::Doctor(req) => {
            drop(reader);
            ops::handle_doctor(&state, req, trace_id).await
        }
    };
    write_response(&writer, response, &response_trace).await;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameEnd {
    Newline,
    Eof,
}

async fn handle_chat_frame(
    state: &LocalIpcState,
    req: LocalIpcChatRequest,
    reader: OwnedReadHalf,
    writer: Arc<OwnedWriteHalf>,
    cancel: CancellationToken,
    frame_end: FrameEnd,
    trace_id: String,
) -> LocalIpcResponse {
    let turn_cancel = cancel.child_token();
    // Scope both futures to the connection, including abort and unwind paths.
    let watcher = watch_peer_disconnect(reader, writer, turn_cancel.clone(), cancel, frame_end);
    let turn = chat::handle_chat(state, req, turn_cancel, trace_id);
    tokio::pin!(turn);
    tokio::select! {
        response = &mut turn => response,
        () = watcher => turn.await,
    }
}

async fn watch_peer_disconnect(
    mut reader: OwnedReadHalf,
    writer: Arc<OwnedWriteHalf>,
    turn_cancel: CancellationToken,
    connection_cancel: CancellationToken,
    frame_end: FrameEnd,
) {
    if frame_end == FrameEnd::Newline {
        let mut buffer = [0_u8; 256];
        loop {
            tokio::select! {
                biased;
                () = connection_cancel.cancelled() => return,
                read = reader.read(&mut buffer) => match read {
                    Ok(0) => break,
                    Ok(_bytes) => {}
                    Err(_err) => {
                        turn_cancel.cancel();
                        return;
                    }
                }
            }
        }
    }
    // A FIN only proves the write half closed; clients may call `shutdown(SHUT_WR)` and wait for
    // the response. On AF_UNIX STREAM a zero-byte write succeeds while the peer still holds its
    // read half and fails with EPIPE once the whole connection is gone, so poll that safely.
    loop {
        if peer_fully_closed(&writer) {
            turn_cancel.cancel();
            return;
        }
        tokio::select! {
            biased;
            () = connection_cancel.cancelled() => return,
            () = tokio::time::sleep(PEER_DISCONNECT_POLL_INTERVAL) => {}
        }
    }
}

fn peer_fully_closed(writer: &OwnedWriteHalf) -> bool {
    match writer.try_write(&[]) {
        Ok(_bytes) => false,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            false
        }
        Err(_err) => true,
    }
}

async fn write_error(writer: &OwnedWriteHalf, code: &str, detail: &str, trace_id: String) {
    let response = LocalIpcResponse::Error(LocalIpcErrorResponse {
        code: code.to_owned(),
        detail: detail.to_owned(),
        trace_id: trace_id.clone(),
    });
    write_response(writer, response, &trace_id).await;
}

async fn write_response(writer: &OwnedWriteHalf, response: LocalIpcResponse, trace_id: &str) {
    let encoded = encode_response_frame(&response).or_else(|_err| {
        let fallback = LocalIpcResponse::Error(LocalIpcErrorResponse {
            code: "response_too_large".to_owned(),
            detail: "response exceeds the protocol byte limit".to_owned(),
            trace_id: trace_id.to_owned(),
        });
        encode_response_frame(&fallback)
    });
    let Ok(frame) = encoded else {
        return;
    };
    drop(tokio::time::timeout(Duration::from_secs(5), write_all(writer, &frame)).await);
}

async fn write_all(writer: &OwnedWriteHalf, frame: &[u8]) -> io::Result<()> {
    let mut remaining = frame;
    while !remaining.is_empty() {
        writer.writable().await?;
        match writer.try_write(remaining) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "local IPC socket accepted zero bytes",
                ));
            }
            Ok(written) => {
                remaining = remaining.get(written..).unwrap_or_default();
            }
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}
