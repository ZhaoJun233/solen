//! UDS permissions, peer credentials, stale-socket safety, shutdown cleanup, and gate tests.

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::sync::Arc;
use std::time::Duration;

use aster_forge_utils::time::{SystemClock, TimeSource};
use solen_channels::local_ipc::{
    FrameReadOutcome, decode_response_body, encode_request_frame, read_bounded_frame,
};
use solen_core::ports::{
    LocalIpcRequest, LocalIpcResponse, OnlineDoctorProbeRequest, local_ipc_run_dir,
    local_ipc_socket_path,
};
use solen_providers::ProviderRouter;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio_util::sync::CancellationToken;

use super::super::{
    LocalIpcLimits, LocalIpcState, RunDirKind, TurnGate, bind_uds_listener, peer_uid_allowed,
    start_local_ipc, validate_run_dir_metadata,
};
use super::support::{
    ManagedServer, MockMode, build_config, spawn_mock_llm, start_server, storage_options,
};
use crate::ServerError;

fn private_run_dir(data_dir: &std::path::Path) {
    let run_dir = local_ipc_run_dir(data_dir);
    std::fs::create_dir_all(&run_dir).expect("run dir");
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))
        .expect("run dir mode");
}

#[test]
fn run_dir_metadata_and_peer_uid_guards_fail_closed() {
    assert!(validate_run_dir_metadata(RunDirKind::Directory, 0o700, 1_000, 1_000).is_ok());
    assert!(validate_run_dir_metadata(RunDirKind::Symlink, 0o700, 1_000, 1_000).is_err());
    assert!(validate_run_dir_metadata(RunDirKind::Other, 0o700, 1_000, 1_000).is_err());
    assert!(validate_run_dir_metadata(RunDirKind::Directory, 0o755, 1_000, 1_000).is_err());
    assert!(validate_run_dir_metadata(RunDirKind::Directory, 0o700, 1_001, 1_000).is_err());

    assert!(peer_uid_allowed(1_000, 1_000));
    assert!(peer_uid_allowed(0, 1_000));
    assert!(!peer_uid_allowed(1_001, 1_000));
    assert!(!peer_uid_allowed(65_534, 1_000));
}

#[cfg(target_os = "linux")]
#[test]
fn proc_status_uid_parser_extracts_effective_uid_and_rejects_malformed() {
    let sample = "Name:\tsolend\nUid:\t1000\t1001\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
    assert_eq!(super::super::parse_effective_uid(sample), Some(1_001));
    assert_eq!(super::super::parse_effective_uid("Name:\tsolend\n"), None);
    assert_eq!(super::super::parse_effective_uid("Uid:\tnot-a-uid\n"), None);
    assert_eq!(super::super::parse_effective_uid("Uid:\t1000\n"), None);
}

#[tokio::test]
async fn bind_uds_listener_enforces_modes_types_stale_cleanup_and_active_protection() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let run_dir = local_ipc_run_dir(&data_dir);
    std::fs::create_dir(&run_dir).expect("run dir");
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o755)).expect("broad mode");
    let Err(err) = bind_uds_listener(&data_dir).await else {
        panic!("broad run dir must be rejected");
    };
    assert!(matches!(err, ServerError::LocalIpc(_)));
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700)).expect("tight mode");

    let socket_path = local_ipc_socket_path(&data_dir);
    std::fs::write(&socket_path, b"synthetic-regular-file").expect("regular file");
    assert!(matches!(
        bind_uds_listener(&data_dir).await,
        Err(ServerError::LocalIpc(_))
    ));
    std::fs::remove_file(&socket_path).expect("remove regular file");

    std::os::unix::fs::symlink(tmp.path().join("missing-target"), &socket_path)
        .expect("socket symlink");
    assert!(matches!(
        bind_uds_listener(&data_dir).await,
        Err(ServerError::LocalIpc(_))
    ));
    std::fs::remove_file(&socket_path).expect("remove symlink");

    let active = StdUnixListener::bind(&socket_path).expect("active listener");
    assert!(matches!(
        bind_uds_listener(&data_dir).await,
        Err(ServerError::LocalIpc(_))
    ));
    drop(active);

    let (listener, cleanup, current_uid) = bind_uds_listener(&data_dir)
        .await
        .expect("stale socket must be replaced");
    let meta = std::fs::symlink_metadata(&socket_path).expect("socket meta");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(meta.uid(), current_uid);
    drop(listener);
    drop(cleanup);
    assert!(!socket_path.exists(), "cleanup guard must remove socket");

    let tmp2 = tempfile::tempdir().expect("tempdir2");
    let data2 = tmp2.path().join("data");
    let run2 = local_ipc_run_dir(&data2);
    std::fs::create_dir_all(&run2).expect("run2");
    std::fs::remove_dir(&run2).expect("remove real run dir");
    std::os::unix::fs::symlink(tmp2.path().join("elsewhere"), &run2).expect("run symlink");
    assert!(matches!(
        bind_uds_listener(&data2).await,
        Err(ServerError::LocalIpc(_))
    ));
}

#[tokio::test]
async fn idle_session_locks_are_pruned_from_the_session_map() {
    let (addr, mock_handle, _mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    let state = server.direct_state(LocalIpcLimits::default());

    let first = state.session_slot("local:alpha").expect("session a");
    assert_eq!(state.tracked_session_count(), 1);
    drop(first);
    let second = state.session_slot("local:beta").expect("session b");
    assert_eq!(
        state.tracked_session_count(),
        1,
        "idle session lock must be pruned once no handle holds it"
    );
    let alpha = state.session_slot("local:alpha").expect("session a again");
    assert_eq!(state.tracked_session_count(), 2);
    drop(second);
    drop(alpha);
    let _gamma = state.session_slot("local:gamma").expect("session c");
    assert_eq!(state.tracked_session_count(), 1);

    server.stop().await;
    mock_handle.abort();
}

async fn spawn_limited_listener(
    server: &ManagedServer,
    workdir: &std::path::Path,
    limits: LocalIpcLimits,
) -> (
    Arc<LocalIpcState>,
    super::super::LocalIpcRuntime,
    std::path::PathBuf,
) {
    let data_dir = workdir.join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let mut config = server.config.clone();
    config.storage.data_dir = data_dir.clone();
    let providers = Arc::new(ProviderRouter::new());
    let time_source: Arc<dyn TimeSource> = Arc::new(SystemClock);
    let reload = Arc::new(crate::reload::ReloadGate::new(0));
    let state = Arc::new(
        LocalIpcState::new(
            Arc::new(server.storage.clone()),
            Arc::new(server.engine.clone()),
            &server.tools,
            &providers,
            Arc::new(config),
            &time_source,
            &reload,
        )
        .with_limits(limits),
    );
    let shutdown = CancellationToken::new();
    let runtime = start_local_ipc(Arc::clone(&state), &shutdown)
        .await
        .expect("start limited local IPC listener");
    (state, runtime, local_ipc_socket_path(&data_dir))
}

async fn wait_for_connection_permits(state: &Arc<LocalIpcState>, expected: usize) {
    let started = tokio::time::Instant::now();
    while state.available_connections() != expected {
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "connection permits {:?} did not reach {expected}",
            state.available_connections()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn connection_cap_and_request_read_deadline_close_stalled_clients() {
    let (addr, mock_handle, _mock) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;

    let cap_tmp = tempfile::tempdir().expect("cap dir");
    let (cap_state, cap_runtime, cap_socket) = spawn_limited_listener(
        &server,
        cap_tmp.path(),
        LocalIpcLimits {
            max_connections: 1,
            request_read_timeout_ms: 5_000,
            ..LocalIpcLimits::default()
        },
    )
    .await;
    let stalled = UnixStream::connect(&cap_socket)
        .await
        .expect("connect first client");
    wait_for_connection_permits(&cap_state, 0).await;
    let mut rejected = UnixStream::connect(&cap_socket)
        .await
        .expect("connect second client");
    let mut byte = [0_u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(2), rejected.read(&mut byte))
        .await
        .expect("over-limit close timeout")
        .expect("read over-limit connection");
    assert_eq!(
        read, 0,
        "connection beyond the cap must be closed without a response frame"
    );
    drop(stalled);
    wait_for_connection_permits(&cap_state, 1).await;
    cap_runtime.stop().await;

    let deadline_tmp = tempfile::tempdir().expect("deadline dir");
    let (deadline_state, deadline_runtime, deadline_socket) = spawn_limited_listener(
        &server,
        deadline_tmp.path(),
        LocalIpcLimits {
            max_connections: 4,
            request_read_timeout_ms: 100,
            ..LocalIpcLimits::default()
        },
    )
    .await;
    let mut silent = UnixStream::connect(&deadline_socket)
        .await
        .expect("connect silent client");
    silent
        .write_all(b"{\"command\":\"chat\"")
        .await
        .expect("write partial frame");
    silent.flush().await.expect("flush partial frame");
    let started = tokio::time::Instant::now();
    let read = tokio::time::timeout(Duration::from_secs(2), silent.read(&mut byte))
        .await
        .expect("read deadline close timeout")
        .expect("read stalled connection");
    assert_eq!(
        read, 0,
        "partial request frame must be closed after the read deadline"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(50),
        "stalled client was closed before the configured read deadline"
    );
    wait_for_connection_permits(&deadline_state, 4).await;
    deadline_runtime.stop().await;

    server.stop().await;
    mock_handle.abort();
}

#[tokio::test]
async fn real_uds_socket_permissions_peer_cred_and_shutdown_cleanup() {
    let (addr, mock_handle, _state) = spawn_mock_llm(MockMode::Echo {
        delay: Duration::ZERO,
    })
    .await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let server = start_server(&tmp, addr).await;
    let run_dir = local_ipc_run_dir(&server.data_dir);
    let run_meta = std::fs::symlink_metadata(&run_dir).expect("run dir meta");
    assert!(run_meta.is_dir());
    assert_eq!(run_meta.permissions().mode() & 0o777, 0o700);
    let socket_meta = std::fs::symlink_metadata(&server.socket).expect("socket meta");
    assert!(socket_meta.file_type().is_socket());
    assert_eq!(socket_meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(socket_meta.uid(), run_meta.uid());

    let mut stream = UnixStream::connect(&server.socket)
        .await
        .expect("connect uds");
    let cred = stream.peer_cred().expect("peer credentials available");
    assert_eq!(cred.uid(), run_meta.uid());

    let request = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::none());
    let frame = encode_request_frame(&request).expect("encode request");
    stream.write_all(&frame).await.expect("write request");
    stream.flush().await.expect("flush request");
    let outcome = read_bounded_frame(&mut stream, 262_144)
        .await
        .expect("read response");
    let FrameReadOutcome::Frame { body, .. } = outcome else {
        panic!("expected response frame");
    };
    let response = decode_response_body(&body).expect("decode response");
    let LocalIpcResponse::Doctor(report) = response else {
        panic!("expected doctor response");
    };
    assert_eq!(report.checks.len(), 3);
    let mut trailing = [0_u8; 1];
    let read = stream
        .read(&mut trailing)
        .await
        .expect("connection must reach EOF after one response");
    assert_eq!(read, 0, "server must close connection after one response");

    let socket_path = server.socket.clone();
    server.stop().await;
    assert!(
        !socket_path.exists(),
        "shutdown must remove the daemon-owned solen.sock"
    );
    mock_handle.abort();
}

#[tokio::test]
async fn prepare_server_fails_closed_on_broad_run_dir_and_symlink_socket_and_replaces_stale() {
    let addr: std::net::SocketAddr = "127.0.0.1:9".parse().expect("addr");

    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("data");
    private_run_dir(&data_dir);
    let run_dir = local_ipc_run_dir(&data_dir);
    std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o755)).expect("broad mode");
    let config = build_config(&data_dir, addr);
    let result = crate::prepare_server_with_storage_options(
        &config,
        Arc::new(SystemClock),
        storage_options(),
    )
    .await;
    assert!(matches!(result, Err(ServerError::LocalIpc(_))));

    let tmp2 = tempfile::tempdir().expect("tempdir2");
    let data2 = tmp2.path().join("data");
    private_run_dir(&data2);
    let socket2 = local_ipc_socket_path(&data2);
    std::fs::write(tmp2.path().join("target.db"), b"synthetic").expect("target");
    std::os::unix::fs::symlink(tmp2.path().join("target.db"), &socket2).expect("socket symlink");
    let config2 = build_config(&data2, addr);
    let result2 = crate::prepare_server_with_storage_options(
        &config2,
        Arc::new(SystemClock),
        storage_options(),
    )
    .await;
    assert!(matches!(result2, Err(ServerError::LocalIpc(_))));

    let tmp3 = tempfile::tempdir().expect("tempdir3");
    let data3 = tmp3.path().join("data");
    private_run_dir(&data3);
    let socket3 = local_ipc_socket_path(&data3);
    let stale = StdUnixListener::bind(&socket3).expect("stale listener");
    drop(stale);
    assert!(socket3.exists());
    let server = start_server(&tmp3, addr).await;
    let meta = std::fs::symlink_metadata(&server.socket).expect("replaced socket meta");
    assert!(meta.file_type().is_socket());
    let socket_path = server.socket.clone();
    server.stop().await;
    assert!(!socket_path.exists());
}

async fn wait_gate_counts(gate: &Arc<TurnGate>, expected: (usize, usize)) {
    let started = tokio::time::Instant::now();
    while gate.counts() != expected {
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "gate counts {:?} did not reach {expected:?}",
            gate.counts()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn turn_gate_bounds_queue_and_releases_slots_on_drop() {
    let gate = Arc::new(TurnGate::new(1, 1));
    let permit = gate.acquire().await.expect("first active slot");
    assert_eq!(gate.counts(), (1, 0));

    let timed_out = tokio::time::timeout(Duration::from_millis(50), gate.acquire()).await;
    assert!(
        timed_out.is_err(),
        "second acquire must wait in the single queue slot"
    );
    assert_eq!(
        gate.counts(),
        (1, 0),
        "dropping a queued future must release its queue slot"
    );

    let gate_wait = Arc::clone(&gate);
    let waiter = tokio::spawn(async move {
        let acquired = gate_wait.acquire().await;
        assert!(acquired.is_ok(), "queued waiter must eventually acquire");
        tokio::time::sleep(Duration::from_millis(100)).await;
    });
    wait_gate_counts(&gate, (1, 1)).await;
    let overflow = gate.acquire().await;
    assert!(
        overflow.is_err(),
        "full queue must report backpressure immediately"
    );

    drop(permit);
    wait_gate_counts(&gate, (0, 0)).await;
    waiter.await.expect("waiter join");
}
