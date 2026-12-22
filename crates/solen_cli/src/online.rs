//! Online `solen doctor` checks delegated to the running daemon over the protected local UDS.
//!
//! The CLI never speaks MCP or provider protocols directly; it only forwards the frozen
//! `LocalIpcRequest::Doctor` contract and maps redacted checks.

pub(crate) use solen_core::ports::OnlineDoctorStatus as OnlineStatus;

#[derive(Debug)]
pub(crate) struct OnlineCheck {
    pub(crate) name: String,
    pub(crate) status: OnlineStatus,
    pub(crate) code: String,
    pub(crate) detail: String,
}

impl OnlineCheck {
    fn new(
        name: impl Into<String>,
        status: OnlineStatus,
        code: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status,
            code: code.into(),
            detail: detail.into(),
        }
    }
}

#[cfg(unix)]
pub(crate) async fn collect_online_checks(
    loaded: &solen_core::config::SolenConfig,
) -> Vec<OnlineCheck> {
    use std::time::Duration;

    use solen_channels::local_ipc::send_local_ipc_request;
    use solen_core::ports::{
        LocalIpcRequest, LocalIpcResponse, OnlineDoctorProbeRequest, local_ipc_socket_path,
    };

    let socket_path = local_ipc_socket_path(&loaded.storage.data_dir);
    let request = LocalIpcRequest::Doctor(OnlineDoctorProbeRequest::all());
    match send_local_ipc_request(&socket_path, &request, Duration::from_secs(10)).await {
        Ok(LocalIpcResponse::Doctor(report)) => {
            if report.checks.is_empty() {
                return vec![OnlineCheck::new(
                    "online",
                    OnlineStatus::Skipped,
                    "daemon_no_checks",
                    "running solend returned an empty online doctor report",
                )];
            }
            report
                .checks
                .into_iter()
                .map(|check| OnlineCheck {
                    name: format!("online.{}", check.name),
                    status: check.status,
                    code: check.code,
                    detail: check.detail,
                })
                .collect()
        }
        Ok(LocalIpcResponse::Error(err)) => vec![OnlineCheck::new(
            "online",
            OnlineStatus::Fail,
            "online_probe_failed",
            format!("daemon rejected online doctor probe: {}", err.code),
        )],
        Ok(LocalIpcResponse::Chat(_) | LocalIpcResponse::Backup(_)) => vec![OnlineCheck::new(
            "online",
            OnlineStatus::Fail,
            "online_probe_failed",
            "unexpected local IPC response command for doctor probe",
        )],
        Err(err) if err.is_unavailable() => vec![OnlineCheck::new(
            "online",
            OnlineStatus::Skipped,
            "daemon_offline",
            format!(
                "solend is not running at {}; online checks skipped",
                socket_path.display()
            ),
        )],
        Err(err) => vec![OnlineCheck::new(
            "online",
            OnlineStatus::Fail,
            "online_probe_failed",
            format!("online doctor probe failed: {err}"),
        )],
    }
}

#[cfg(not(unix))]
pub(crate) fn unsupported_online_checks() -> Vec<OnlineCheck> {
    vec![OnlineCheck::new(
        "online",
        OnlineStatus::Skipped,
        "online_unix_only",
        "online doctor probes use the Linux local UDS socket and are skipped on this platform",
    )]
}
