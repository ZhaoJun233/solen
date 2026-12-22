//! Protected UDS operations: runtime hot backup delegation and read-only online doctor probes.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use aster_forge_logging::warn;
use solen_core::ports::{
    LocalIpcBackupRequest, LocalIpcBackupResponse, LocalIpcErrorResponse, LocalIpcResponse,
    OnlineDoctorProbeRequest,
};
use solen_storage::StorageError;

use super::LocalIpcState;

/// Handles one `backup` frame after shape and filesystem validation.
pub(super) async fn handle_backup(
    state: &LocalIpcState,
    request: LocalIpcBackupRequest,
    trace_id: String,
) -> LocalIpcResponse {
    if let Err(err) = request.validate() {
        return error_response(err.code(), "invalid backup target path", trace_id);
    }
    let target = PathBuf::from(&request.target_path);
    if let Err((code, detail)) = validate_backup_target(state, &target) {
        return error_response(code, detail, trace_id);
    }
    match state.storage.backup_to(&target).await {
        Ok(path) => match fs::metadata(&path) {
            Ok(meta) => LocalIpcResponse::Backup(LocalIpcBackupResponse {
                target_path: request.target_path,
                size_bytes: meta.len(),
                integrity_verified: true,
            }),
            Err(_err) => error_response(
                "backup_metadata_failed",
                "backup artifact metadata unavailable after verification",
                trace_id,
            ),
        },
        Err(StorageError::InvalidBackupTarget { reason, .. }) => {
            error_response("invalid_backup_target", reason, trace_id)
        }
        Err(StorageError::BackupIntegrity { .. }) => error_response(
            "backup_integrity_failed",
            "post-write integrity verification failed",
            trace_id,
        ),
        Err(StorageError::Closed) => {
            error_response("storage_closed", "storage is closed", trace_id)
        }
        Err(err) => {
            warn!(error = %err, "delegated hot backup over local IPC failed");
            error_response("backup_failed", "hot backup failed", trace_id)
        }
    }
}

fn validate_backup_target(
    state: &LocalIpcState,
    target: &Path,
) -> Result<(), (&'static str, &'static str)> {
    match fs::symlink_metadata(target) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err((
                "backup_target_symlink",
                "backup target must not be a symlink",
            ));
        }
        Ok(_) => {
            return Err(("backup_target_exists", "backup target already exists"));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_err) => {
            return Err((
                "backup_target_unreadable",
                "backup target metadata check failed",
            ));
        }
    }
    let Some(parent) = target.parent() else {
        return Err((
            "backup_target_invalid",
            "backup target has no parent directory",
        ));
    };
    let parent_meta = match fs::symlink_metadata(parent) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err((
                "backup_parent_missing",
                "backup parent directory does not exist",
            ));
        }
        Err(_err) => {
            return Err((
                "backup_parent_unreadable",
                "backup parent directory metadata check failed",
            ));
        }
    };
    if parent_meta.file_type().is_symlink() {
        return Err((
            "backup_parent_symlink",
            "backup parent directory must not be a symlink",
        ));
    }
    if !parent_meta.is_dir() {
        return Err((
            "backup_parent_invalid",
            "backup parent path is not a directory",
        ));
    }
    let Ok(canonical_parent) = fs::canonicalize(parent) else {
        return Err((
            "backup_parent_unreadable",
            "backup parent directory cannot be resolved",
        ));
    };
    let Ok(canonical_data_dir) = fs::canonicalize(&state.config.storage.data_dir) else {
        return Err((
            "backup_data_dir_unavailable",
            "daemon data directory cannot be resolved",
        ));
    };
    let Some(file_name) = target.file_name() else {
        return Err(("backup_target_invalid", "backup target has no file name"));
    };
    if canonical_parent
        .join(file_name)
        .starts_with(&canonical_data_dir)
    {
        return Err((
            "backup_target_in_data_dir",
            "backup target must not be inside the daemon data directory",
        ));
    }
    Ok(())
}

/// Handles one read-only `doctor` frame using the daemon's live probe port.
pub(super) async fn handle_doctor(
    state: &LocalIpcState,
    request: OnlineDoctorProbeRequest,
    trace_id: String,
) -> LocalIpcResponse {
    match state.doctor.probe(&request).await {
        Ok(report) => LocalIpcResponse::Doctor(report),
        Err(err) => {
            warn!(
                error_kind = err.kind().as_str(),
                "online doctor probe failed"
            );
            error_response("doctor_probe_failed", err.kind().as_str(), trace_id)
        }
    }
}

fn error_response(code: &str, detail: &str, trace_id: String) -> LocalIpcResponse {
    LocalIpcResponse::Error(LocalIpcErrorResponse {
        code: code.to_owned(),
        detail: detail.to_owned(),
        trace_id,
    })
}
