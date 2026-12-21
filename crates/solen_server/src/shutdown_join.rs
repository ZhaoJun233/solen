//! Structured observation of background shutdown task joins.

use tokio::task::JoinError;

/// Logs a structured warning when a shutdown task ended with a panic or cancellation.
pub(super) fn observe_join<T>(result: Result<T, JoinError>, operation: &'static str) {
    if let Err(join_err) = result {
        let reason = if join_err.is_panic() {
            "task_panic"
        } else {
            "task_cancelled"
        };
        aster_forge_logging::warn!(
            operation = operation,
            reason = reason,
            "shutdown background task terminated abnormally"
        );
    }
}

#[cfg(test)]
mod tests {
    use aster_forge_logging::test_support::CapturedLogs;

    use super::observe_join;

    #[tokio::test]
    async fn observes_shutdown_task_panic_without_silently_dropping_join() {
        let logs = CapturedLogs::new();
        logs.capture_future(async {
            let handle = tokio::spawn(async {
                panic!("synthetic shutdown task panic");
            });
            observe_join(handle.await, "synthetic_task");
        })
        .await;
        let events = logs.events();
        assert!(
            events.iter().any(|event| {
                event.field("operation") == Some("synthetic_task")
                    && event.field("reason") == Some("task_panic")
            }),
            "missing shutdown join warning: {}",
            logs.text()
        );
    }
}
