use super::{CliError, SolenError, TurnOutcome, map_engine_error_to_cli, map_turn_outcome_to_cli};
use solen_core::error::ChatFailure;

#[test]
fn direct_and_delivered_failures_preserve_only_the_machine_code() {
    for reason in [
        ChatFailure::ToolRoundsExhausted,
        ChatFailure::InvalidStreamEncoding,
        ChatFailure::ResponseTooLarge,
        ChatFailure::Incomplete,
    ] {
        let direct: Result<String, SolenError> = Err(SolenError::Chat(reason));
        let delivered = TurnOutcome::RepliedSafeError {
            reason: Some(reason),
            safe_message: "fallback".into(),
            trace_id: "trace".into(),
        };
        for result in [
            direct.map_err(|error| map_engine_error_to_cli(&error)),
            map_turn_outcome_to_cli(delivered),
        ] {
            assert!(matches!(result, Err(CliError::ChatTurn(code)) if code == reason.as_str()));
        }
    }
}
