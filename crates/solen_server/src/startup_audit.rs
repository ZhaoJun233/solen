//! Startup security advisories for `solend` (R-N2).
//!
//! Non-loopback listeners and unconfigured control credentials are valid but risky operator
//! choices; they must never be silent. Warnings are derived deterministically so tests can assert
//! each condition without parsing rendered log output.

use aster_forge_logging::warn;
use solen_core::config::SolenConfig;
use solen_core::ports::ControlAuthPort;

/// Stable audit code for a listener bound outside loopback.
pub(crate) const NON_LOOPBACK_BIND_CODE: &str = "non_loopback_bind";
/// Stable audit code when the control bearer credential is absent or invalid.
pub(crate) const CONTROL_AUTH_UNCONFIGURED_CODE: &str = "control_auth_unconfigured";

/// One deterministic startup security advisory identified by a static `snake_case` reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StartupWarning {
    /// Stable machine-readable audit code logged as the structured `reason` field.
    pub reason: &'static str,
}

/// Whether the startup credential snapshot resolved a usable control bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlAuthState {
    /// A valid control token hash is available.
    Configured,
    /// Missing or invalid control credential; protected endpoints fail closed.
    Unconfigured,
}

/// Derives startup security advisories for a validated configuration and control auth state.
#[must_use]
pub(crate) fn startup_warnings(
    config: &SolenConfig,
    control_auth: ControlAuthState,
) -> Vec<StartupWarning> {
    let mut warnings = Vec::new();
    if let Ok(addr) = config.server.socket_addr()
        && !addr.ip().is_loopback()
    {
        warnings.push(StartupWarning {
            reason: NON_LOOPBACK_BIND_CODE,
        });
    }
    if control_auth == ControlAuthState::Unconfigured {
        warnings.push(StartupWarning {
            reason: CONTROL_AUTH_UNCONFIGURED_CODE,
        });
    }
    warnings
}

/// Emits each startup advisory as an explicit structured `aster_forge_logging::warn!` record.
pub(crate) fn emit_startup_warnings(config: &SolenConfig, control_auth: &dyn ControlAuthPort) {
    let state = match control_auth.expected_token_sha256() {
        Some(_digest) => ControlAuthState::Configured,
        None => ControlAuthState::Unconfigured,
    };
    for warning in startup_warnings(config, state) {
        warn!(
            reason = warning.reason,
            "solend startup security advisory: non-loopback bind or control auth unconfigured"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CONTROL_AUTH_UNCONFIGURED_CODE, ControlAuthState, NON_LOOPBACK_BIND_CODE, StartupWarning,
        emit_startup_warnings, startup_warnings,
    };
    use solen_core::config::SolenConfig;

    struct Auth(Option<[u8; 32]>);

    impl solen_core::ports::ControlAuthPort for Auth {
        fn expected_token_sha256(&self) -> Option<[u8; 32]> {
            self.0
        }
    }

    const NON_LOOPBACK: [StartupWarning; 1] = [StartupWarning {
        reason: NON_LOOPBACK_BIND_CODE,
    }];
    const UNCONFIGURED: [StartupWarning; 1] = [StartupWarning {
        reason: CONTROL_AUTH_UNCONFIGURED_CODE,
    }];

    #[test]
    fn loopback_with_control_auth_has_no_startup_warnings() {
        let config = SolenConfig::default();
        assert!(startup_warnings(&config, ControlAuthState::Configured).is_empty());
        emit_startup_warnings(&config, &Auth(Some([7_u8; 32])));
    }

    #[test]
    fn non_loopback_bind_emits_explicit_warning() {
        let mut config = SolenConfig::default();
        config.server.bind_host = "0.0.0.0".to_owned();
        let warnings = startup_warnings(&config, ControlAuthState::Configured);
        assert_eq!(warnings, NON_LOOPBACK);
        emit_startup_warnings(&config, &Auth(Some([7_u8; 32])));
    }

    #[test]
    fn unconfigured_control_auth_emits_explicit_warning() {
        let config = SolenConfig::default();
        let warnings = startup_warnings(&config, ControlAuthState::Unconfigured);
        assert_eq!(warnings, UNCONFIGURED);
        emit_startup_warnings(&config, &Auth(None));
    }

    #[test]
    fn non_loopback_with_unconfigured_auth_emits_both_warnings() {
        let mut config = SolenConfig::default();
        config.server.bind_host = "::".to_owned();
        let warnings = startup_warnings(&config, ControlAuthState::Unconfigured);
        assert_eq!(warnings, [NON_LOOPBACK[0], UNCONFIGURED[0]]);
        emit_startup_warnings(&config, &Auth(None));
    }
}
