//! Pure mapping from Layer 0 [`LoggingSettings`] into `aster_forge_logging` configuration.

use aster_forge_logging::{
    LevelFilter, LogFormat as ForgeLogFormat, LoggingConfig, OutputConfig, Retention, Rotation,
};
use solen_core::config::{LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings};

/// Converts pure Layer 0 [`LoggingSettings`] into concrete `aster_forge_logging::LoggingConfig`.
#[must_use]
pub fn to_forge_logging_config(settings: &LoggingSettings) -> LoggingConfig {
    let level = map_log_level(settings.level);
    let targets = settings
        .targets
        .iter()
        .map(|(target, lvl)| (target.clone(), map_log_level(*lvl)))
        .collect();
    let outputs = settings.outputs.iter().map(map_log_output).collect();
    LoggingConfig {
        level,
        targets,
        outputs,
    }
}

const fn map_log_level(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Off => LevelFilter::Off,
        LogLevel::Error => LevelFilter::Error,
        LogLevel::Warn => LevelFilter::Warn,
        LogLevel::Info => LevelFilter::Info,
        LogLevel::Debug => LevelFilter::Debug,
        LogLevel::Trace => LevelFilter::Trace,
    }
}

const fn map_log_format(format: LogFormat) -> ForgeLogFormat {
    match format {
        LogFormat::Text => ForgeLogFormat::Text,
        LogFormat::Json => ForgeLogFormat::Json,
    }
}

const fn map_log_rotation(rotation: LogRotation) -> Rotation {
    match rotation {
        LogRotation::Never => Rotation::Never,
        LogRotation::Hourly => Rotation::Hourly,
        LogRotation::Daily => Rotation::Daily,
    }
}

fn map_log_output(output: &LogOutputConfig) -> OutputConfig {
    match output {
        LogOutputConfig::Console { format } => OutputConfig::Console {
            format: map_log_format(*format),
        },
        LogOutputConfig::File {
            path,
            format,
            rotation,
            retention,
        } => OutputConfig::File {
            path: path.clone(),
            format: map_log_format(*format),
            rotation: map_log_rotation(*rotation),
            retention: retention.map(Retention::Files),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::to_forge_logging_config;
    use aster_forge_logging::{LevelFilter, OutputConfig};
    use solen_core::config::{LogFormat, LogLevel, LogOutputConfig, LogRotation, LoggingSettings};
    use std::num::NonZeroU32;
    use std::path::PathBuf;

    #[test]
    fn maps_pure_logging_settings_to_forge_logging_config() {
        let mut settings = LoggingSettings {
            level: LogLevel::Debug,
            outputs: vec![
                LogOutputConfig::Console {
                    format: LogFormat::Text,
                },
                LogOutputConfig::File {
                    path: PathBuf::from("logs/solen.log"),
                    format: LogFormat::Json,
                    rotation: LogRotation::Hourly,
                    retention: NonZeroU32::new(7),
                },
            ],
            ..LoggingSettings::default()
        };
        settings
            .targets
            .insert("solen_engine".to_owned(), LogLevel::Trace);

        let mapped = to_forge_logging_config(&settings);
        assert_eq!(mapped.level, LevelFilter::Debug);
        assert_eq!(
            mapped.targets.get("solen_engine"),
            Some(&LevelFilter::Trace)
        );
        assert_eq!(mapped.outputs.len(), 2);
        assert!(matches!(
            mapped.outputs.get(1),
            Some(OutputConfig::File { .. })
        ));
        assert!(mapped.validate().is_ok());
    }
}
