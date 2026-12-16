use super::CliError;
use aster_forge_http::{HttpClient, read_reqwest_body_limited};
use clap::{Args, ValueEnum};
use serde_json::{Value, json};
use solen_core::config::{DEFAULT_PORT, EnvOverrides, valid_control_token};
use std::time::Duration;
use url::Url;

/// Select a public probe or authenticated control status.
#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
pub enum StatusProbeMode {
    /// Redacted operator snapshot.
    Status,
    /// Public liveness check.
    Healthz,
    /// Public subsystem readiness check.
    Readyz,
}
/// CLI output encoding.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum OutputFormat {
    /// Concise human-readable summary.
    Text,
    /// Machine-readable JSON.
    Json,
}
/// Daemon probe options. Credentials are passed by environment variable name only.
#[derive(Debug, Args)]
pub struct StatusArgs {
    /// HTTP(S) base URL. Defaults to loopback on `SOLEN_PORT`.
    #[arg(long)]
    url: Option<String>,
    /// Probe mode.
    #[arg(long, value_enum, default_value = "status")]
    probe: StatusProbeMode,
    /// Environment variable holding the status bearer credential.
    #[arg(long, default_value = "SOLEN_CONTROL_TOKEN")]
    token_env: String,
    /// Overall request deadline in milliseconds.
    #[arg(long,default_value_t=3000,value_parser=clap::value_parser!(u64).range(200..=30000))]
    timeout_ms: u64,
    /// Output encoding.
    #[arg(long, value_enum, default_value = "text")]
    format: OutputFormat,
}
impl StatusArgs {
    fn endpoint(&self, env: &EnvOverrides) -> Result<Url, CliError> {
        let raw = if let Some(url) = &self.url {
            url.clone()
        } else {
            let port = env
                .port
                .as_deref()
                .map(|v| v.trim().parse::<u16>())
                .transpose()
                .map_err(|_err| CliError::Status("invalid SOLEN_PORT"))?
                .unwrap_or(DEFAULT_PORT);
            format!("http://127.0.0.1:{port}")
        };
        let invalid =
            CliError::Status("expected an HTTP(S) base URL without credentials, query or fragment");
        let Ok(mut url) = Url::parse(&raw) else {
            return Err(invalid);
        };
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid);
        }
        let endpoint = match self.probe {
            StatusProbeMode::Status => "api/v1/status",
            StatusProbeMode::Healthz => "healthz",
            StatusProbeMode::Readyz => "readyz",
        };
        url.set_path(&format!("{}/{endpoint}", url.path().trim_end_matches('/')));
        Ok(url)
    }
    pub(super) async fn request(&self, env: &EnvOverrides) -> Result<String, CliError> {
        let url = self.endpoint(env)?;
        let timeout = Duration::from_millis(self.timeout_ms);
        // AsterForge disables redirects. Also bypass ambient proxies for operator credentials.
        let client = HttpClient::builder()
            .no_proxy()
            .connect_timeout(timeout)
            .read_timeout(timeout)
            .timeout(timeout)
            .build()
            .map_err(|_err| CliError::Status("HTTP client unavailable"))?;
        let mut request = client.get(url.as_str());
        let token = if self.probe == StatusProbeMode::Status {
            let token = if self.token_env == "SOLEN_CONTROL_TOKEN" {
                env.control_token.clone()
            } else {
                std::env::var(&self.token_env).ok()
            }
            .filter(|v| valid_control_token(v))
            .ok_or(CliError::Status(
                "missing or invalid control token in --token-env",
            ))?;
            request = request.bearer_auth(&token);
            Some(token)
        } else {
            None
        };
        let response = request
            .send()
            .await
            .map_err(|_err| CliError::Status("connection failed or timed out"))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(CliError::HttpStatus(response.status().as_u16()));
        }
        let bytes = read_reqwest_body_limited(response, 1_048_576)
            .await
            .map_err(|_err| CliError::Status("response too large or unreadable"))?;
        let output = if self.probe == StatusProbeMode::Status {
            self.summary(&bytes)?
        } else {
            let probe = if self.probe == StatusProbeMode::Healthz {
                "healthz"
            } else {
                "readyz"
            };
            match self.format {
                OutputFormat::Text => format!("{probe} ok"),
                OutputFormat::Json => json!({"probe":probe,"status":"ok"}).to_string(),
            }
        };
        if token.is_some_and(|v| output.contains(&v)) {
            return Err(CliError::Status("unsafe response"));
        }
        Ok(output)
    }
    fn summary(&self, bytes: &[u8]) -> Result<String, CliError> {
        let bad = || CliError::Status("invalid status response");
        let value: Value = serde_json::from_slice(bytes).map_err(|_err| bad())?;
        let ready = value
            .get("ready")
            .and_then(Value::as_bool)
            .ok_or_else(bad)?;
        let mut runtime = serde_json::Map::new();
        if let Some(data) = value.get("runtime") {
            for key in [
                "active_actors",
                "channel_count",
                "provider_count",
                "tool_count",
                "reminders_compiled",
                "reminders_enabled",
            ] {
                if let Some(field) = data.get(key).filter(|v| v.is_boolean() || v.is_u64()) {
                    runtime.insert(key.into(), field.clone());
                }
            }
        }
        Ok(match self.format {
            OutputFormat::Json => {
                json!({"service":solen_core::DAEMON_NAME,"ready":ready,"runtime":runtime})
                    .to_string()
            }
            OutputFormat::Text => {
                let mut fields = vec![format!("solend ready={ready}")];
                fields.extend(runtime.iter().map(|(key, value)| format!("{key}={value}")));
                fields.join(" ")
            }
        })
    }
}
