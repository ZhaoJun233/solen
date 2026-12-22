use super::CliError;
use aster_forge_http::{HttpClient, read_reqwest_body_limited};
use clap::{Args, ValueEnum};
use serde_json::{Map, Value, json};
use solen_core::config::{DEFAULT_PORT, EnvOverrides, valid_control_token};
use std::time::Duration;
use url::Url;

const RUNTIME_SCALAR_FIELDS: [&str; 6] = [
    "active_actors",
    "channel_count",
    "provider_count",
    "tool_count",
    "reminders_compiled",
    "reminders_enabled",
];
const SUPPORTED_CIRCUIT_STATES: [&str; 4] = ["closed", "open", "half_open", "unknown"];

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
        let runtime_data = value.get("runtime");
        if runtime_data.is_some_and(|data| !data.is_object()) {
            return Err(bad());
        }
        let mut runtime = Map::new();
        if let Some(data) = runtime_data {
            for key in RUNTIME_SCALAR_FIELDS {
                if let Some(field) = data.get(key).filter(|v| v.is_boolean() || v.is_u64()) {
                    runtime.insert(key.into(), field.clone());
                }
            }
            if let Some(backpressure) = parse_backpressure(data.get("backpressure")) {
                runtime.insert("backpressure".into(), backpressure);
            }
        }
        let rss_kib = parse_rss_kib(runtime_data).map_err(|()| bad())?;
        let token_budget = TokenBudgetSummary::parse(runtime_data).map_err(|()| bad())?;
        let providers = parse_providers(value.get("providers")).ok_or_else(bad)?;
        let channels = parse_channels(value.get("channels")).ok_or_else(bad)?;
        if self.format_is_json() {
            return render_json_summary(
                &value,
                ReadyFlag(ready),
                &mut runtime,
                rss_kib,
                token_budget.as_ref(),
                providers,
                channels,
            );
        }
        let mut fields = vec![format!("solend ready={ready}")];
        fields.extend(runtime.iter().map(|(key, value)| format!("{key}={value}")));
        fields.push(match rss_kib {
            Some(kib) => format!("rss_kib={kib}"),
            None => "rss_kib=N/A".to_owned(),
        });
        fields.push(match &token_budget {
            Some(budget) => format!("token_budget={}", budget.to_text()),
            None => "token_budget=disabled".to_owned(),
        });
        fields.push(format!("providers={}", render_providers(&providers)));
        Ok(fields.join(" "))
    }

    const fn format_is_json(&self) -> bool {
        matches!(self.format, OutputFormat::Json)
    }
}

#[derive(Clone, Copy)]
struct ReadyFlag(bool);

fn render_json_summary(
    value: &Value,
    ready: ReadyFlag,
    runtime: &mut Map<String, Value>,
    rss_kib: Option<u64>,
    token_budget: Option<&TokenBudgetSummary>,
    providers: Vec<Value>,
    channels: Vec<Value>,
) -> Result<String, CliError> {
    runtime.insert("rss_kib".into(), rss_kib.map_or(Value::Null, Value::from));
    runtime.insert(
        "token_budget".into(),
        token_budget.map_or(Value::Null, TokenBudgetSummary::to_json),
    );
    let mut projected = Map::new();
    projected.insert(
        "service".into(),
        Value::String(
            value
                .get("service")
                .and_then(Value::as_str)
                .unwrap_or(solen_core::DAEMON_NAME)
                .to_owned(),
        ),
    );
    if let Some(version) = value.get("version").and_then(Value::as_str) {
        projected.insert("version".into(), Value::String(version.to_owned()));
    }
    if let Some(timestamp) = value.get("timestamp_unix").and_then(Value::as_i64) {
        projected.insert("timestamp_unix".into(), Value::from(timestamp));
    }
    projected.insert("ready".into(), Value::Bool(ready.0));
    let components = parse_components(value.get("components"))
        .map_err(|()| CliError::Status("invalid status response"))?;
    if let Some(components) = components {
        projected.insert("components".into(), Value::Object(components));
    }
    projected.insert("runtime".into(), Value::Object(std::mem::take(runtime)));
    projected.insert("providers".into(), Value::Array(providers));
    projected.insert("channels".into(), Value::Array(channels));
    Ok(Value::Object(projected).to_string())
}

struct TokenBudgetSummary {
    window_utc_day: String,
    daily_limit: u64,
    used_tokens: u64,
    reserved_tokens: u64,
    settled_tokens: u64,
    unresolved_tokens: u64,
    remaining_tokens: u64,
    active_reserved_attempts: u64,
    unresolved_attempts: u64,
    per_turn_max_tokens: Option<u64>,
    max_output_tokens_per_call: Option<u64>,
}

impl TokenBudgetSummary {
    fn parse(runtime: Option<&Value>) -> Result<Option<Self>, ()> {
        let Some(runtime) = runtime else {
            return Ok(None);
        };
        let Some(raw) = runtime.get("token_budget") else {
            return Ok(None);
        };
        if raw.is_null() {
            return Ok(None);
        }
        let object = raw.as_object().ok_or(())?;
        let window_utc_day = object
            .get("window_utc_day")
            .and_then(Value::as_str)
            .ok_or(())?
            .to_owned();
        Ok(Some(Self {
            window_utc_day,
            daily_limit: required_u64(object, "daily_limit")?,
            used_tokens: required_u64(object, "used_tokens")?,
            reserved_tokens: required_u64(object, "reserved_tokens")?,
            settled_tokens: required_u64(object, "settled_tokens")?,
            unresolved_tokens: required_u64(object, "unresolved_tokens")?,
            remaining_tokens: required_u64(object, "remaining_tokens")?,
            active_reserved_attempts: required_u64(object, "active_reserved_attempts")?,
            unresolved_attempts: required_u64(object, "unresolved_attempts")?,
            per_turn_max_tokens: optional_u64(object, "per_turn_max_tokens")?,
            max_output_tokens_per_call: optional_u64(object, "max_output_tokens_per_call")?,
        }))
    }

    fn to_json(&self) -> Value {
        json!({
            "window_utc_day": self.window_utc_day,
            "daily_limit": self.daily_limit,
            "used_tokens": self.used_tokens,
            "reserved_tokens": self.reserved_tokens,
            "settled_tokens": self.settled_tokens,
            "unresolved_tokens": self.unresolved_tokens,
            "remaining_tokens": self.remaining_tokens,
            "active_reserved_attempts": self.active_reserved_attempts,
            "unresolved_attempts": self.unresolved_attempts,
            "per_turn_max_tokens": self.per_turn_max_tokens,
            "max_output_tokens_per_call": self.max_output_tokens_per_call,
        })
    }

    fn to_text(&self) -> String {
        let render_opt =
            |value: Option<u64>| value.map_or_else(|| "unset".to_owned(), |v| v.to_string());
        format!(
            "day={},limit={},used={},reserved={},settled={},unresolved={},remaining={},active_reserved_attempts={},unresolved_attempts={},per_turn_max_tokens={},max_output_tokens_per_call={}",
            self.window_utc_day,
            self.daily_limit,
            self.used_tokens,
            self.reserved_tokens,
            self.settled_tokens,
            self.unresolved_tokens,
            self.remaining_tokens,
            self.active_reserved_attempts,
            self.unresolved_attempts,
            render_opt(self.per_turn_max_tokens),
            render_opt(self.max_output_tokens_per_call),
        )
    }
}

fn required_u64(object: &Map<String, Value>, key: &str) -> Result<u64, ()> {
    object.get(key).and_then(Value::as_u64).ok_or(())
}

fn optional_u64(object: &Map<String, Value>, key: &str) -> Result<Option<u64>, ()> {
    match object.get(key) {
        None => Ok(None),
        Some(value) if value.is_null() => Ok(None),
        Some(value) => value.as_u64().map(Some).ok_or(()),
    }
}

fn parse_rss_kib(runtime: Option<&Value>) -> Result<Option<u64>, ()> {
    let Some(runtime) = runtime else {
        return Ok(None);
    };
    let Some(value) = runtime.get("rss_kib") else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    value.as_u64().map(Some).ok_or(())
}

fn parse_backpressure(raw: Option<&Value>) -> Option<Value> {
    let raw = raw?;
    let object = raw.as_object()?;
    let dropped_turns = object.get("dropped_turns")?.as_u64()?;
    let mailbox_full = object.get("mailbox_full")?.as_u64()?;
    Some(json!({
        "dropped_turns": dropped_turns,
        "mailbox_full": mailbox_full,
    }))
}

fn parse_providers(raw: Option<&Value>) -> Option<Vec<Value>> {
    let Some(raw) = raw else {
        return Some(Vec::new());
    };
    let array = raw.as_array()?;
    let mut providers = Vec::with_capacity(array.len());
    for item in array {
        let object = item.as_object()?;
        let id = object.get("id")?.as_str()?;
        let mut projected = Map::new();
        projected.insert("id".into(), Value::String(id.to_owned()));
        for key in ["kind", "default_model"] {
            if let Some(value) = object.get(key).and_then(Value::as_str) {
                projected.insert(key.into(), Value::String(value.to_owned()));
            }
        }
        if let Some(priority) = object.get("priority").and_then(Value::as_u64) {
            projected.insert("priority".into(), Value::from(priority));
        }
        if let Some(vision) = object.get("supports_vision").and_then(Value::as_bool) {
            projected.insert("supports_vision".into(), Value::Bool(vision));
        }
        let circuit_state = object
            .get("circuit_state")
            .and_then(Value::as_str)
            .filter(|state| SUPPORTED_CIRCUIT_STATES.contains(state))
            .unwrap_or("unknown")
            .to_owned();
        projected.insert("circuit_state".into(), Value::String(circuit_state));
        providers.push(Value::Object(projected));
    }
    Some(providers)
}

fn parse_channels(raw: Option<&Value>) -> Option<Vec<Value>> {
    let Some(raw) = raw else {
        return Some(Vec::new());
    };
    let array = raw.as_array()?;
    let mut channels = Vec::with_capacity(array.len());
    for item in array {
        let object = item.as_object()?;
        let kind = object.get("kind")?.as_str()?;
        let label = object.get("label")?.as_str()?;
        channels.push(json!({"kind": kind, "label": label}));
    }
    Some(channels)
}

fn parse_components(raw: Option<&Value>) -> Result<Option<Map<String, Value>>, ()> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let object = raw.as_object().ok_or(())?;
    let mut components = Map::new();
    for (name, value) in object {
        let ready = value.as_bool().ok_or(())?;
        components.insert(name.clone(), Value::Bool(ready));
    }
    Ok(Some(components))
}

fn render_providers(providers: &[Value]) -> String {
    if providers.is_empty() {
        return "none".to_owned();
    }
    providers
        .iter()
        .filter_map(|provider| {
            let id = provider.get("id")?.as_str()?;
            let state = provider.get("circuit_state")?.as_str()?;
            Some(format!("id={id},circuit_state={state}"))
        })
        .collect::<Vec<_>>()
        .join(";")
}
