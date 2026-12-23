//! Per-generation WebSocket session: pinned connect, Ping/Pong config, fragment dispatch and
//! deadline-bounded binary JSON ACK writing.

use super::super::pbbp2::{
    FRAME_METHOD_CONTROL, FRAME_METHOD_DATA, Frame, HEADER_BIZ_RT, HEADER_TYPE, Header,
    MSG_TYPE_CARD, MSG_TYPE_EVENT, MSG_TYPE_PING, MSG_TYPE_PONG, decode_frame, encode_frame,
};
use super::fragment::{FragmentLimits, FragmentReassembler};
use super::security::{self, EndpointGrant};
use super::{ClientConfig, FeishuWs, FeishuWsAck, FeishuWsEvent, SharedState};
use aster_forge_logging::{debug, info, warn};
use futures_util::{SinkExt, StreamExt};
use solen_core::config::FEISHU_MAX_ACK_TIMEOUT_MS;
use solen_core::ports::MAX_WS_INBOUND_TASKS;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::{Message as WsMessage, WebSocketConfig};
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const CLOSE_MARGIN: Duration = Duration::from_millis(300);
const ACK_CHANNEL_CAPACITY: usize = 64;

pub(crate) struct SessionOutcome {
    pub cancelled: bool,
    pub established: bool,
}

impl SessionOutcome {
    pub(crate) const fn cancelled() -> Self {
        Self {
            cancelled: true,
            established: false,
        }
    }

    pub(crate) const fn failed() -> Self {
        Self {
            cancelled: false,
            established: false,
        }
    }

    const fn disconnected() -> Self {
        Self {
            cancelled: false,
            established: true,
        }
    }
}

enum ConnectError {
    Cancelled,
    Failed { reason: &'static str },
}

enum FrameAction {
    Continue,
    Pong(ClientConfig),
    Close,
}

pub(crate) async fn run_session(
    client: &Arc<FeishuWs>,
    grant: EndpointGrant,
    generation: u64,
    cancel: &CancellationToken,
) -> SessionOutcome {
    let timeout = Duration::from_millis(client.config.ws_connect_timeout_ms);
    let stream = match connect_stream(client, &grant, timeout, cancel).await {
        Ok(stream) => stream,
        Err(ConnectError::Cancelled) => return SessionOutcome::cancelled(),
        Err(ConnectError::Failed { reason }) => {
            warn!(generation, reason, "feishu_ws_connect_failed");
            return SessionOutcome::failed();
        }
    };
    let ready_value = generation.saturating_add(1);
    client
        .state
        .ready_generation
        .store(ready_value, Ordering::Release);
    client.state.connections.fetch_add(1, Ordering::AcqRel);
    info!(generation, "feishu_ws_connected");
    let outcome = session_loop(client, stream, &grant, generation, cancel).await;
    if client
        .state
        .ready_generation
        .compare_exchange(ready_value, 0, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        debug!(generation, "feishu_ws_stale_generation_ready_clear_skipped");
    }
    if outcome.cancelled {
        SessionOutcome::cancelled()
    } else {
        SessionOutcome::disconnected()
    }
}

async fn connect_stream(
    client: &Arc<FeishuWs>,
    grant: &EndpointGrant,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, ConnectError> {
    let config = &client.config;
    let policy = client.policy;
    let addrs = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(ConnectError::Cancelled),
        result = tokio::time::timeout(
            timeout,
            security::resolve_ws_addresses(&grant.ws_url.host, grant.ws_url.port, policy),
        ) => match result {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(_error)) => return Err(ConnectError::Failed { reason: "dns_rejected" }),
            Err(_elapsed) => return Err(ConnectError::Failed { reason: "dns_timeout" }),
        },
    };
    let deadline = Instant::now().checked_add(timeout);
    let mut tcp = None;
    for addr in addrs.iter().take(security::MAX_CONNECT_ADDRESSES) {
        let remaining = deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            break;
        }
        let attempt = tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ConnectError::Cancelled),
            result = tokio::time::timeout(remaining, TcpStream::connect(*addr)) => result,
        };
        if let Ok(Ok(stream)) = attempt {
            if let Err(_error) = stream.set_nodelay(true) {
                warn!("feishu_ws_nodelay_failed");
            }
            tcp = Some(stream);
            break;
        }
    }
    let Some(tcp) = tcp else {
        return Err(ConnectError::Failed {
            reason: "tcp_connect_failed",
        });
    };
    let request = grant
        .ws_url
        .raw
        .as_str()
        .into_client_request()
        .map_err(|_error| ConnectError::Failed {
            reason: "ws_request_invalid",
        })?;
    let mut ws_config = WebSocketConfig::default();
    ws_config.max_frame_size = Some(config.ws_max_frame_bytes);
    ws_config.max_message_size = Some(config.ws_max_frame_bytes);
    let remaining = deadline
        .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
        .unwrap_or(Duration::ZERO)
        .max(Duration::from_millis(1));
    let handshake =
        tokio_tungstenite::client_async_tls_with_config(request, tcp, Some(ws_config), None);
    let (stream, response) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(ConnectError::Cancelled),
        result = tokio::time::timeout(remaining, handshake) => match result {
            Ok(Ok((stream, response))) => (stream, response),
            Ok(Err(_error)) => return Err(ConnectError::Failed { reason: "ws_handshake_failed" }),
            Err(_elapsed) => return Err(ConnectError::Failed { reason: "ws_handshake_timeout" }),
        },
    };
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(ConnectError::Failed {
            reason: "ws_handshake_status",
        });
    }
    Ok(stream)
}

type Outbound = (WsMessage, Instant);

fn control_write(message: WsMessage) -> Outbound {
    let now = Instant::now();
    (message, now.checked_add(WRITE_TIMEOUT).unwrap_or(now))
}

async fn write_message<S>(
    sink: &mut S,
    (message, deadline): Outbound,
    cancel: &CancellationToken,
) -> bool
where
    S: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    if deadline <= Instant::now() {
        return false;
    }
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        result = tokio::time::timeout_at(deadline.into(), sink.send(message)) => {
            matches!(result, Ok(Ok(())))
        }
    }
}

async fn session_loop(
    client: &Arc<FeishuWs>,
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
    grant: &EndpointGrant,
    generation: u64,
    cancel: &CancellationToken,
) -> SessionOutcome {
    let config = &client.config;
    let state = Arc::clone(&client.state);
    let ack_timeout_ms = config.ws_ack_timeout_ms.min(FEISHU_MAX_ACK_TIMEOUT_MS);
    let (mut ws_sink, mut ws_read) = stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Outbound>(ACK_CHANNEL_CAPACITY);
    let session = Session {
        client: Arc::clone(client),
        state: Arc::clone(&state),
        generation,
        max_frame: config.ws_max_frame_bytes,
        ack_timeout_ms,
        out_tx,
        permits: Arc::new(Semaphore::new(MAX_WS_INBOUND_TASKS)),
    };
    let mut fragments = FragmentReassembler::new(FragmentLimits::new(config.ws_max_message_bytes));
    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut heartbeat = Heartbeat::new(
        Duration::from_secs(grant.client_config.ping_interval_secs.max(1)),
        Duration::from_secs(config.ws_pong_timeout_secs),
    );
    let mut outcome = SessionOutcome::disconnected();

    loop {
        while tasks.try_join_next().is_some() {}
        let sleep_until =
            tokio::time::Instant::from_std(heartbeat.next_deadline().max(Instant::now()));
        let timer = tokio::time::sleep_until(sleep_until);
        tokio::pin!(timer);
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                outcome = SessionOutcome::cancelled();
                break;
            }
            maybe_out = out_rx.recv() => {
                let Some(message) = maybe_out else { break; };
                if !write_message(&mut ws_sink, message, cancel).await {
                    break;
                }
            }
            () = &mut timer => {
                fragments.expire(Instant::now());
                if !heartbeat.on_timer(&session, &state, grant.ws_url.service_id, generation) {
                    break;
                }
            }
            frame_res = ws_read.next() => {
                if !handle_read_frame(
                    frame_res,
                    &session,
                    &mut fragments,
                    &mut tasks,
                    &state,
                    &mut heartbeat,
                    generation,
                ) {
                    break;
                }
            }
        }
    }

    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    drop(session);
    if !matches!(
        tokio::time::timeout(CLOSE_MARGIN, ws_sink.send(WsMessage::Close(None))).await,
        Ok(Ok(()))
    ) {
        debug!(generation, "feishu_ws_close_handshake_skipped");
    }
    outcome
}

struct Heartbeat {
    ping_interval: Duration,
    pong_timeout: Duration,
    next_ping_at: Instant,
    pong_deadline: Option<Instant>,
}

impl Heartbeat {
    fn new(ping_interval: Duration, pong_timeout: Duration) -> Self {
        Self {
            ping_interval,
            pong_timeout,
            next_ping_at: Instant::now(),
            pong_deadline: None,
        }
    }

    fn next_deadline(&self) -> Instant {
        self.pong_deadline.unwrap_or(self.next_ping_at)
    }

    fn on_pong(&mut self, updated: &ClientConfig) {
        self.pong_deadline = None;
        self.ping_interval = Duration::from_secs(updated.ping_interval_secs.max(1));
        self.next_ping_at = Instant::now()
            .checked_add(self.ping_interval)
            .unwrap_or_else(Instant::now);
    }

    fn on_timer(
        &mut self,
        session: &Session,
        state: &SharedState,
        service_id: i32,
        generation: u64,
    ) -> bool {
        let now = Instant::now();
        if self.pong_deadline.is_some_and(|deadline| now >= deadline) {
            warn!(generation, "feishu_ws_pong_timeout");
            return false;
        }
        if self.pong_deadline.is_some() || now < self.next_ping_at {
            return true;
        }
        let ping = control_frame(MSG_TYPE_PING, service_id);
        match encode_frame(&ping, session.max_frame) {
            Ok(bytes) => {
                if session
                    .out_tx
                    .try_send(control_write(WsMessage::Binary(bytes.into())))
                    .is_err()
                {
                    warn!(generation, "feishu_ws_ping_queue_full");
                    return false;
                }
                state.pings_sent.fetch_add(1, Ordering::AcqRel);
                self.pong_deadline = Some(now.checked_add(self.pong_timeout).unwrap_or(now));
                self.next_ping_at = now.checked_add(self.ping_interval).unwrap_or(now);
                true
            }
            Err(_error) => {
                warn!(generation, "feishu_ws_ping_encode_failed");
                false
            }
        }
    }
}

fn handle_read_frame(
    frame_res: Option<Result<WsMessage, tokio_tungstenite::tungstenite::Error>>,
    session: &Session,
    fragments: &mut FragmentReassembler,
    tasks: &mut JoinSet<()>,
    state: &SharedState,
    heartbeat: &mut Heartbeat,
    generation: u64,
) -> bool {
    let Some(frame_res) = frame_res else {
        return false;
    };
    match frame_res {
        Ok(WsMessage::Binary(bytes)) => match session.handle_binary(&bytes, fragments, tasks) {
            FrameAction::Continue => true,
            FrameAction::Pong(updated) => {
                state.pongs_received.fetch_add(1, Ordering::AcqRel);
                heartbeat.on_pong(&updated);
                true
            }
            FrameAction::Close => false,
        },
        Ok(WsMessage::Ping(payload)) => {
            if session
                .out_tx
                .try_send(control_write(WsMessage::Pong(payload)))
                .is_err()
            {
                warn!(generation, "feishu_ws_protocol_pong_queue_full");
            }
            true
        }
        Ok(WsMessage::Pong(_)) => true,
        Ok(WsMessage::Close(_)) => false,
        Ok(WsMessage::Text(_) | WsMessage::Frame(_)) => {
            state.bad_frames.fetch_add(1, Ordering::AcqRel);
            true
        }
        Err(_error) => {
            debug!(generation, "feishu_ws_read_error");
            false
        }
    }
}

struct Session {
    client: Arc<FeishuWs>,
    state: Arc<SharedState>,
    generation: u64,
    max_frame: usize,
    ack_timeout_ms: u64,
    out_tx: mpsc::Sender<Outbound>,
    permits: Arc<Semaphore>,
}

#[derive(Clone)]
struct AckMeta {
    seq_id: u64,
    log_id: u64,
    service: i32,
    method: i32,
    headers: Vec<Header>,
    log_id_new: Option<String>,
}

impl AckMeta {
    fn from_frame(frame: &Frame) -> Self {
        Self {
            seq_id: frame.seq_id,
            log_id: frame.log_id,
            service: frame.service,
            method: frame.method,
            headers: frame.headers.clone(),
            log_id_new: frame.log_id_new.clone(),
        }
    }
}

impl Session {
    fn handle_binary(
        &self,
        bytes: &[u8],
        fragments: &mut FragmentReassembler,
        tasks: &mut JoinSet<()>,
    ) -> FrameAction {
        let frame = match decode_frame(bytes, self.max_frame) {
            Ok(frame) => frame,
            Err(error) => {
                self.state.bad_frames.fetch_add(1, Ordering::AcqRel);
                debug!(
                    generation = self.generation,
                    error = %error,
                    "feishu_ws_frame_decode_failed"
                );
                return FrameAction::Continue;
            }
        };
        if frame.is_control() {
            return self.handle_control(&frame);
        }
        if frame.method != FRAME_METHOD_DATA {
            debug!(
                generation = self.generation,
                method = frame.method,
                "feishu_ws_unknown_method"
            );
            return FrameAction::Continue;
        }
        let kind = frame.header(HEADER_TYPE).unwrap_or_default();
        if kind != MSG_TYPE_EVENT && kind != MSG_TYPE_CARD {
            debug!(generation = self.generation, "feishu_ws_ignored_frame_type");
            return FrameAction::Continue;
        }
        let received = Instant::now();
        let meta = AckMeta::from_frame(&frame);
        match fragments.push(frame, received) {
            Ok(None) => FrameAction::Continue,
            Ok(Some(completed)) => {
                self.dispatch_event(completed, received, tasks);
                FrameAction::Continue
            }
            Err(error) => {
                self.state.fragments_rejected.fetch_add(1, Ordering::AcqRel);
                warn!(
                    generation = self.generation,
                    reason = %error,
                    "feishu_ws_fragment_rejected"
                );
                self.send_ack_now(&meta, &FeishuWsAck::failure(), received);
                FrameAction::Continue
            }
        }
    }

    fn handle_control(&self, frame: &Frame) -> FrameAction {
        match frame.header(HEADER_TYPE) {
            Some(MSG_TYPE_PING) => {
                let pong = Frame {
                    seq_id: frame.seq_id,
                    log_id: frame.log_id,
                    service: frame.service,
                    method: FRAME_METHOD_CONTROL,
                    headers: vec![Header::new(HEADER_TYPE, MSG_TYPE_PONG)],
                    payload: frame.payload.clone(),
                    payload_encoding: None,
                    payload_type: None,
                    log_id_new: frame.log_id_new.clone(),
                };
                match encode_frame(&pong, self.max_frame) {
                    Ok(bytes) => {
                        if self
                            .out_tx
                            .try_send(control_write(WsMessage::Binary(bytes.into())))
                            .is_err()
                        {
                            warn!(generation = self.generation, "feishu_ws_pong_queue_full");
                            return FrameAction::Close;
                        }
                        FrameAction::Continue
                    }
                    Err(_error) => {
                        warn!(generation = self.generation, "feishu_ws_pong_encode_failed");
                        FrameAction::Close
                    }
                }
            }
            Some(MSG_TYPE_PONG) => {
                let payload = frame.payload.clone().unwrap_or_default();
                let Some(value) = super::super::crypto::object(&payload) else {
                    debug!(
                        generation = self.generation,
                        "feishu_ws_pong_payload_invalid"
                    );
                    return FrameAction::Continue;
                };
                let defaults = self.state.live().config;
                match security::parse_client_config(&value, defaults) {
                    Ok(updated) => {
                        self.state.update_live_config(updated);
                        FrameAction::Pong(updated)
                    }
                    Err(_error) => {
                        debug!(
                            generation = self.generation,
                            "feishu_ws_pong_config_invalid"
                        );
                        FrameAction::Continue
                    }
                }
            }
            _ => {
                debug!(
                    generation = self.generation,
                    "feishu_ws_unknown_control_type"
                );
                FrameAction::Continue
            }
        }
    }

    fn dispatch_event(&self, completed: Frame, received: Instant, tasks: &mut JoinSet<()>) {
        let meta = AckMeta::from_frame(&completed);
        let Ok(permit) = Arc::clone(&self.permits).try_acquire_owned() else {
            debug!(generation = self.generation, "feishu_ws_busy_ack");
            self.send_ack_now(&meta, &FeishuWsAck::failure(), received);
            return;
        };
        self.state.events_completed.fetch_add(1, Ordering::AcqRel);
        let handler = Arc::clone(&self.client.deps.handler);
        let state = Arc::clone(&self.state);
        let out_tx = self.out_tx.clone();
        let ack_timeout_ms = self.ack_timeout_ms;
        let max_frame = self.max_frame;
        let generation = self.generation;
        tasks.spawn(async move {
            let _permit: OwnedSemaphorePermit = permit;
            let ack = run_handler(
                handler.as_ref(),
                FeishuWsEvent { frame: completed },
                received,
                ack_timeout_ms,
                &state,
            )
            .await;
            let biz_rt = elapsed_ms(received);
            let Some(bytes) = encode_ack(&meta, &ack, biz_rt, max_frame) else {
                state.acks_failed.fetch_add(1, Ordering::AcqRel);
                warn!(generation, "feishu_ws_ack_encode_failed");
                return;
            };
            let total = Duration::from_millis(ack_timeout_ms);
            let deadline = received.checked_add(total).unwrap_or(received);
            if deliver_ack(&out_tx, bytes, deadline).await {
                let counter = if ack.is_success() {
                    &state.acks_ok
                } else {
                    &state.acks_failed
                };
                counter.fetch_add(1, Ordering::AcqRel);
            } else {
                state.acks_failed.fetch_add(1, Ordering::AcqRel);
                warn!(generation, "feishu_ws_ack_send_failed");
            }
        });
    }

    fn send_ack_now(&self, meta: &AckMeta, ack: &FeishuWsAck, received: Instant) {
        let biz_rt_ms = elapsed_ms(received);
        let deadline = received
            .checked_add(Duration::from_millis(self.ack_timeout_ms))
            .unwrap_or(received);
        let Some(bytes) = encode_ack(meta, ack, biz_rt_ms, self.max_frame) else {
            self.state.acks_failed.fetch_add(1, Ordering::AcqRel);
            warn!(generation = self.generation, "feishu_ws_ack_encode_failed");
            return;
        };
        if self
            .out_tx
            .try_send((WsMessage::Binary(bytes.into()), deadline))
            .is_ok()
        {
            if ack.is_success() {
                self.state.acks_ok.fetch_add(1, Ordering::AcqRel);
            } else {
                self.state.acks_failed.fetch_add(1, Ordering::AcqRel);
            }
        } else {
            self.state.acks_failed.fetch_add(1, Ordering::AcqRel);
            warn!(generation = self.generation, "feishu_ws_ack_queue_full");
        }
    }
}

async fn deliver_ack(out_tx: &mpsc::Sender<Outbound>, bytes: Vec<u8>, deadline: Instant) -> bool {
    matches!(
        tokio::time::timeout_at(
            deadline.into(),
            out_tx.send((WsMessage::Binary(bytes.into()), deadline))
        )
        .await,
        Ok(Ok(()))
    )
}

async fn run_handler(
    handler: &dyn super::FeishuWsEventHandler,
    event: FeishuWsEvent,
    received: Instant,
    ack_timeout_ms: u64,
    state: &SharedState,
) -> FeishuWsAck {
    let total = Duration::from_millis(ack_timeout_ms);
    let margin_ms = ack_timeout_ms.checked_div(5).unwrap_or(100).clamp(50, 250);
    let handler_budget = total.saturating_sub(Duration::from_millis(margin_ms));
    let remaining = handler_budget.saturating_sub(received.elapsed());
    let mut ack = if remaining.is_zero() {
        state.ack_timeouts.fetch_add(1, Ordering::AcqRel);
        FeishuWsAck::failure()
    } else {
        match tokio::time::timeout(remaining, handler.handle_event(event)).await {
            Ok(ack) => ack,
            Err(_elapsed) => {
                state.ack_timeouts.fetch_add(1, Ordering::AcqRel);
                FeishuWsAck::failure()
            }
        }
    };
    if ack.code != 200 {
        ack.code = 500;
    }
    ack
}

fn elapsed_ms(received: Instant) -> u64 {
    u64::try_from(received.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn control_frame(kind: &str, service_id: i32) -> Frame {
    Frame {
        seq_id: 0,
        log_id: 0,
        service: service_id,
        method: FRAME_METHOD_CONTROL,
        headers: vec![Header::new(HEADER_TYPE, kind)],
        ..Frame::default()
    }
}

fn build_ack_frame(meta: &AckMeta, ack: &FeishuWsAck, biz_rt_ms: u64) -> Frame {
    let mut headers: Vec<Header> = meta
        .headers
        .iter()
        .filter(|header| header.key != HEADER_BIZ_RT)
        .cloned()
        .collect();
    headers.push(Header::new(HEADER_BIZ_RT, biz_rt_ms.to_string()));
    let mut header_map = serde_json::Map::new();
    for header in &ack.headers {
        header_map.insert(
            header.key.clone(),
            serde_json::Value::String(header.value.clone()),
        );
    }
    let payload = serde_json::json!({
        "code": ack.code,
        "headers": serde_json::Value::Object(header_map),
        "data": ack.data,
    });
    Frame {
        seq_id: meta.seq_id,
        log_id: meta.log_id,
        service: meta.service,
        method: meta.method,
        headers,
        payload_encoding: None,
        payload_type: None,
        payload: Some(payload.to_string().into_bytes()),
        log_id_new: meta.log_id_new.clone(),
    }
}

fn encode_ack(
    meta: &AckMeta,
    ack: &FeishuWsAck,
    biz_rt_ms: u64,
    max_frame: usize,
) -> Option<Vec<u8>> {
    let frame = build_ack_frame(meta, ack, biz_rt_ms);
    match encode_frame(&frame, max_frame) {
        Ok(bytes) => Some(bytes),
        Err(_error) => {
            let fallback = build_ack_frame(meta, &FeishuWsAck::failure(), biz_rt_ms);
            encode_frame(&fallback, max_frame).ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_pong_suppresses_earlier_ping_timer() {
        let mut heartbeat = Heartbeat::new(Duration::from_secs(1), Duration::from_secs(10));
        let deadline = heartbeat
            .next_ping_at
            .checked_add(heartbeat.pong_timeout)
            .expect("deadline");
        heartbeat.pong_deadline = Some(deadline);
        assert_eq!(heartbeat.next_deadline(), deadline);
    }
    #[tokio::test]
    async fn expired_ack_is_never_written() {
        let mut sink = futures_util::sink::drain().sink_map_err(|never| match never {});
        assert!(
            !write_message(
                &mut sink,
                (WsMessage::Binary(Vec::new().into()), Instant::now()),
                &CancellationToken::new()
            )
            .await
        );
    }
}
