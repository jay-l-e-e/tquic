use crate::constants::client::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt, StreamExt, channel::mpsc};
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Token, Waker};
use url::Url;

use crate::PacketSendHandler;
use crate::h3::connection::{Http3Connection, Http3Priority};
use crate::h3::{Header, Http3Config, Http3Error, Http3Event, NameValue};
use crate::socket::EcnSocket;
use crate::tls::SESSIONS_PER_SERVER;
use crate::{
  AsynchronousCertificateVerifier, CertCompressionAlgorithm,
  CertificateVerifier, CongestionControlAlgorithm,
};
use crate::{Config, Endpoint, MultipathAlgorithm};
use crate::{Connection, PacketInfo, TlsConfig, TransportHandler};

mod headers;
#[cfg(test)]
mod loopback_tests;
mod resolver;
mod response;

pub use headers::check_response_field;
use headers::{
  build_headers, build_response_headers, check_request, read_content_length,
  read_request_priority, read_status, status_text,
};
pub use response::{Response, ResponseHead};
mod resumption;

use resumption::{Record, Resumption};

type AnyError<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFailure {
  InvalidRequest(String),
  Unprocessed(String),
  Rejected(String),
  Failed(String),
  Interrupted(String),
  Oversized(usize),
}

impl std::fmt::Display for RequestFailure {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      RequestFailure::InvalidRequest(reason) => write!(formatter, "{reason}"),
      RequestFailure::Unprocessed(reason) => {
        write!(
          formatter,
          "the server did not process the request: {reason}"
        )
      }
      RequestFailure::Rejected(reason) => {
        write!(
          formatter,
          "the server rejected the request without processing it: {reason}"
        )
      }
      RequestFailure::Failed(reason) => write!(formatter, "{reason}"),
      RequestFailure::Interrupted(reason) => {
        write!(formatter, "the response was cut after it began: {reason}")
      }
      RequestFailure::Oversized(limit) => {
        write!(formatter, "the response body is larger than {limit} bytes")
      }
    }
  }
}

impl std::error::Error for RequestFailure {}

#[derive(Clone)]
pub struct ClientProtocolOptions {
  pub enable_early_data: bool,
  pub certificate_compression: Vec<CertCompressionAlgorithm>,
  pub disable_stateless_reset: bool,
  pub congestion_control: CongestionControlAlgorithm,
  pub max_concurrent_conns: Option<u32>,
  pub max_concurrent_requests: Option<u64>,
  pub alpn: Option<Vec<String>>,
  pub initial_max_streams_bidi: Option<u64>,
  pub initial_max_streams_uni: Option<u64>,
  pub initial_max_data: Option<u64>,
  pub initial_max_stream_data_bidi_local: Option<u64>,
  pub initial_max_stream_data_bidi_remote: Option<u64>,
  pub initial_max_stream_data_uni: Option<u64>,
  pub initial_congestion_window: Option<u64>,
  pub min_congestion_window: Option<u64>,
  pub enable_multipath: Option<bool>,
  pub multipath_algorithm: MultipathAlgorithm,
  pub active_connection_id_limit: Option<u64>,
  pub recv_udp_payload_size: Option<u16>,
  pub send_udp_payload_size: Option<usize>,
  pub handshake_timeout: Option<u64>,
  pub idle_timeout: Option<u64>,
  pub idle_timeout_before_handshake: Option<u64>,
  pub initial_rtt: Option<u64>,
  pub pto_linear_factor: Option<u64>,
  pub max_pto: Option<u64>,
  pub cid_len: Option<usize>,
  pub send_batch_size: Option<usize>,
  pub disable_encryption: Option<bool>,
  pub root_certificates: Option<String>,
  pub root_certificates_pem: Option<Vec<u8>>,
  pub requested_trust_anchors: Option<Vec<u8>>,
  pub ech_config_list: Option<Vec<u8>>,
  pub certificate_verifier_scope: Option<&'static str>,
  pub certificate_verifier: Option<CertificateVerifier>,
  pub asynchronous_certificate_verifier:
    Option<AsynchronousCertificateVerifier>,
  pub response_body_limit: Option<usize>,
}

impl Default for ClientProtocolOptions {
  fn default() -> Self {
    Self {
      enable_early_data: true,
      certificate_compression: vec![CertCompressionAlgorithm::Brotli],
      disable_stateless_reset: false,
      congestion_control: CongestionControlAlgorithm::Bbr,
      max_concurrent_conns: Some(1),
      max_concurrent_requests: Some(100),
      alpn: Some(vec!["h3".to_string()]),
      initial_max_streams_bidi: None,
      initial_max_streams_uni: None,
      initial_max_data: None,
      initial_max_stream_data_bidi_local: None,
      initial_max_stream_data_bidi_remote: None,
      initial_max_stream_data_uni: None,
      initial_congestion_window: Some(32),
      min_congestion_window: Some(4),
      enable_multipath: None,
      multipath_algorithm: MultipathAlgorithm::MinRtt,
      active_connection_id_limit: Some(2),
      recv_udp_payload_size: Some(1472),
      send_udp_payload_size: Some(1250),
      handshake_timeout: Some(10000),
      idle_timeout: Some(30000),
      idle_timeout_before_handshake: Some(5000),
      initial_rtt: Some(333),
      pto_linear_factor: Some(10),
      max_pto: Some(10000),
      cid_len: Some(8),
      send_batch_size: Some(1),
      disable_encryption: None,
      root_certificates: None,
      root_certificates_pem: None,
      requested_trust_anchors: None,
      ech_config_list: None,
      certificate_verifier_scope: None,
      certificate_verifier: None,
      asynchronous_certificate_verifier: None,
      response_body_limit: Some(DECODED_BODY_LIMIT as usize),
    }
  }
}

#[derive(Clone)]
pub struct RequestOptions<K: AsRef<str> = String, V: AsRef<str> = String> {
  pub method: HttpMethod,
  pub headers: Option<Vec<(K, V)>>,
  pub body: Option<Vec<u8>>,
}

impl<K: AsRef<str>, V: AsRef<str>> Default for RequestOptions<K, V> {
  fn default() -> Self {
    Self {
      method: HttpMethod::Get,
      headers: None,
      body: None,
    }
  }
}

impl RequestOptions<String, String> {
  pub fn new(method: HttpMethod) -> Self {
    Self {
      method,
      headers: None,
      body: None,
    }
  }

  pub fn with_headers<N: AsRef<str>, V: AsRef<str>>(
    mut self,
    headers: Vec<(N, V)>,
  ) -> Self {
    self.headers = Some(
      headers
        .into_iter()
        .map(|(k, v)| (k.as_ref().to_string(), v.as_ref().to_string()))
        .collect(),
    );
    self
  }

  pub fn with_body(mut self, body: Vec<u8>) -> Self {
    self.body = Some(body);
    self
  }
}

#[derive(Clone)]
pub enum HttpMethod {
  Get,
  Head,
  Post,
  Put,
  Delete,
  Options,
  Trace,
  Patch,
  Extension(String),
}

impl HttpMethod {
  pub fn as_str(&self) -> &str {
    match self {
      HttpMethod::Get => "GET",
      HttpMethod::Head => "HEAD",
      HttpMethod::Post => "POST",
      HttpMethod::Put => "PUT",
      HttpMethod::Delete => "DELETE",
      HttpMethod::Options => "OPTIONS",
      HttpMethod::Trace => "TRACE",
      HttpMethod::Patch => "PATCH",
      HttpMethod::Extension(token) => token,
    }
  }

  fn check_safe(&self) -> bool {
    matches!(
      self,
      HttpMethod::Get | HttpMethod::Head | HttpMethod::Options
    )
  }
}

struct RequestPlan {
  headers: Vec<Header>,
  priority: Option<Http3Priority>,
  body: Bytes,
}

struct Exchange {
  last_progress: Instant,
  use_lossy_header_values: bool,
  plan: Option<RequestPlan>,
  resendable_plan: Option<RequestPlan>,
  stream_id: Option<u64>,
  response_headers: serde_json::Value,
  response_body: Vec<u8>,
  response_status: Option<u16>,
  expected_body_length: Option<u64>,
  is_head_request: bool,
  early_hint_bytes: usize,
  early_hints: Vec<Vec<Header>>,
  pending_body: Option<Bytes>,
  error: Option<String>,
  is_finished: bool,
  is_request_sent: bool,
  is_unprocessed: bool,
  is_rejected: bool,
  is_oversized: bool,
  has_message_error: bool,
  is_head_taken: bool,
  can_send_early_data: bool,
}

impl Exchange {
  fn check_waiting_for_handshake(&self, is_early_data_usable: bool) -> bool {
    is_early_data_usable && !self.can_send_early_data
  }

  fn check_rejected_as_too_early(&self, is_early_data_accepted: bool) -> bool {
    self.response_status == Some(TOO_EARLY_STATUS)
      && self.can_send_early_data
      && is_early_data_accepted
      && self.resendable_plan.is_some()
  }

  fn handle_too_early(&mut self, is_draining: bool) {
    self.prepare_resend_without_early_data();
    if is_draining {
      self.is_unprocessed = true;
      self.fail("the server is draining before the retry".into());
    }
  }

  fn prepare_resend_without_early_data(&mut self) {
    self.plan = self.resendable_plan.take();
    self.response_headers = serde_json::Value::Null;
    self.response_body.clear();
    self.pending_body = None;
    self.early_hints.clear();
    self.early_hint_bytes = 0;
    self.expected_body_length = None;
    self.response_status = None;
    self.is_head_taken = false;
    self.is_request_sent = false;
    self.can_send_early_data = false;
  }

  fn build_response(self, decoded_body_limit: Option<usize>) -> Response {
    let status = self.response_status.unwrap_or(0);

    Response {
      status,
      status_text: status_text(status).to_string(),
      headers: self.response_headers,
      body: self.response_body,
      decoded_body_limit,
      is_head_request: self.is_head_request,
    }
  }

  fn receive_headers(&mut self, headers: Vec<Header>) {
    let is_trailer = self.response_status.is_some();
    let fields = if is_trailer {
      &headers[..]
    } else {
      headers.get(1..).unwrap_or_default()
    };
    let check_field = if self.use_lossy_header_values {
      headers::check_response_field_bytes
    } else {
      check_response_field
    };
    if !fields.iter().all(check_field) {
      self.reject_message("invalid response field".into());
      return;
    }
    if is_trailer {
      if headers.iter().any(|header| {
        header.name().starts_with(b":") || header.name() == b"content-length"
      }) {
        self.reject_message("invalid response trailers".into());
      }
      return;
    }
    let Some(status) = read_status(&headers) else {
      self.reject_message("invalid response status".into());
      return;
    };
    if (INFORMATIONAL_STATUSES.contains(&status) || status == 204)
      && fields.iter().any(|field| field.name() == b"content-length")
    {
      self.reject_message("unexpected content length".into());
      return;
    }
    if status == EARLY_HINTS_STATUS {
      let size = headers
        .iter()
        .map(|header| header.name().len() + header.value().len() + 32)
        .sum::<usize>();
      self.early_hint_bytes = self.early_hint_bytes.saturating_add(size);
      if self.early_hint_bytes > CHROMIUM_MAX_FIELD_SECTION_SIZE as usize {
        self.reject_message("too many early hints".into());
        return;
      }
      self.early_hints.push(headers);
    } else if !INFORMATIONAL_STATUSES.contains(&status) {
      self.last_progress = Instant::now();
      let mut length = None;
      for header in headers
        .iter()
        .filter(|header| header.name() == b"content-length")
      {
        let Some(value) = read_content_length(header.value()) else {
          self.reject_message("invalid content length".into());
          return;
        };
        if length.is_some_and(|previous| previous != value) {
          self.reject_message("conflicting content lengths".into());
          return;
        }
        length = Some(value);
      }
      if status == 205 && length.is_some_and(|length| length != 0) {
        self.reject_message("unexpected body for reset content".into());
        return;
      }
      self.expected_body_length =
        if self.is_head_request || matches!(status, 204 | 205 | 304) {
          Some(0)
        } else {
          length
        };
      if status != TOO_EARLY_STATUS {
        self.resendable_plan = None;
      }
      self.response_status = Some(status);
      self.response_headers = build_response_headers(&headers);
    }
  }

  fn finish_response(&mut self) {
    if self.response_status.is_none() {
      self.reject_message(
        "the stream ended before a response status arrived".into(),
      );
    } else if self
      .expected_body_length
      .is_some_and(|expected| expected != self.response_body.len() as u64)
    {
      self.reject_message("response body length mismatch".into());
    } else {
      self.is_finished = true;
    }
  }

  fn take_head(&mut self) -> Option<ResponseHead> {
    let status = self.response_status.filter(|_| !self.is_head_taken)?;

    self.is_head_taken = true;

    Some(ResponseHead {
      status,
      headers: self.response_headers.clone(),
    })
  }

  fn classify_failure(
    &self,
    reason: String,
    response_body_limit: Option<usize>,
  ) -> RequestFailure {
    match response_body_limit {
      Some(limit) if self.is_oversized => RequestFailure::Oversized(limit),
      _ if self.response_status.is_some() => {
        RequestFailure::Interrupted(reason)
      }
      _ if self.is_rejected => RequestFailure::Rejected(reason),
      _ if self.is_unprocessed || !self.is_request_sent => {
        RequestFailure::Unprocessed(reason)
      }
      _ => RequestFailure::Failed(reason),
    }
  }

  fn new(uri: Url, request: RequestOptions<String, String>) -> Self {
    let can_send_early_data = request.method.check_safe();
    let is_head_request = request.method.as_str() == "HEAD";

    Self {
      last_progress: Instant::now(),
      use_lossy_header_values: false,
      plan: Some(RequestPlan {
        headers: build_headers(&uri, &request),
        priority: read_request_priority(&request),
        body: Bytes::from(request.body.unwrap_or_default()),
      }),
      resendable_plan: None,
      stream_id: None,
      response_headers: serde_json::Value::Null,
      response_body: vec![],
      response_status: None,
      expected_body_length: None,
      is_head_request,
      early_hint_bytes: 0,
      early_hints: vec![],
      pending_body: None,
      error: None,
      is_finished: false,
      is_request_sent: false,
      is_unprocessed: false,
      is_rejected: false,
      is_oversized: false,
      has_message_error: false,
      is_head_taken: false,
      can_send_early_data,
    }
  }

  fn reject_message(&mut self, reason: String) {
    self.has_message_error = true;
    self.fail(reason);
  }

  fn fail(&mut self, reason: String) {
    self.plan = None;
    self.resendable_plan = None;
    self.pending_body = None;
    self.error.get_or_insert(reason);
    self.is_finished = true;
  }
}

struct InternalState {
  exchanges: BTreeMap<u64, Exchange>,
  stream_exchanges: BTreeMap<u64, u64>,
  blocked_stream_limit: Option<u64>,
  next_exchange_id: u64,
  http3: Option<Http3Connection>,
  sessions: VecDeque<Vec<u8>>,
  address_token: Option<Vec<u8>>,
  last_smoothed_rtt_microseconds: Option<u32>,
  current_connection_index: Option<u64>,
  response_body_limit: Option<usize>,
  is_connection_ready: bool,
  is_connection_draining: bool,
  has_completed_handshake: bool,
  has_rejected_early_data: bool,
  is_confirmation_required: bool,
}

impl InternalState {
  fn read_exchange_id(&self, stream_id: u64) -> Option<u64> {
    self.stream_exchanges.get(&stream_id).copied()
  }

  fn new(response_body_limit: Option<usize>) -> Self {
    Self {
      exchanges: BTreeMap::new(),
      stream_exchanges: BTreeMap::new(),
      blocked_stream_limit: None,
      next_exchange_id: 0,
      http3: None,
      sessions: VecDeque::new(),
      address_token: None,
      last_smoothed_rtt_microseconds: None,
      current_connection_index: None,
      response_body_limit,
      is_connection_ready: false,
      is_connection_draining: false,
      has_completed_handshake: false,
      has_rejected_early_data: false,
      is_confirmation_required: false,
    }
  }

  fn store_session(&mut self, session: Vec<u8>) {
    self.sessions.push_front(session);
    self.sessions.truncate(SESSIONS_PER_SERVER);
  }

  fn reject_early_data(
    &mut self,
    copy_session: impl Fn(&[u8]) -> Option<Vec<u8>>,
  ) {
    if self.has_rejected_early_data {
      return;
    }

    self.has_rejected_early_data = true;
    self.sessions = std::mem::take(&mut self.sessions)
      .into_iter()
      .filter_map(|session| copy_session(&session))
      .collect();
  }

  fn record_smoothed_rtt(&mut self, connection: &Connection) {
    if !connection.is_established() {
      return;
    }

    if let Ok(path) = connection.get_active_path() {
      self.last_smoothed_rtt_microseconds =
        u32::try_from(path.recovery.rtt.smoothed_rtt().as_micros()).ok();
    }
  }

  fn fail_exchange(&mut self, exchange_id: u64, reason: String) {
    if let Some(exchange) = self.exchanges.get_mut(&exchange_id)
      && !exchange.is_finished
    {
      exchange.fail(reason);
    }
  }

  fn fail_open_exchanges(&mut self, reason: &str) {
    self.stream_exchanges.clear();
    for exchange in self
      .exchanges
      .values_mut()
      .filter(|exchange| !exchange.is_finished)
    {
      exchange.stream_id = None;
      exchange.fail(reason.to_string());
    }
  }

  fn flush_pending_body(
    &mut self,
    connection: &mut Connection,
    exchange_id: u64,
  ) {
    let InternalState {
      http3, exchanges, ..
    } = self;
    let Some(exchange) = exchanges.get_mut(&exchange_id) else {
      return;
    };
    let Some(stream_id) = exchange.stream_id else {
      return;
    };

    while let Some(body) = exchange.pending_body.take() {
      let Some(http3) = http3.as_mut() else {
        exchange.pending_body = Some(body);

        return;
      };

      let before = if exchange.is_request_sent {
        0
      } else {
        http3.read_partial_header_bytes(stream_id)
      };

      match http3.send_body(connection, stream_id, body.clone(), true) {
        Ok(written) => {
          if written > 0 {
            exchange.last_progress = Instant::now();
          }
          if written >= body.len() {
            return;
          }
          exchange.pending_body = Some(body.slice(written..));
          if written == 0 {
            let _ = connection.stream_want_write(stream_id, true);
            return;
          }
        }

        Err(Http3Error::NoError) => {
          exchange.is_request_sent = true;
          exchange.last_progress = Instant::now();
          if !body.is_empty() {
            exchange.pending_body = Some(body);
          }
        }

        Err(Http3Error::Done | Http3Error::StreamBlocked) => {
          if !exchange.is_request_sent
            && http3.read_partial_header_bytes(stream_id) > before
          {
            exchange.last_progress = Instant::now();
          }
          exchange.pending_body = Some(body);

          return;
        }

        Err(Http3Error::TransportError(crate::Error::StreamStopped(code)))
          if code == Http3Error::NoError.to_wire()
            || code == Http3Error::RequestRejected.to_wire() =>
        {
          let _ = connection.stream_want_write(stream_id, false);
          return;
        }

        Err(error) => {
          exchange.fail(format!("failed to send body: {error:?}"));
          self.cancel_stream(connection, exchange_id);

          return;
        }
      }
    }
  }

  fn cancel_stream(&mut self, connection: &mut Connection, exchange_id: u64) {
    let InternalState {
      http3, exchanges, ..
    } = self;
    let Some(exchange) = exchanges.get_mut(&exchange_id) else {
      return;
    };
    let Some(stream_id) = exchange.stream_id.take() else {
      return;
    };
    self.stream_exchanges.remove(&stream_id);
    if let Some(http3) = http3.as_mut() {
      if exchange.is_finished
        && exchange.error.is_none()
        && exchange.pending_body.is_none()
        && !connection
          .stream_buffered_len(stream_id)
          .is_ok_and(|length| length > 0)
      {
        let _ = http3.stream_close(connection, stream_id);
        return;
      }

      let code = if exchange.has_message_error {
        Http3Error::MessageError
      } else if exchange.is_oversized {
        Http3Error::ExcessiveLoad
      } else {
        Http3Error::RequestCancelled
      };
      let _ =
        http3.stream_close_with_error(connection, stream_id, code.to_wire());
    }
  }

  fn cancel_open_streams(&mut self, connection: &mut Connection) {
    self.stream_exchanges.clear();
    let Some(http3) = self.http3.as_mut() else {
      return;
    };
    for exchange in self.exchanges.values_mut() {
      if let Some(stream_id) = exchange.stream_id.take() {
        let _ = http3.stream_cancel(connection, stream_id);
      }
    }
  }

  fn reset_connection(&mut self) {
    self.http3 = None;
    self.current_connection_index = None;
    self.blocked_stream_limit = None;
    self.is_connection_ready = false;
    self.is_connection_draining = false;
  }
}

type PollRequest = (
  Instant,
  futures::channel::oneshot::Sender<std::io::Result<()>>,
);

struct PollGuard(Option<Arc<Waker>>);

impl Drop for PollGuard {
  fn drop(&mut self) {
    if let Some(waker) = &self.0 {
      let _ = waker.wake();
    }
  }
}

struct PendingRequest<'a> {
  client: &'a mut Client,
  exchange_id: u64,
}

impl Drop for PendingRequest<'_> {
  fn drop(&mut self) {
    if self
      .client
      .state
      .borrow()
      .exchanges
      .contains_key(&self.exchange_id)
    {
      let _ = self.client.waker.wake();
      self.client.cancel_request(self.exchange_id);
    }
  }
}

async fn wait_for_poll(
  requests: &mut mpsc::Sender<PollRequest>,
  deadline: Instant,
) -> std::io::Result<()> {
  let (sender, receiver) = futures::channel::oneshot::channel();
  requests
    .feed((deadline, sender))
    .await
    .map_err(|_| std::io::Error::other("poll worker stopped"))?;
  receiver
    .await
    .map_err(|_| std::io::Error::other("poll worker stopped"))?
}

type SharedPoll = Arc<Mutex<Option<Poll>>>;

fn poll_events(
  shared: &SharedPoll,
  events: &mut Events,
  wait: impl FnOnce() -> Option<Duration>,
) -> std::io::Result<()> {
  let unavailable = || std::io::Error::other("poll unavailable");
  let mut guard = shared.lock().map_err(|_| unavailable())?;
  let poll = guard.as_mut().ok_or_else(unavailable)?;
  let Some(timeout) = wait() else {
    return Ok(());
  };
  match poll.poll(events, Some(timeout)) {
    Ok(()) => Ok(()),
    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(()),
    Err(error) => {
      *guard = None;
      Err(error)
    }
  }
}

fn run_poll(poll: SharedPoll, mut requests: mpsc::Receiver<PollRequest>) {
  let mut events = Events::with_capacity(POLL_EVENT_CAPACITY);
  while let Some((deadline, sender)) =
    futures::executor::block_on(requests.next())
  {
    let result = poll_events(&poll, &mut events, || {
      (!sender.is_canceled())
        .then(|| deadline.saturating_duration_since(Instant::now()))
    });
    let _ = sender.send(result);
  }
}

pub struct Client {
  endpoint: Endpoint,
  origin: Option<url::Origin>,
  resumption: Resumption,
  remote: Option<SocketAddr>,
  max_concurrent_requests: Option<u64>,
  config: Config,
  socket_ipv4: Option<EcnSocket>,
  socket_ipv6: Option<EcnSocket>,
  state: Rc<RefCell<InternalState>>,
  receive_buffer: Vec<u8>,
  poll: SharedPoll,
  events: Events,
  poll_requests: Option<mpsc::Sender<PollRequest>>,
  waker: Arc<Waker>,
}

impl Client {
  pub fn read_waker(&self) -> Arc<Waker> {
    self.waker.clone()
  }

  pub fn read_timeout(&self) -> Option<Duration> {
    self.endpoint.timeout()
  }

  pub fn read_smoothed_rtt(&mut self) -> Option<Duration> {
    let index = self.state.borrow().current_connection_index;

    if let Some(connection) =
      index.and_then(|index| self.endpoint.conn_get_mut(index))
    {
      self.state.borrow_mut().record_smoothed_rtt(connection);
    }

    self
      .state
      .borrow()
      .last_smoothed_rtt_microseconds
      .map(|microseconds| Duration::from_micros(u64::from(microseconds)))
  }

  pub fn check_handshake_completed(&self) -> bool {
    self.state.borrow().has_completed_handshake
  }

  pub fn check_resumed(&mut self) -> bool {
    let index = self.state.borrow().current_connection_index;

    index
      .and_then(|index| self.endpoint.conn_get_mut(index))
      .is_some_and(|connection| connection.is_resumed())
  }

  pub fn check_in_early_data(&mut self) -> bool {
    let state = self.state.borrow();
    if !state.is_connection_ready {
      return false;
    }
    let index = state.current_connection_index;

    index
      .and_then(|index| self.endpoint.conn_get_mut(index))
      .is_some_and(|connection| connection.is_in_early_data())
  }

  pub fn check_early_data_rejected(&mut self) -> bool {
    let (index, has_rejected_early_data) = {
      let state = self.state.borrow();

      (
        state.current_connection_index,
        state.has_rejected_early_data,
      )
    };

    has_rejected_early_data
      || index
        .and_then(|index| self.endpoint.conn_get_mut(index))
        .is_some_and(|connection| connection.check_early_data_rejected())
  }

  pub fn copy_session_without_early_data(
    &mut self,
    session: &[u8],
  ) -> Option<Vec<u8>> {
    let tls_config = self.config.tls_config_selector.as_ref()?.get_default()?;

    self.resumption.copy_session(session, |payload| {
      crate::connection::copy_session_without_early_data(
        payload,
        |tls_session| tls_config.copy_session_without_early_data(tls_session),
      )
      .ok()
    })
  }

  pub fn check_open(&self) -> bool {
    self.state.borrow().current_connection_index.is_some()
  }

  pub fn check_idle(&self) -> bool {
    self.state.borrow().exchanges.is_empty()
  }

  pub fn check_usable(&mut self) -> bool {
    let (index, is_connection_draining) = {
      let state = self.state.borrow();

      (state.current_connection_index, state.is_connection_draining)
    };
    let Some(index) = index.filter(|_| !is_connection_draining) else {
      return false;
    };

    self.endpoint.conn_get_mut(index).is_some_and(|connection| {
      !connection.is_draining()
        && !connection.is_closing()
        && !connection.is_closed()
    })
  }

  fn compose_connection_config(&self) -> Option<Config> {
    let smoothed_rtt = self.state.borrow().last_smoothed_rtt_microseconds?;
    let mut config = self.config.clone();

    config
      .set_initial_rtt_estimate(Duration::from_micros(u64::from(smoothed_rtt)));

    Some(config)
  }

  pub fn new(
    protocol_options: Option<ClientProtocolOptions>,
  ) -> AnyError<Self> {
    let protocol_options = protocol_options.unwrap_or_default();

    let mut config = Config::new()?;

    let is_multipath_enabled =
      protocol_options.enable_multipath.unwrap_or(false);
    if is_multipath_enabled && protocol_options.cid_len == Some(0) {
      return Err("multipath requires non-empty connection IDs".into());
    }
    config.set_omit_client_initial_scid(!is_multipath_enabled);
    config.enable_stateless_reset(!protocol_options.disable_stateless_reset);

    if let Some(value) = protocol_options.handshake_timeout {
      config.set_max_handshake_timeout(value);
    }

    if let Some(value) = protocol_options.idle_timeout {
      config.set_max_idle_timeout(value);
    }

    if let Some(value) = protocol_options.idle_timeout_before_handshake {
      config.set_max_idle_timeout_before_handshake(value);
    }

    if let Some(value) = protocol_options.initial_rtt {
      config.set_initial_rtt(value);
    }

    if let Some(value) = protocol_options.pto_linear_factor {
      config.set_pto_linear_factor(value);
    }

    if let Some(value) = protocol_options.max_pto {
      config.set_max_pto(value);
    }

    if let Some(value) = protocol_options.cid_len {
      config.set_cid_len(value);
    }

    if let Some(value) = protocol_options.send_batch_size {
      config.set_send_batch_size(value);
    }

    if let Some(value) = protocol_options.recv_udp_payload_size {
      config.set_recv_udp_payload_size(value);
    }

    if let Some(value) = protocol_options.send_udp_payload_size {
      config.set_send_udp_payload_size(value);
    }

    if let Some(value) = protocol_options.max_concurrent_conns {
      config.set_max_concurrent_conns(value);
    }

    if let Some(value) = protocol_options.initial_max_streams_bidi {
      config.set_initial_max_streams_bidi(value);
    }

    if let Some(value) = protocol_options.initial_max_streams_uni {
      config.set_initial_max_streams_uni(value);
    }

    if let Some(value) = protocol_options.initial_max_data {
      config.set_initial_max_data(value);
    }

    if let Some(value) = protocol_options.initial_max_stream_data_bidi_local {
      config.set_initial_max_stream_data_bidi_local(value);
    }

    if let Some(value) = protocol_options.initial_max_stream_data_bidi_remote {
      config.set_initial_max_stream_data_bidi_remote(value);
    }

    if let Some(value) = protocol_options.initial_max_stream_data_uni {
      config.set_initial_max_stream_data_uni(value);
    }

    config
      .set_congestion_control_algorithm(protocol_options.congestion_control);

    if let Some(value) = protocol_options.initial_congestion_window {
      config.set_initial_congestion_window(value);
    }

    if let Some(value) = protocol_options.min_congestion_window {
      config.set_min_congestion_window(value);
    }

    config.enable_multipath(is_multipath_enabled);

    config.set_multipath_algorithm(protocol_options.multipath_algorithm);

    if let Some(value) = protocol_options.active_connection_id_limit {
      config.set_active_connection_id_limit(value);
    }

    if let Some(value) = protocol_options.disable_encryption {
      config.enable_encryption(!value);
    }

    let poll = Poll::new()?;
    let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN)?);
    if protocol_options.certificate_verifier.is_some()
      && protocol_options.asynchronous_certificate_verifier.is_some()
    {
      return Err("choose one certificate verifier".into());
    }
    let mut tls = create_client_tls_config(&protocol_options)?;

    tls.set_verify(true);

    if let Some(requested_trust_anchors) =
      protocol_options.requested_trust_anchors.as_deref()
    {
      tls.set_requested_trust_anchors(requested_trust_anchors)?;
    }

    if let Some(ech_config_list) = protocol_options.ech_config_list.as_deref() {
      tls.set_ech_config_list(ech_config_list);
    }

    if let Some(certificate_verifier) =
      protocol_options.certificate_verifier.clone()
    {
      tls.set_certificate_verifier(certificate_verifier)?;
    }

    if let Some(verifier) =
      protocol_options.asynchronous_certificate_verifier.clone()
    {
      let notified = waker.clone();

      tls.set_asynchronous_certificate_verifier(
        verifier,
        Arc::new(move || {
          notified.wake().ok();
        }),
      )?;
    }

    if !protocol_options.certificate_compression.is_empty() {
      tls.enable_certificate_compression(
        protocol_options.certificate_compression.clone(),
      )?;
    }

    config.set_tls_config(tls);

    let local_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let local_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    let socket_ipv4 = bind_registered_udp(&poll, local_v4, IPV4_SOCKET_TOKEN);
    let socket_ipv6 = bind_registered_udp(&poll, local_v6, IPV6_SOCKET_TOKEN);
    if let (Err(ipv4), Err(ipv6)) = (&socket_ipv4, &socket_ipv6) {
      return Err(
        format!(
          "UDP bind or registration failed for IPv4 ({ipv4}) and IPv6 ({ipv6})"
        )
        .into(),
      );
    }
    let (socket_ipv4, socket_ipv6) = (socket_ipv4.ok(), socket_ipv6.ok());
    let state = Rc::new(RefCell::new(InternalState::new(
      protocol_options.response_body_limit,
    )));
    let handler = ClientHandler::new(state.clone());
    let sender = std::rc::Rc::new(UdpSender {
      socket_ipv4: socket_ipv4.as_ref().map(|socket| socket.udp_socket.clone()),
      socket_ipv6: socket_ipv6.as_ref().map(|socket| socket.udp_socket.clone()),
    });
    let endpoint =
      Endpoint::new(Box::new(config.clone()), Box::new(handler), sender);

    Ok(Self {
      endpoint,
      origin: None,
      resumption: Resumption::new(&protocol_options),
      remote: None,
      max_concurrent_requests: protocol_options.max_concurrent_requests,
      config,
      socket_ipv4,
      socket_ipv6,
      state,
      receive_buffer: vec![0u8; RECEIVE_BUFFER_SIZE],
      poll: Arc::new(Mutex::new(Some(poll))),
      events: Events::with_capacity(POLL_EVENT_CAPACITY),
      poll_requests: None,
      waker,
    })
  }

  fn connect(&mut self, uri: &Url, remote: SocketAddr) -> AnyError<()> {
    if remote.ip().to_canonical().is_unspecified() || remote.port() == 0 {
      return Err("invalid remote address".into());
    }
    let server_name = uri.host_str().map(|host| host.trim_matches(['[', ']']));

    let local_address = if remote.is_ipv4() {
      let socket = self
        .socket_ipv4
        .as_ref()
        .ok_or_else(|| "no ipv4 socket".to_string())?;
      socket.udp_socket.local_addr()?
    } else {
      let socket = self
        .socket_ipv6
        .as_ref()
        .ok_or_else(|| "no ipv6 socket".to_string())?;
      socket.udp_socket.local_addr()?
    };

    let (session, mut address_token) = {
      let mut state = self.state.borrow_mut();

      if !self.resumption.check_and_bind(&uri.origin()) {
        state.sessions.clear();
        state.address_token = None;
      }
      (state.sessions.pop_front(), state.address_token.take())
    };
    let config = self.compose_connection_config();

    let connection_index = loop {
      match self.endpoint.connect(
        local_address,
        remote,
        server_name,
        session.as_deref(),
        address_token.as_deref(),
        config.as_ref(),
      ) {
        Ok(index) => break index,
        Err(crate::Error::InvalidToken) if address_token.is_some() => {
          address_token = None;
        }
        Err(error) => {
          let mut state = self.state.borrow_mut();
          if let Some(session) = session {
            state.store_session(session);
          }
          state.address_token = address_token;
          return Err(error.into());
        }
      }
    };

    let mut state = self.state.borrow_mut();

    self.origin = Some(uri.origin());
    self.remote = Some(remote);
    state.current_connection_index = Some(connection_index);
    state.has_completed_handshake = false;
    state.has_rejected_early_data = false;

    Ok(())
  }

  fn read_socket(&mut self) -> AnyError<()> {
    for socket in [&self.socket_ipv4, &self.socket_ipv6].into_iter().flatten() {
      for index in 0..POLL_EVENT_CAPACITY {
        if index + 1 == POLL_EVENT_CAPACITY {
          self.waker.wake()?;
        }
        match socket.receive_from(&mut self.receive_buffer) {
          Ok((read_length, remote_address, ecn_codepoint)) => {
            let packet_info = PacketInfo {
              src: remote_address,
              dst: socket.udp_socket.local_addr()?,
              time: Instant::now(),
              ecn_codepoint,
            };

            match self
              .endpoint
              .recv(&mut self.receive_buffer[..read_length], &packet_info)
            {
              Ok(())
              | Err(
                crate::Error::Done
                | crate::Error::BufferTooShort
                | crate::Error::UnknownVersion
                | crate::Error::InvalidPacket
                | crate::Error::CryptoFail,
              ) => {}
              Err(error) => return Err(error.into()),
            }
          }

          Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
          Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            continue;
          }

          Err(error)
            if error.kind() == std::io::ErrorKind::ConnectionReset
              || error.kind() == std::io::ErrorKind::Interrupted =>
          {
            continue;
          }

          Err(error) => return Err(Box::new(error)),
        }
      }
    }

    Ok(())
  }

  fn clear_rejected_early_data(&mut self) {
    let Some(index) = self.state.borrow().current_connection_index else {
      return;
    };
    let Some(connection) = self
      .endpoint
      .conn_get_mut(index)
      .filter(|connection| connection.check_early_data_rejected())
    else {
      return;
    };

    self.state.borrow_mut().reject_early_data(|session| {
      connection.copy_session_without_early_data(session).ok()
    });
  }

  fn collect_received_sessions(&mut self) {
    self.clear_rejected_early_data();

    let Some(index) = self.state.borrow().current_connection_index else {
      return;
    };
    let sessions = self
      .endpoint
      .conn_get_mut(index)
      .map(|connection| connection.take_received_sessions())
      .unwrap_or_default();
    let mut state = self.state.borrow_mut();

    for session in sessions {
      state.store_session(session);
    }
  }

  fn settle_idle_connection(&mut self) -> AnyError<()> {
    if self.state.borrow().current_connection_index.is_some() {
      self.read_socket()?;
      self.endpoint.on_timeout(Instant::now());
      self.endpoint.process_connections()?;
      self.collect_received_sessions();
    }
    Ok(())
  }

  fn start_request_on_connection(
    &mut self,
    connection_index: u64,
    exchange_id: u64,
    can_start: &mut impl FnMut(u64) -> bool,
  ) -> AnyError<()> {
    let state_handle = self.state.clone();

    self
      .endpoint
      .with_connection_mut(connection_index, |connection| {
        let mut state = state_handle.borrow_mut();

        let should_flush_body = {
          let InternalState {
            http3,
            exchanges,
            stream_exchanges,
            ..
          } = &mut *state;
          let Some(exchange) = exchanges.get_mut(&exchange_id) else {
            return;
          };
          let Some(plan) = exchange.plan.take() else {
            return;
          };
          let Some(http3) = http3.as_mut() else {
            exchange.fail("failed to initialize http3".to_string());

            return;
          };

          if !can_start(exchange_id) {
            exchange.fail("request cancelled before transmission".to_owned());
            return;
          }

          let stream_id = match http3.stream_new(connection) {
            Ok(stream_id) => stream_id,

            Err(Http3Error::TransportError(crate::Error::StreamLimitError)) => {
              exchange.plan = Some(plan);
              state.blocked_stream_limit =
                Some(connection.peer_max_streams(true));
              return;
            }

            Err(_) => {
              exchange.fail("failed to open HTTP/3 stream".to_string());

              return;
            }
          };

          if let Some(priority) = plan.priority.as_ref()
            && let Err(error) =
              http3.queue_priority_update(connection, stream_id, priority)
          {
            http3.stream_cancel(connection, stream_id).ok();
            exchange.fail(format!("HTTP/3 priority update failed: {error}"));
            return;
          }

          let has_body = !plan.body.is_empty();

          if !can_start(exchange_id) {
            http3.stream_cancel(connection, stream_id).ok();
            exchange.fail("request cancelled before transmission".to_owned());
            return;
          }

          let is_blocked = match http3.send_headers(
            connection,
            stream_id,
            &plan.headers,
            !has_body,
          ) {
            Ok(()) => false,
            Err(Http3Error::StreamBlocked) => true,
            Err(error) => {
              http3.stream_cancel(connection, stream_id).ok();
              exchange.fail(format!("failed to send headers: {error:?}"));
              return;
            }
          };

          stream_exchanges.insert(stream_id, exchange_id);
          exchange.stream_id = Some(stream_id);
          exchange.is_request_sent = !is_blocked;
          if !is_blocked || http3.read_partial_header_bytes(stream_id) > 0 {
            exchange.last_progress = Instant::now();
          }

          if has_body || is_blocked {
            exchange.pending_body = Some(plan.body.clone());
          }

          if exchange.can_send_early_data && connection.is_in_early_data() {
            exchange.resendable_plan = Some(plan);
          }

          has_body && !is_blocked
        };

        if should_flush_body {
          state.flush_pending_body(connection, exchange_id);
        }
      })?;

    Ok(())
  }

  fn start_planned_requests(
    &mut self,
    can_start: &mut impl FnMut(u64) -> bool,
  ) -> AnyError<()> {
    if !self.check_usable() {
      return Ok(());
    }
    let (connection_index, is_connection_ready, is_confirmation_required) = {
      let state = self.state.borrow();

      (
        state.current_connection_index,
        state.is_connection_ready,
        state.is_confirmation_required,
      )
    };
    let Some(connection_index) =
      connection_index.filter(|_| is_connection_ready)
    else {
      return Ok(());
    };
    let Some(connection) = self.endpoint.conn_get_mut(connection_index) else {
      return Ok(());
    };
    if let Some(limit) = self.state.borrow().blocked_stream_limit
      && connection.peer_max_streams(true) == limit
    {
      return Ok(());
    }
    self.state.borrow_mut().blocked_stream_limit = None;
    let is_in_early_data = connection.is_in_early_data();
    let is_handshake_flight_sent = connection.check_handshake_flight_sent();

    let is_early_data_usable = is_in_early_data && !is_confirmation_required;

    if !is_early_data_usable && !is_handshake_flight_sent {
      return Ok(());
    }

    let planned: Vec<u64> = self
      .state
      .borrow()
      .exchanges
      .iter()
      .filter(|(_, exchange)| {
        !exchange.is_finished
          && exchange.plan.is_some()
          && !exchange.check_waiting_for_handshake(is_early_data_usable)
      })
      .map(|(exchange_id, _)| *exchange_id)
      .collect();

    for exchange_id in planned {
      self.start_request_on_connection(
        connection_index,
        exchange_id,
        can_start,
      )?;
      if self.state.borrow().blocked_stream_limit.is_some() {
        break;
      }
    }

    Ok(())
  }

  fn cancel_stream(&mut self, exchange_id: u64) {
    let Some(index) = self.state.borrow().current_connection_index else {
      return;
    };
    let state_handle = self.state.clone();

    let _ = self.endpoint.with_connection_mut(index, |connection| {
      state_handle
        .borrow_mut()
        .cancel_stream(connection, exchange_id);
    });
  }

  fn expire_exchange(&mut self, exchange_id: u64) -> AnyError<()> {
    let is_open = self
      .state
      .borrow()
      .exchanges
      .get(&exchange_id)
      .is_some_and(|exchange| !exchange.is_finished);

    if is_open {
      self.cancel_stream(exchange_id);
      self
        .state
        .borrow_mut()
        .fail_exchange(exchange_id, "request timeout".to_string());
      self.endpoint.process_connections()?;
    }

    Ok(())
  }

  fn validate_origin(&self, uri: &Url) -> Result<(), RequestFailure> {
    if uri.scheme() != "https"
      || uri.host().is_none()
      || !uri.username().is_empty()
      || uri.password().is_some()
    {
      return Err(RequestFailure::InvalidRequest(
        "invalid HTTPS origin".into(),
      ));
    }
    if self
      .origin
      .as_ref()
      .is_some_and(|origin| *origin != uri.origin())
    {
      return Err(RequestFailure::Unprocessed(
        "client is bound to another origin".into(),
      ));
    }
    Ok(())
  }

  fn check_existing_connection(
    &mut self,
    uri: &Url,
  ) -> Result<bool, RequestFailure> {
    self.validate_origin(uri)?;
    self
      .settle_idle_connection()
      .map_err(|error| RequestFailure::Unprocessed(error.to_string()))?;
    Ok(self.check_usable())
  }

  fn prepare_reconnect(&mut self) -> Result<(), RequestFailure> {
    if !self.check_idle() {
      return Err(RequestFailure::Unprocessed(
        "the connection goes away".to_string(),
      ));
    }

    if self.check_open() {
      self.endpoint.clear_connections();
    }

    Ok(())
  }

  fn settle_connection(
    &mut self,
    uri: &Url,
    remote: Option<SocketAddr>,
  ) -> Result<(), RequestFailure> {
    if self.check_existing_connection(uri)? {
      if remote.is_some() && remote != self.remote {
        return Err(RequestFailure::Unprocessed(
          "connection uses another remote address".into(),
        ));
      }
      return Ok(());
    }

    self.prepare_reconnect()?;

    let remote = match remote {
      Some(remote) => remote,
      None => self.resolve_now(uri)?,
    };

    self
      .connect(uri, remote)
      .map_err(|error| RequestFailure::Unprocessed(error.to_string()))
  }

  pub fn open(
    &mut self,
    uri: &Url,
    remote: SocketAddr,
  ) -> Result<(), RequestFailure> {
    self.settle_connection(uri, Some(remote))
  }

  fn validate_request<N: AsRef<str>, V: AsRef<str>>(
    &self,
    uri: &Url,
    request: &RequestOptions<N, V>,
  ) -> Result<(), RequestFailure> {
    if !check_request(uri, request) {
      return Err(RequestFailure::InvalidRequest(
        "invalid request method, headers or body".into(),
      ));
    }
    if self
      .max_concurrent_requests
      .is_some_and(|limit| self.state.borrow().exchanges.len() as u64 >= limit)
    {
      return Err(RequestFailure::Unprocessed("request limit reached".into()));
    }
    Ok(())
  }

  fn queue_request<N: AsRef<str>, V: AsRef<str>>(
    &mut self,
    uri: &Url,
    request: RequestOptions<N, V>,
  ) -> u64 {
    let owned_headers = request.headers.map(|list| {
      list
        .into_iter()
        .map(|(name, val)| {
          (name.as_ref().to_ascii_lowercase(), val.as_ref().to_string())
        })
        .collect()
    });
    let owned_request = RequestOptions {
      method: request.method,
      headers: owned_headers,
      body: request.body,
    };

    let mut state = self.state.borrow_mut();
    let exchange_id = state.next_exchange_id;

    state.next_exchange_id += 1;
    state
      .exchanges
      .insert(exchange_id, Exchange::new(uri.clone(), owned_request));

    exchange_id
  }

  pub fn use_lossy_response_header_values(&mut self, exchange_id: u64) {
    if let Some(exchange) =
      self.state.borrow_mut().exchanges.get_mut(&exchange_id)
      && exchange.plan.is_some()
    {
      exchange.use_lossy_header_values = true;
    }
  }

  pub fn start_request<N: AsRef<str>, V: AsRef<str>>(
    &mut self,
    uri: &Url,
    request: RequestOptions<N, V>,
  ) -> Result<u64, RequestFailure> {
    self.validate_request(uri, &request)?;
    self.settle_connection(uri, None)?;
    Ok(self.queue_request(uri, request))
  }

  pub fn start_request_on_existing<N: AsRef<str>, V: AsRef<str>>(
    &mut self,
    uri: &Url,
    request: RequestOptions<N, V>,
  ) -> Result<Option<u64>, RequestFailure> {
    self.validate_request(uri, &request)?;
    if !self.check_existing_connection(uri)? {
      return Ok(None);
    }
    Ok(Some(self.queue_request(uri, request)))
  }

  pub fn set_resumption(
    &mut self,
    session: Option<Vec<u8>>,
    address_token: Option<Vec<u8>>,
  ) {
    let mut state = self.state.borrow_mut();

    if session.is_none() && address_token.is_none() {
      state.sessions.clear();
      state.address_token = None;
      if self.origin.is_none() {
        self.resumption.clear();
      }
      return;
    }
    if let Some(data) =
      session.and_then(|data| self.resumption.import(Record::Session, &data))
    {
      state.store_session(data);
    }
    if let Some(token) = address_token
      .and_then(|data| self.resumption.import(Record::AddressToken, &data))
    {
      state.address_token = Some(token);
    }
  }

  pub fn set_confirmation_required(&mut self, is_confirmation_required: bool) {
    self.state.borrow_mut().is_confirmation_required = is_confirmation_required;
  }

  pub fn set_initial_rtt_estimate(&mut self, smoothed_rtt: Option<Duration>) {
    self.state.borrow_mut().last_smoothed_rtt_microseconds =
      smoothed_rtt.and_then(|rtt| u32::try_from(rtt.as_micros()).ok());
  }

  pub fn service(&mut self) -> AnyError<()> {
    self.service_with_request_guard(|_| true)
  }

  pub fn service_with_request_guard(
    &mut self,
    mut can_start: impl FnMut(u64) -> bool,
  ) -> AnyError<()> {
    self.read_socket()?;
    self.endpoint.on_timeout(Instant::now());
    self.endpoint.resume_verified_handshakes();
    self.endpoint.process_connections()?;
    self.collect_received_sessions();
    self.start_planned_requests(&mut can_start)?;
    self.endpoint.process_connections()?;

    Ok(())
  }

  pub fn wait(&mut self, maximum: Duration) -> AnyError<()> {
    let timeout = self
      .endpoint
      .timeout()
      .map_or(maximum, |timeout| timeout.min(maximum));

    poll_events(&self.poll, &mut self.events, || Some(timeout))?;
    Ok(())
  }

  pub fn cancel_request(&mut self, exchange_id: u64) {
    self.cancel_stream(exchange_id);
    self.state.borrow_mut().exchanges.remove(&exchange_id);
  }

  pub fn fail_requests(&mut self, reason: &str) {
    let index = self.state.borrow().current_connection_index;
    if let Some(connection) =
      index.and_then(|index| self.endpoint.conn_get_mut(index))
    {
      self.state.borrow_mut().cancel_open_streams(connection);
    }
    self.state.borrow_mut().fail_open_exchanges(reason);
  }

  pub fn close(&mut self, error_code: u64, reason: &[u8]) -> AnyError<()> {
    let index = self.state.borrow().current_connection_index;
    let connection = index
      .and_then(|index| self.endpoint.conn_get_mut(index))
      .ok_or(crate::Error::Done)?;

    connection.close(false, error_code, reason)?;
    self.endpoint.process_connections()?;

    Ok(())
  }

  async fn poll_async(&mut self, timeout: Duration) -> AnyError<()> {
    if self.poll_requests.is_none() {
      let poll = self.poll.clone();
      let (requests, receiver) = mpsc::channel(0);
      std::thread::Builder::new().spawn(move || run_poll(poll, receiver))?;
      self.poll_requests = Some(requests);
    }
    let mut guard = PollGuard(Some(self.waker.clone()));
    let requests = self.poll_requests.as_mut().ok_or("poll unavailable")?;
    let result = wait_for_poll(requests, Instant::now() + timeout).await;
    guard.0 = None;
    result?;
    Ok(())
  }

  async fn wait_outcome(
    &mut self,
    exchange_id: u64,
    deadline: Instant,
  ) -> AnyError<Response> {
    loop {
      let progress = if Instant::now() >= deadline {
        self.expire_exchange(exchange_id)
      } else {
        self.service_with_request_guard(|id| {
          id != exchange_id || Instant::now() < deadline
        })
      };
      if let Err(error) = progress {
        self
          .state
          .borrow_mut()
          .fail_exchange(exchange_id, error.to_string());
      }

      if let Some(outcome) = self.take_outcome(exchange_id) {
        return outcome
          .map_err(|failure| Box::new(failure) as Box<dyn std::error::Error>);
      }

      let remaining = deadline.saturating_duration_since(Instant::now());
      if remaining.is_zero() {
        continue;
      }
      let timeout = self
        .read_timeout()
        .map_or(remaining, |value| value.min(remaining));
      if let Err(error) = self.poll_async(timeout).await {
        let state = self.state.borrow();
        let Some(exchange) = state.exchanges.get(&exchange_id) else {
          return Err(error);
        };
        return Err(
          exchange
            .classify_failure(error.to_string(), state.response_body_limit)
            .into(),
        );
      }
    }
  }

  pub async fn request<N, V>(
    &mut self,
    uri: &Url,
    request: RequestOptions<N, V>,
  ) -> AnyError<Response>
  where
    N: AsRef<str>,
    V: AsRef<str>,
  {
    self.validate_request(uri, &request)?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    if !self.check_existing_connection(uri)? {
      self.prepare_reconnect()?;
      let remote = self.resolve_address(uri, deadline).await?;
      if Instant::now() >= deadline {
        return Err(
          RequestFailure::Unprocessed("request timeout".into()).into(),
        );
      }
      self
        .connect(uri, remote)
        .map_err(|error| RequestFailure::Unprocessed(error.to_string()))?;
    }
    let exchange_id = self.queue_request(uri, request);
    let pending = PendingRequest {
      client: self,
      exchange_id,
    };
    pending
      .client
      .wait_outcome(pending.exchange_id, deadline)
      .await
  }

  pub fn read_last_request_progress(
    &self,
    exchange_id: u64,
  ) -> Option<Instant> {
    self
      .state
      .borrow()
      .exchanges
      .get(&exchange_id)
      .map(|exchange| exchange.last_progress)
  }

  pub fn take_outcome(
    &mut self,
    exchange_id: u64,
  ) -> Option<Result<Response, RequestFailure>> {
    if !self.state.borrow().exchanges.get(&exchange_id)?.is_finished {
      return None;
    }
    self.cancel_stream(exchange_id);
    let mut state = self.state.borrow_mut();
    let response_body_limit = state.response_body_limit;
    let exchange = state.exchanges.remove(&exchange_id)?;

    Some(match exchange.error.clone() {
      Some(reason) => {
        Err(exchange.classify_failure(reason, response_body_limit))
      }
      None => Ok(exchange.build_response(response_body_limit)),
    })
  }

  pub fn take_early_hints(&mut self, exchange_id: u64) -> Vec<ResponseHead> {
    self
      .state
      .borrow_mut()
      .exchanges
      .get_mut(&exchange_id)
      .map(|exchange| {
        exchange
          .early_hints
          .drain(..)
          .map(|headers| ResponseHead {
            status: EARLY_HINTS_STATUS,
            headers: build_response_headers(&headers),
          })
          .collect()
      })
      .unwrap_or_default()
  }

  pub fn take_response_head(
    &mut self,
    exchange_id: u64,
  ) -> Option<ResponseHead> {
    self
      .state
      .borrow_mut()
      .exchanges
      .get_mut(&exchange_id)?
      .take_head()
  }

  pub fn take_received_sessions(&mut self) -> Vec<Vec<u8>> {
    self.collect_received_sessions();
    self
      .state
      .borrow_mut()
      .sessions
      .drain(..)
      .rev()
      .filter_map(|session| self.resumption.export(Record::Session, &session))
      .collect()
  }

  pub fn take_address_token(&mut self) -> Option<Vec<u8>> {
    let token = self.state.borrow_mut().address_token.take()?;
    self.resumption.export(Record::AddressToken, &token)
  }
}

struct ClientHandler {
  body_buffer: Vec<u8>,
  state: Rc<RefCell<InternalState>>,
}

impl ClientHandler {
  fn check_current(&self, connection: &Connection) -> bool {
    self
      .state
      .borrow()
      .current_connection_index
      .is_none_or(|index| connection.index() == Some(index))
  }

  fn new(state: Rc<RefCell<InternalState>>) -> Self {
    Self {
      state,
      body_buffer: Vec::new(),
    }
  }

  fn check_and_initialize_http3(&self, connection: &mut Connection) -> bool {
    let mut state = self.state.borrow_mut();
    if connection.application_proto() != b"h3" {
      state.fail_open_exchanges("unexpected HTTP/3 application protocol");
      let _ =
        connection.close(false, 0x178, b"unexpected application protocol");
      return false;
    }
    if state.http3.is_some() {
      return true;
    }
    match create_chromium_http3_config().and_then(|config| {
      Http3Connection::new_with_quic_conn(connection, &config)
    }) {
      Ok(http3) => {
        state.http3 = Some(http3);
        true
      }
      Err(error) => {
        state.fail_open_exchanges(&format!(
          "failed to initialize HTTP/3: {error}"
        ));
        let _ = connection.close(true, error.to_wire(), b"");
        false
      }
    }
  }

  fn receive_body(&mut self, connection: &mut Connection, stream_id: u64) {
    self.body_buffer.resize(RECEIVE_BUFFER_SIZE, 0);
    let buffer_bytes = &mut self.body_buffer;
    loop {
      let read_result = {
        let mut state_mut = self.state.borrow_mut();

        match state_mut.http3.as_mut() {
          Some(http3) => http3.recv_body(connection, stream_id, buffer_bytes),
          None => return,
        }
      };

      let read_length = match read_result {
        Ok(length) => length,
        Err(Http3Error::Done) => return,
        Err(error) => {
          let mut state = self.state.borrow_mut();
          if let Some(id) = state.read_exchange_id(stream_id) {
            state.fail_exchange(id, format!("response read failed: {error:?}"));
            state.cancel_stream(connection, id);
          }
          return;
        }
      };

      if read_length == 0 {
        return;
      }

      let mut state_mut = self.state.borrow_mut();
      let response_body_limit = state_mut.response_body_limit;
      let Some(exchange_id) = state_mut.read_exchange_id(stream_id) else {
        continue;
      };
      let Some(exchange) = state_mut.exchanges.get_mut(&exchange_id) else {
        continue;
      };
      let received = exchange.response_body.len().saturating_add(read_length);
      if exchange
        .expected_body_length
        .is_some_and(|length| received as u64 > length)
      {
        exchange.reject_message("response body exceeds content length".into());
        state_mut.cancel_stream(connection, exchange_id);
        return;
      }

      if response_body_limit.is_some_and(|limit| received > limit) {
        exchange.is_oversized = true;
        exchange.fail("the response body passed its limit".to_string());
        state_mut.cancel_stream(connection, exchange_id);

        return;
      }

      exchange.last_progress = Instant::now();
      exchange
        .response_body
        .extend_from_slice(&buffer_bytes[..read_length]);
    }
  }
}

impl TransportHandler for ClientHandler {
  fn on_conn_created(&mut self, connection: &mut Connection) {
    self.on_conn_early_data_ready(connection);
  }

  fn on_conn_early_data_ready(&mut self, connection: &mut Connection) {
    if !self.check_current(connection) || !connection.is_in_early_data() {
      return;
    }

    connection.enable_application_replay();
    let is_ready = self.check_and_initialize_http3(connection);
    self.state.borrow_mut().is_connection_ready = is_ready;
  }

  fn on_conn_closed(&mut self, conn: &mut Connection) {
    if !self.check_current(conn) {
      return;
    }

    let mut state = self.state.borrow_mut();

    if conn.check_early_data_rejected() {
      state.reject_early_data(|session| {
        conn.copy_session_without_early_data(session).ok()
      });
    }

    for session in conn.take_received_sessions() {
      state.store_session(session);
    }

    state.record_smoothed_rtt(conn);

    let reason = if let Some(local_err) =
      conn.local_error().filter(|error| !error.is_app)
    {
      format!(
        "local error: code={}, reason={}",
        local_err.error_code,
        String::from_utf8_lossy(&local_err.reason)
      )
    } else if let Some(peer_err) = conn.peer_error() {
      format!(
        "peer error: code={}, reason={}",
        peer_err.error_code,
        String::from_utf8_lossy(&peer_err.reason)
      )
    } else if conn.is_handshake_timeout() {
      "handshake timeout".to_string()
    } else if conn.is_idle_timeout() {
      "idle timeout".to_string()
    } else if conn.is_reset() {
      "stateless reset".to_string()
    } else {
      "connection closed".to_string()
    };

    state.fail_open_exchanges(&reason);
    state.reset_connection();
  }

  fn on_stream_created(&mut self, _: &mut Connection, _stream_id: u64) {}

  fn on_stream_writable(
    &mut self,
    connection: &mut Connection,
    stream_id: u64,
  ) {
    let mut state = self.state.borrow_mut();

    if state.current_connection_index != connection.index() {
      return;
    }

    if let Some(exchange_id) = state.read_exchange_id(stream_id) {
      let _ = connection.stream_want_write(stream_id, false);
      state.flush_pending_body(connection, exchange_id);
      return;
    }

    let Some(http3) = state.http3.as_mut() else {
      return;
    };

    if let Err(error) = http3.flush_qpack_streams(connection) {
      state.cancel_open_streams(connection);
      state.fail_open_exchanges(&format!(
        "failed to send QPACK instructions: {error:?}"
      ));
      state.is_connection_ready = false;
      let _ = connection.close(true, error.to_wire(), b"");
    }
  }

  fn on_stream_closed(&mut self, _: &mut Connection, _stream_id: u64) {}

  fn on_new_token(&mut self, connection: &mut Connection, token: Vec<u8>) {
    let mut state = self.state.borrow_mut();

    if state.current_connection_index == connection.index() {
      state.address_token = Some(token);
    }
  }

  fn on_conn_established(&mut self, connection: &mut Connection) {
    if !self.check_current(connection) {
      return;
    }

    if connection.check_early_data_rejected() {
      let mut state = self.state.borrow_mut();
      state.http3 = None;
      state.blocked_stream_limit = None;
      state.stream_exchanges.clear();
      for exchange in state.exchanges.values_mut() {
        if !exchange.is_finished && exchange.resendable_plan.is_some() {
          exchange.stream_id = None;
          exchange.prepare_resend_without_early_data();
        }
      }
    }
    if !self.check_and_initialize_http3(connection) {
      return;
    }
    let mut state = self.state.borrow_mut();
    state.is_connection_ready = true;
    state.has_completed_handshake = true;
  }

  fn on_stream_readable(
    &mut self,
    connection: &mut Connection,
    _stream_id: u64,
  ) {
    if !self.check_current(connection) {
      return;
    }

    loop {
      let event = {
        let mut state_mut = self.state.borrow_mut();

        match state_mut.http3.as_mut() {
          Some(http3) => http3.poll(connection),
          None => return,
        }
      };

      match event {
        Ok((stream_id, Http3Event::Headers { headers, .. })) => {
          let mut state = self.state.borrow_mut();
          let Some(exchange_id) = state.read_exchange_id(stream_id) else {
            continue;
          };
          let is_draining = state.is_connection_draining;
          let Some(exchange) = state.exchanges.get_mut(&exchange_id) else {
            continue;
          };

          exchange.receive_headers(headers);

          if exchange.is_finished {
            state.cancel_stream(connection, exchange_id);
            continue;
          }
          if exchange
            .check_rejected_as_too_early(connection.check_early_data_accepted())
          {
            exchange.handle_too_early(is_draining);
            state.cancel_stream(connection, exchange_id);
          }
        }

        Ok((stream_id, Http3Event::Data)) => {
          self.receive_body(connection, stream_id);
        }

        Ok((stream_id, Http3Event::Finished)) => {
          let mut state_mut = self.state.borrow_mut();

          state_mut.record_smoothed_rtt(connection);

          let Some(exchange_id) = state_mut.read_exchange_id(stream_id) else {
            continue;
          };
          let Some(exchange) = state_mut.exchanges.get_mut(&exchange_id) else {
            continue;
          };

          exchange.finish_response();
          state_mut.cancel_stream(connection, exchange_id);
        }

        Ok((stream_id, Http3Event::Reset(code))) => {
          let mut state_mut = self.state.borrow_mut();
          let Some(exchange_id) = state_mut.read_exchange_id(stream_id) else {
            continue;
          };
          let Some(exchange) = state_mut.exchanges.get_mut(&exchange_id) else {
            continue;
          };

          exchange.is_rejected = code == Http3Error::RequestRejected.to_wire();
          exchange.fail(format!("stream reset with code {code:#x}"));
          state_mut.cancel_stream(connection, exchange_id);
        }

        Ok((goaway_id, Http3Event::GoAway)) => {
          let mut state_mut = self.state.borrow_mut();

          state_mut.is_connection_draining = true;

          let InternalState {
            exchanges,
            http3,
            stream_exchanges,
            ..
          } = &mut *state_mut;
          for exchange in exchanges.values_mut().filter(|exchange| {
            !exchange.is_finished
              && exchange
                .stream_id
                .is_none_or(|stream_id| stream_id >= goaway_id)
          }) {
            if let (Some(http3), Some(stream_id)) =
              (http3.as_mut(), exchange.stream_id.take())
            {
              stream_exchanges.remove(&stream_id);
              let _ = http3.stream_cancel(connection, stream_id);
            }
            exchange.is_unprocessed = true;
            exchange
              .fail(format!("the server goes away below stream {goaway_id}"));
          }
        }

        Ok((_, Http3Event::PriorityUpdate)) => {}

        Err(Http3Error::Done) => return,

        Err(error) => {
          self
            .state
            .borrow_mut()
            .fail_open_exchanges(&format!("http3 error: {error:?}"));
          let _ = connection.close(true, error.to_wire(), b"");

          return;
        }
      }
    }
  }
}

fn create_client_tls_config(
  protocol_options: &ClientProtocolOptions,
) -> crate::Result<TlsConfig> {
  if protocol_options
    .alpn
    .as_ref()
    .is_some_and(|protocols| protocols.len() != 1 || protocols[0] != "h3")
  {
    return Err(crate::Error::InvalidConfig("HTTP/3 requires h3".into()));
  }
  let application_protocols = protocol_options
    .alpn
    .clone()
    .unwrap_or_else(|| vec!["h3".to_string()])
    .into_iter()
    .map(String::into_bytes)
    .collect();

  if protocol_options.certificate_verifier.is_some()
    || protocol_options.asynchronous_certificate_verifier.is_some()
  {
    if protocol_options.root_certificates.is_some()
      || protocol_options.root_certificates_pem.is_some()
    {
      return Err(crate::Error::InvalidConfig(
        "custom certificate verification cannot use additional roots".into(),
      ));
    }
    return TlsConfig::new_client_config_without_trust_anchors(
      application_protocols,
      protocol_options.enable_early_data,
    );
  }

  let mut config = TlsConfig::new_client_config_without_trust_anchors(
    application_protocols,
    protocol_options.enable_early_data,
  )?;
  if let Some(path) = protocol_options.root_certificates.as_deref() {
    config.set_ca_certs(path)?;
  }
  if let Some(pem) = protocol_options.root_certificates_pem.as_deref() {
    config.add_ca_certs_from_pem(pem)?;
  }
  config.load_system_roots()?;
  Ok(config)
}

fn create_chromium_http3_config() -> crate::h3::Result<Http3Config> {
  let mut config = Http3Config::new()?;

  config.set_qpack_max_table_capacity(CHROMIUM_QPACK_MAX_TABLE_CAPACITY);
  config.set_max_field_section_size(CHROMIUM_MAX_FIELD_SECTION_SIZE);
  config.set_qpack_blocked_streams(CHROMIUM_QPACK_BLOCKED_STREAMS);
  config.enable_datagram(true);
  config.enable_grease(true);

  Ok(config)
}

struct UdpSender {
  socket_ipv4: Option<Arc<UdpSocket>>,
  socket_ipv6: Option<Arc<UdpSocket>>,
}

impl PacketSendHandler for UdpSender {
  fn on_packets_send(
    &self,
    packets: &[(Vec<u8>, PacketInfo)],
  ) -> crate::Result<usize> {
    let mut sent_count = 0;
    for (buffer, packet_info) in packets {
      let result = if packet_info.dst.is_ipv4() {
        if let Some(socket) = &self.socket_ipv4 {
          socket.send_to(buffer, packet_info.dst)
        } else {
          Err(std::io::Error::other("no ipv4 socket"))
        }
      } else if let Some(socket) = &self.socket_ipv6 {
        socket.send_to(buffer, packet_info.dst)
      } else {
        Err(std::io::Error::other("no ipv6 socket"))
      };

      match result {
        Ok(_) => sent_count += 1,

        Err(error)
          if matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
          ) =>
        {
          break;
        }

        Err(_) if sent_count > 0 => break,
        Err(error) => return Err(error.into()),
      }
    }

    Ok(sent_count)
  }
}

fn bind_udp(local: SocketAddr) -> AnyError<UdpSocket> {
  let std_socket = std::net::UdpSocket::bind(local)?;

  std_socket.set_nonblocking(true)?;

  Ok(UdpSocket::from_std(std_socket))
}

fn bind_registered_udp(
  poll: &Poll,
  local: SocketAddr,
  token: Token,
) -> AnyError<EcnSocket> {
  let mut socket = bind_udp(local)?;

  poll
    .registry()
    .register(&mut socket, token, Interest::READABLE)?;

  Ok(EcnSocket::create(Arc::new(socket)))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn a_failed_poll_is_not_reused() {
    let shared = Arc::new(Mutex::new(None));
    let mut events = Events::with_capacity(POLL_EVENT_CAPACITY);
    for _ in 0..2 {
      assert!(
        poll_events(&shared, &mut events, || Some(Duration::ZERO)).is_err()
      );
    }
  }

  #[test]
  fn an_oversized_address_token_does_not_block_reconnecting() {
    let uri = Url::parse("https://127.0.0.1/").unwrap();
    let mut client = Client::new(None).unwrap();
    client.resumption.check_and_bind(&uri.origin());
    client.state.borrow_mut().address_token = Some(vec![0; 2000]);
    client
      .connect(&uri, "127.0.0.1:443".parse().unwrap())
      .unwrap();
    assert!(client.state.borrow().address_token.is_none());
  }

  #[test]
  fn a_cancelled_poll_yields_its_slot_to_the_next_waiter() {
    use futures::FutureExt;

    futures::executor::block_on(async {
      let (mut requests, mut worker) = mpsc::channel(0);
      let deadline = Instant::now();
      {
        let mut cancelled = Box::pin(wait_for_poll(&mut requests, deadline));
        assert!(futures::poll!(&mut cancelled).is_pending());
      }

      let mut next = Box::pin(wait_for_poll(&mut requests, deadline));
      assert!(futures::poll!(&mut next).is_pending());
      let (_, cancelled) = worker.next().now_or_never().unwrap().unwrap();
      assert!(cancelled.is_canceled());
      assert!(futures::poll!(&mut next).is_pending());
      let (at, active) = worker.next().now_or_never().unwrap().unwrap();
      assert_eq!(at, deadline);
      assert!(active.send(Ok(())).is_ok());
      assert!(next.await.is_ok());

      drop(worker);
      assert!(wait_for_poll(&mut requests, deadline).await.is_err());
    });
  }

  #[test]
  fn response_metadata_does_not_require_a_compressed_body() {
    let url = Url::parse("https://example.invalid/").unwrap();
    for (method, status) in [
      (HttpMethod::Head, 200),
      (HttpMethod::Get, 204),
      (HttpMethod::Get, 205),
      (HttpMethod::Get, 304),
      (HttpMethod::Get, 200),
    ] {
      let should_decode = status == 200 && method.as_str() == "GET";
      let mut exchange =
        Exchange::new(url.clone(), RequestOptions::new(method));
      exchange.receive_headers(vec![
        Header::new(b":status", status.to_string().as_bytes()),
        Header::new(b"content-encoding", b"gzip"),
      ]);
      exchange.finish_response();
      assert!(exchange.error.is_none());
      let response = exchange.build_response(Some(0));
      assert_eq!(response.headers["content-encoding"], "gzip");
      if should_decode {
        assert!(response.try_body_text().is_err());
      } else {
        assert_eq!(response.body_text().unwrap(), "");
      }
    }
  }

  #[test]
  fn stopped_upload_keeps_the_response_readable() {
    for pending in [Some(Bytes::from_static(b"remaining")), None] {
      let (mut transport, http3, stream_id) =
        crate::connection::tests::create_stopped_upload();
      let mut state = InternalState::new(None);
      let mut exchange = Exchange::new(
        Url::parse("https://example.invalid/").unwrap(),
        RequestOptions::new(HttpMethod::Post),
      );
      exchange.stream_id = Some(stream_id);
      exchange.is_request_sent = true;
      exchange.pending_body = pending;
      state.http3 = Some(http3);
      state.exchanges.insert(1, exchange);
      state.stream_exchanges.insert(stream_id, 1);
      let state = Rc::new(RefCell::new(state));
      let mut handler = ClientHandler::new(state.clone());
      transport.stream_want_write(stream_id, true).unwrap();
      assert!(transport.check_stream_writable(stream_id));
      handler.on_stream_writable(&mut transport, stream_id);
      assert!(!transport.check_stream_writable(stream_id));
      assert!(state.borrow().exchanges[&1].pending_body.is_none());
      assert!(!state.borrow().exchanges[&1].is_finished);
      handler.on_stream_readable(&mut transport, stream_id);
      let state = state.borrow();
      let exchange = &state.exchanges[&1];
      assert_eq!(exchange.response_status, Some(404));
      assert!(exchange.is_finished);
      assert!(exchange.error.is_none());
    }
  }

  #[test]
  fn explicit_default_ports_match_the_origin_host() {
    for (uri, host, expected) in [
      ("https://example.org/", "EXAMPLE.ORG:443", true),
      ("https://example.org:443/", "example.org:443", true),
      ("https://[::1]/", "[::1]:443", true),
      ("https://example.org:8443/", "example.org:443", false),
      ("https://example.org/", "example.org:80", false),
      ("https://example.org/", "example.org:", false),
    ] {
      let request =
        RequestOptions::new(HttpMethod::Get).with_headers(vec![("Host", host)]);
      assert_eq!(check_request(&Url::parse(uri).unwrap(), &request), expected);
    }
  }

  #[test]
  fn a_send_failure_does_not_replace_a_completed_response() {
    let mut state = InternalState::new(None);
    for id in [1, 2] {
      let mut exchange = Exchange::new(
        Url::parse("https://example.invalid/").unwrap(),
        RequestOptions::new(HttpMethod::Get),
      );
      exchange.receive_headers(vec![Header::new(b":status", b"200")]);
      if id == 1 {
        exchange.finish_response();
      }
      state.exchanges.insert(id, exchange);
      state.fail_exchange(id, "send failed".into());
    }
    assert!(state.exchanges[&1].error.is_none());
    assert!(state.exchanges[&2].error.is_some());
  }

  #[test]
  fn too_early_after_goaway_finishes_as_unprocessed() {
    for is_draining in [true, false] {
      let mut exchange = Exchange::new(
        Url::parse("https://example.invalid/").unwrap(),
        RequestOptions::new(HttpMethod::Get),
      );
      exchange.resendable_plan = exchange.plan.take();
      exchange.receive_headers(vec![Header::new(b":status", b"425")]);
      assert!(exchange.check_rejected_as_too_early(true));
      exchange.handle_too_early(is_draining);
      assert_eq!(exchange.is_finished, is_draining);
      assert_eq!(exchange.plan.is_some(), !is_draining);
      if is_draining {
        let error = exchange.error.clone().unwrap();
        assert!(matches!(
          exchange.classify_failure(error, None),
          RequestFailure::Unprocessed(_)
        ));
      }
    }
  }

  #[test]
  fn multipath_requires_connection_ids() {
    let mut options = ClientProtocolOptions {
      enable_multipath: Some(true),
      cid_len: Some(0),
      ..Default::default()
    };
    assert!(Client::new(Some(options.clone())).is_err());
    options.cid_len = Some(8);
    let client = Client::new(Some(options)).unwrap();
    assert!(!client.config.omit_client_initial_scid());
  }

  #[test]
  fn invalid_requests_remain_unsent() {
    let url = Url::parse("https://example.org/").unwrap();
    let request = RequestOptions::new(HttpMethod::Get)
      .with_headers(vec![(":authority", "other")]);
    assert!(!check_request(&url, &request));
    let trace = RequestOptions::new(HttpMethod::Trace);
    assert!(!check_request(&url, &trace.clone().with_body(vec![1])));
    assert!(!check_request(
      &url,
      &trace.with_headers(vec![("Cookie", "a=b")])
    ));
    let mut client = Client::new(None).unwrap();
    assert!(matches!(
      client.start_request_on_existing(&url, request.clone()),
      Err(RequestFailure::InvalidRequest(_))
    ));
    assert!(client.state.borrow().exchanges.is_empty());
    let mut exchange = Exchange::new(url, request);
    exchange.fail("closed".into());
    assert!(exchange.plan.is_none());
  }

  #[test]
  fn a_final_response_releases_the_early_request_body() {
    let url = Url::parse("https://example.org/").unwrap();
    let mut request = RequestOptions::new(HttpMethod::Get);
    request.body = Some(vec![0; 4096]);
    let original = request.body.as_ref().unwrap().as_ptr();
    let mut exchange = Exchange::new(url, request);
    exchange.resendable_plan = exchange.plan.take();
    exchange.receive_headers(vec![Header::new(b":status", b"103")]);
    assert_eq!(
      exchange.resendable_plan.as_ref().unwrap().body.as_ptr(),
      original
    );
    exchange.receive_headers(vec![Header::new(b":status", b"200")]);
    assert!(exchange.resendable_plan.is_none());
  }

  #[test]
  fn repeated_response_headers_keep_their_wire_order() {
    let headers = build_response_headers(&[
      Header::new(b"link", b"first"),
      Header::new(b"vary", b"accept"),
      Header::new(b"link", b"second"),
      Header::new(b"link", b"third"),
    ]);
    assert_eq!(headers["vary"], "accept");
    assert_eq!(
      headers["link"],
      serde_json::json!(["first", "second", "third"])
    );
  }

  #[test]
  fn status_fields_in_trailers_end_the_exchange() {
    let url = Url::parse("https://example.org/").unwrap();
    for status in [b"103", b"200"] {
      let mut exchange =
        Exchange::new(url.clone(), RequestOptions::new(HttpMethod::Get));
      exchange.receive_headers(vec![Header::new(b":status", b"200")]);
      exchange.receive_headers(vec![Header::new(b":status", status)]);
      assert!(exchange.is_finished);
      assert!(exchange.error.is_some());
    }
  }

  #[test]
  fn lossy_response_text_still_requires_valid_fields() {
    let url = Url::parse("https://example.org/").unwrap();
    let build = |name: &[u8], value: &[u8]| {
      let mut exchange =
        Exchange::new(url.clone(), RequestOptions::new(HttpMethod::Get));
      exchange.use_lossy_header_values = true;
      exchange.receive_headers(vec![
        Header::new(b":status", b"200"),
        Header::new(name, value),
      ]);
      exchange
    };
    let exchange = build(b"field", &[255]);
    assert!(exchange.error.is_none());
    assert_eq!(exchange.response_headers["field"], "�");
    assert!(build(b"field", &[255, 0]).error.is_some());
    assert!(build(b"content-length", &[255]).error.is_some());
    assert!(build(b"invalid field", &[255]).error.is_some());
  }

  #[test]
  fn invalid_headers_never_publish_a_response() {
    let url = Url::parse("https://example.org/").unwrap();
    let status = Header::new(b":status", b"200");
    let length = Header::new(b"content-length", b"1");
    for headers in [
      vec![length.clone(), status.clone()],
      vec![status.clone(), Header::new(b"Content-Length", b"1")],
      vec![status.clone(), Header::new(b"connection", b"keep-alive")],
      vec![status, Header::new(b"content-length", b"bad")],
      vec![Header::new(b":status", b"103"), length.clone()],
      vec![Header::new(b":status", b"204"), length.clone()],
      vec![Header::new(b":status", b"205"), length],
      vec![
        Header::new(b":status", b"200"),
        Header::new(b"field", &[255]),
      ],
    ] {
      let mut exchange =
        Exchange::new(url.clone(), RequestOptions::new(HttpMethod::Get));
      exchange.receive_headers(headers);
      assert!(exchange.error.is_some());
      assert!(exchange.take_head().is_none());
    }
  }

  #[test]
  fn extension_methods_follow_wire_semantics() {
    let url = Url::parse("https://example.org/").unwrap();
    let connect = RequestOptions::new(HttpMethod::Extension("CONNECT".into()));
    assert!(!check_request(&url, &connect));
    let head = RequestOptions::new(HttpMethod::Extension("HEAD".into()));
    let mut exchange = Exchange::new(url, head);
    exchange.receive_headers(vec![
      Header::new(b":status", b"200"),
      Header::new(b"content-length", b"9"),
    ]);
    exchange.finish_response();
    assert!(exchange.error.is_none());
  }

  #[test]
  fn incomplete_responses_fail() {
    let url = Url::parse("https://example.org/").unwrap();
    let mut exchange = Exchange::new(url, RequestOptions::new(HttpMethod::Get));
    let status = Header::new(b":status", b"200");
    assert_eq!(read_status(&[status.clone(), status.clone()]), None);
    exchange
      .receive_headers(vec![status, Header::new(b"content-length", b"3")]);
    exchange.finish_response();
    assert!(exchange.error.is_some());
  }

  #[test]
  fn test_http_method_as_str() {
    assert_eq!(HttpMethod::Get.as_str(), "GET");
    assert_eq!(HttpMethod::Head.as_str(), "HEAD");
    assert_eq!(HttpMethod::Post.as_str(), "POST");
    assert_eq!(HttpMethod::Put.as_str(), "PUT");
    assert_eq!(HttpMethod::Delete.as_str(), "DELETE");
    assert_eq!(HttpMethod::Options.as_str(), "OPTIONS");
    assert_eq!(HttpMethod::Trace.as_str(), "TRACE");
    assert_eq!(HttpMethod::Patch.as_str(), "PATCH");
  }

  #[test]
  fn an_extension_method_goes_out_with_its_own_token_and_never_in_early_data() {
    let uri = Url::parse("https://example.com/rooms").unwrap();
    let request_options =
      RequestOptions::new(HttpMethod::Extension("PROPFIND".to_string()));
    let method = build_headers(&uri, &request_options)
      .iter()
      .find(|header| header.name() == b":method")
      .map(|header| header.value().to_vec());

    assert_eq!(
      (
        method.as_deref(),
        Exchange::new(uri, request_options).can_send_early_data,
      ),
      (Some(b"PROPFIND".as_slice()), false)
    );
  }

  #[test]
  fn test_build_headers_basic_get() {
    let uri = Url::parse("https://example.com:8443/path?q=1#fragment").unwrap();
    let request_options = RequestOptions::new(HttpMethod::Get);
    let headers = build_headers(&uri, &request_options);

    let mut map = std::collections::HashMap::new();
    for header in headers {
      map.insert(
        String::from_utf8_lossy(header.name()).into_owned(),
        String::from_utf8_lossy(header.value()).into_owned(),
      );
    }

    assert_eq!(map.get(":method").map(|s| s.as_str()), Some("GET"));
    assert_eq!(map.get(":scheme").map(|s| s.as_str()), Some("https"));
    assert_eq!(
      map.get(":authority").map(|s| s.as_str()),
      Some("example.com:8443")
    );
    assert_eq!(map.get(":path").map(|s| s.as_str()), Some("/path?q=1"));
    assert!(!map.contains_key("content-length"));
  }

  #[test]
  fn test_build_headers_with_body_and_custom() {
    let uri = Url::parse("https://example.com/").unwrap();
    let body = b"hello".to_vec();
    let custom_headers = vec![("x-test", "1")];
    let request_options = RequestOptions::new(HttpMethod::Post)
      .with_headers(custom_headers)
      .with_body(body.clone());
    let headers = build_headers(&uri, &request_options);

    let mut map = std::collections::HashMap::new();

    for header in headers {
      map.insert(
        String::from_utf8_lossy(header.name()).into_owned(),
        String::from_utf8_lossy(header.value()).into_owned(),
      );
    }

    assert_eq!(map.get(":method").map(|s| s.as_str()), Some("POST"));
    assert_eq!(map.get("content-length").map(|s| s.as_str()), Some("5"));
    assert_eq!(map.get("x-test").map(|s| s.as_str()), Some("1"));
  }

  #[test]
  fn test_build_headers_keeps_chromium_order() {
    let uri = Url::parse("https://example.com/rooms").unwrap();
    let custom_headers = vec![("content-length", "5"), ("x-test", "1")];
    let request_options = RequestOptions::new(HttpMethod::Post)
      .with_headers(custom_headers)
      .with_body(b"hello".to_vec());
    let names: Vec<String> = build_headers(&uri, &request_options)
      .iter()
      .map(|header| String::from_utf8_lossy(header.name()).into_owned())
      .collect();

    assert_eq!(
      names,
      [
        ":method",
        ":authority",
        ":scheme",
        ":path",
        "content-length",
        "x-test"
      ]
    );
  }
}
