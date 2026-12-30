use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use mio::net::UdpSocket;
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use serde_json::Value;
use url::Url;

use crate::PacketSendHandler;
use crate::h3::connection::{Http3Connection, Http3Priority, read_head_status};
use crate::h3::{Header, Http3Config, Http3Error, Http3Event, NameValue};
use crate::socket::EcnSocket;
use crate::{
    AsynchronousCertificateVerifier, CertCompressionAlgorithm, CertificateVerifier,
    CongestionControlAlgorithm,
};
use crate::{Config, Endpoint, MultipathAlgorithm};
use crate::{Connection, PacketInfo, TlsConfig, TransportHandler};

const CHROMIUM_QPACK_MAX_TABLE_CAPACITY: u64 = 64 * 1024;

const CHROMIUM_MAX_FIELD_SECTION_SIZE: u64 = 256 * 1024;

const CHROMIUM_QPACK_BLOCKED_STREAMS: u64 = 100;

const CHROMIUM_INITIAL_CONGESTION_WINDOW: u64 = 32;

const CHROMIUM_MINIMUM_CONGESTION_WINDOW: u64 = 2;

const CHROMIUM_UNDECRYPTABLE_PACKET_LIMIT: usize = 100;

const PRIORITY_HEADER_NAME: &str = "priority";

const CONTENT_LENGTH_HEADER_NAME: &str = "content-length";

const NO_BUFFER_SPACE_RETRY_LIMIT: u32 = 12;

const NO_BUFFER_SPACE_FIRST_RETRY_DELAY: Duration = Duration::from_millis(1);

#[cfg(unix)]
const NO_BUFFER_SPACE_ERROR: i32 = libc::ENOBUFS;

#[cfg(windows)]
const NO_BUFFER_SPACE_ERROR: i32 = winapi::um::winsock2::WSAENOBUFS;

#[cfg(unix)]
const MESSAGE_TOO_BIG_ERROR: i32 = libc::EMSGSIZE;

#[cfg(windows)]
const MESSAGE_TOO_BIG_ERROR: i32 = winapi::um::winsock2::WSAEMSGSIZE;

const SESSIONS_PER_SERVER: usize = 2;

const RECEIVE_BUFFER_SIZE: usize = 65536;

const POLL_EVENT_CAPACITY: usize = 16;

const IPV4_SOCKET_TOKEN: Token = Token(0);

const IPV6_SOCKET_TOKEN: Token = Token(1);

const WAKER_TOKEN: Token = Token(2);

const EARLY_HINTS_STATUS: u16 = 103;

const INFORMATIONAL_STATUSES: std::ops::Range<u16> = 100..200;

const TOO_EARLY_STATUS: u16 = 425;

type AnyError<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFailure {
    Unprocessed(String),
    Rejected(String),
    Failed(String),
    Interrupted(String),
    Oversized(usize),
}

impl std::fmt::Display for RequestFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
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
    pub cid_len: Option<usize>,
    pub send_batch_size: Option<usize>,
    pub disable_encryption: Option<bool>,
    pub root_certificates: Option<String>,
    pub root_certificates_pem: Option<Vec<u8>>,
    pub requested_trust_anchors: Option<Vec<u8>>,
    pub ech_config_list: Option<Vec<u8>>,
    pub certificate_verifier: Option<CertificateVerifier>,
    pub asynchronous_certificate_verifier: Option<AsynchronousCertificateVerifier>,
    pub response_body_limit: Option<usize>,
}

impl Default for ClientProtocolOptions {
    fn default() -> Self {
        Self {
            enable_early_data: true,
            certificate_compression: vec![CertCompressionAlgorithm::Brotli],
            disable_stateless_reset: false,
            congestion_control: CongestionControlAlgorithm::Cubic,
            max_concurrent_requests: Some(100),
            alpn: Some(vec!["h3".to_string()]),
            initial_max_streams_bidi: None,
            initial_max_streams_uni: None,
            initial_max_data: None,
            initial_max_stream_data_bidi_local: None,
            initial_max_stream_data_bidi_remote: None,
            initial_max_stream_data_uni: None,
            initial_congestion_window: Some(CHROMIUM_INITIAL_CONGESTION_WINDOW),
            min_congestion_window: Some(CHROMIUM_MINIMUM_CONGESTION_WINDOW),
            enable_multipath: None,
            multipath_algorithm: MultipathAlgorithm::MinRtt,
            active_connection_id_limit: Some(2),
            recv_udp_payload_size: Some(1472),
            send_udp_payload_size: Some(1250),
            handshake_timeout: Some(10000),
            idle_timeout: Some(30000),
            idle_timeout_before_handshake: Some(5000),
            cid_len: Some(8),
            send_batch_size: Some(1),
            disable_encryption: None,
            root_certificates: None,
            root_certificates_pem: None,
            requested_trust_anchors: None,
            ech_config_list: None,
            certificate_verifier: None,
            asynchronous_certificate_verifier: None,
            response_body_limit: None,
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

    pub fn with_headers<N: AsRef<str>, V: AsRef<str>>(mut self, headers: Vec<(N, V)>) -> Self {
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

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Value,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Value,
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
            HttpMethod::Get | HttpMethod::Head | HttpMethod::Options | HttpMethod::Trace
        )
    }
}

struct Exchange {
    plan: Option<(Url, RequestOptions<String, String>)>,
    resendable_plan: Option<(Url, RequestOptions<String, String>)>,
    stream_id: Option<u64>,
    response_headers: Vec<Header>,
    response_body: Vec<u8>,
    response_status: Option<u16>,
    early_hints: Vec<Vec<Header>>,
    pending_body: Option<Bytes>,
    error: Option<String>,
    is_finished: bool,
    is_request_sent: bool,
    is_unprocessed: bool,
    is_rejected: bool,
    is_oversized: bool,
    is_head_taken: bool,
    can_send_early_data: bool,
    refused_stream_limit: Option<u64>,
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

    fn prepare_resend_without_early_data(&mut self) {
        self.plan = self.resendable_plan.take();
        self.response_headers.clear();
        self.response_status = None;
        self.is_request_sent = false;
        self.can_send_early_data = false;
    }

    fn build_response(self) -> Response {
        Response {
            status: self.response_status.unwrap_or(0),
            headers: build_response_headers(&self.response_headers),
            body: self.response_body,
        }
    }

    fn receive_headers(&mut self, headers: Vec<Header>) {
        match read_head_status(&headers) {
            Some(EARLY_HINTS_STATUS) => self.early_hints.push(headers),
            Some(status) if !INFORMATIONAL_STATUSES.contains(&status) => {
                self.response_status = Some(status);
                self.response_headers = headers;
            }
            _ => {}
        }
    }

    fn take_head(&mut self) -> Option<ResponseHead> {
        let status = self.response_status.filter(|_| !self.is_head_taken)?;

        self.is_head_taken = true;

        Some(ResponseHead {
            status,
            headers: build_response_headers(&self.response_headers),
        })
    }

    fn classify_failure(
        &self,
        reason: String,
        response_body_limit: Option<usize>,
    ) -> RequestFailure {
        match response_body_limit {
            Some(limit) if self.is_oversized => RequestFailure::Oversized(limit),
            _ if self.response_status.is_some() => RequestFailure::Interrupted(reason),
            _ if self.is_rejected => RequestFailure::Rejected(reason),
            _ if self.is_unprocessed || !self.is_request_sent => {
                RequestFailure::Unprocessed(reason)
            }
            _ => RequestFailure::Failed(reason),
        }
    }

    fn new(uri: Url, request: RequestOptions<String, String>) -> Self {
        let can_send_early_data = request.method.check_safe();

        Self {
            plan: Some((uri, request)),
            resendable_plan: None,
            stream_id: None,
            response_headers: vec![],
            response_body: vec![],
            response_status: None,
            early_hints: vec![],
            pending_body: None,
            error: None,
            is_finished: false,
            is_request_sent: false,
            is_unprocessed: false,
            is_rejected: false,
            is_oversized: false,
            is_head_taken: false,
            can_send_early_data,
            refused_stream_limit: None,
        }
    }

    fn fail(&mut self, reason: String) {
        self.error.get_or_insert(reason);
        self.is_finished = true;
    }
}

struct InternalState {
    exchanges: BTreeMap<u64, Exchange>,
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
    fn admit_requests(&mut self, connection: &mut Connection) {
        if self.http3.is_none() {
            self.http3 = create_chromium_http3_config()
                .and_then(|config| Http3Connection::new_with_quic_conn(connection, &config))
                .ok();
        }

        self.is_connection_ready = true;
    }

    fn read_exchange_id(&self, stream_id: u64) -> Option<u64> {
        self.exchanges
            .iter()
            .find(|(_, exchange)| exchange.stream_id == Some(stream_id))
            .map(|(exchange_id, _)| *exchange_id)
    }

    fn new(response_body_limit: Option<usize>) -> Self {
        Self {
            exchanges: BTreeMap::new(),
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

    fn reject_early_data(&mut self, copy_session: impl Fn(&[u8]) -> Option<Vec<u8>>) {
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

    fn fail_open_exchanges(&mut self, reason: &str) {
        for exchange in self
            .exchanges
            .values_mut()
            .filter(|exchange| !exchange.is_finished)
        {
            exchange.stream_id = None;
            exchange.fail(reason.to_string());
        }
    }

    fn flush_pending_body(&mut self, connection: &mut Connection, exchange_id: u64) {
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

            match http3.send_body(connection, stream_id, body.clone(), true) {
                Ok(written) if written >= body.len() => return,

                Ok(written) => exchange.pending_body = Some(body.slice(written..)),

                Err(Http3Error::NoError) => {
                    exchange.pending_body = Some(body).filter(|body| !body.is_empty());
                }

                Err(Http3Error::Done | Http3Error::StreamBlocked) => {
                    exchange.pending_body = Some(body);

                    return;
                }

                Err(Http3Error::TransportError(crate::Error::StreamStopped(_))) => return,

                Err(error) => {
                    exchange.fail(format!("failed to send body: {error:?}"));

                    return;
                }
            }
        }
    }

    fn cancel_stream(&mut self, connection: &mut Connection, exchange_id: u64) {
        let InternalState {
            http3, exchanges, ..
        } = self;
        let Some(stream_id) = exchanges
            .get_mut(&exchange_id)
            .and_then(|exchange| exchange.stream_id.take())
        else {
            return;
        };

        if let Some(http3) = http3.as_mut() {
            let _ = http3.stream_cancel(connection, stream_id);
        }
    }

    fn release_stream(&mut self, connection: &mut Connection, exchange_id: u64) {
        let Some(exchange) = self.exchanges.get_mut(&exchange_id) else {
            return;
        };

        if exchange.pending_body.take().is_some() {
            self.cancel_stream(connection, exchange_id);
        } else {
            exchange.stream_id = None;
        }
    }

    fn reset_connection(&mut self) {
        self.http3 = None;
        self.current_connection_index = None;
        self.is_connection_ready = false;
        self.is_connection_draining = false;
    }
}

pub struct Client {
    endpoint: Endpoint,
    config: Config,
    sender: Rc<UdpSender>,
    state: Rc<RefCell<InternalState>>,
    receive_buffer: Rc<RefCell<Vec<u8>>>,
    poll: Poll,
    events: Events,
    waker: Arc<Waker>,
}

impl Client {
    pub fn read_waker(&self) -> Arc<Waker> {
        self.waker.clone()
    }

    pub fn read_smoothed_rtt(&mut self) -> Option<Duration> {
        let index = self.state.borrow().current_connection_index;

        if let Some(connection) = index.and_then(|index| self.endpoint.conn_get_mut(index)) {
            self.state.borrow_mut().record_smoothed_rtt(connection);
        }

        self.state
            .borrow()
            .last_smoothed_rtt_microseconds
            .map(|microseconds| Duration::from_micros(u64::from(microseconds)))
    }

    pub fn check_handshake_completed(&self) -> bool {
        self.state.borrow().has_completed_handshake
    }

    pub fn check_in_early_data(&mut self) -> bool {
        let index = self.state.borrow().current_connection_index;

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

    pub fn copy_session_without_early_data(&mut self, session: &[u8]) -> Option<Vec<u8>> {
        let tls_config = self.config.tls_config_selector.as_ref()?.get_default()?;

        crate::connection::copy_session_without_early_data(session, |tls_session| {
            tls_config.copy_session_without_early_data(tls_session)
        })
        .ok()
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

        self.endpoint
            .conn_get_mut(index)
            .is_some_and(|connection| !connection.is_closing() && !connection.is_closed())
    }

    fn compose_connection_config(&self) -> Option<Config> {
        let smoothed_rtt = self.state.borrow().last_smoothed_rtt_microseconds?;
        let mut config = self.config.clone();

        config.set_initial_rtt_estimate(Duration::from_micros(u64::from(smoothed_rtt)));

        Some(config)
    }

    pub fn new(protocol_options: Option<ClientProtocolOptions>) -> AnyError<Self> {
        let protocol_options = protocol_options.unwrap_or_default();

        let mut config = Config::new()?;

        config.set_omit_client_initial_scid(true);
        config.set_max_undecryptable_packets(CHROMIUM_UNDECRYPTABLE_PACKET_LIMIT);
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

        if let Some(value) = protocol_options.max_concurrent_requests {
            config.set_initial_max_streams_bidi(value);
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

        config.set_congestion_control_algorithm(protocol_options.congestion_control);

        if let Some(value) = protocol_options.initial_congestion_window {
            config.set_initial_congestion_window(value);
        }

        if let Some(value) = protocol_options.min_congestion_window {
            config.set_min_congestion_window(value);
        }

        if let Some(value) = protocol_options.enable_multipath {
            config.enable_multipath(value);
        }

        config.set_multipath_algorithm(protocol_options.multipath_algorithm);

        if let Some(value) = protocol_options.active_connection_id_limit {
            config.set_active_connection_id_limit(value);
        }

        if let Some(value) = protocol_options.disable_encryption {
            config.enable_encryption(!value);
        }

        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN)?);
        let mut tls = create_client_tls_config(&protocol_options)?;

        tls.set_verify(true);

        if let Some(root_certificates) = protocol_options.root_certificates.as_deref() {
            tls.set_ca_certs(root_certificates)?;
        }

        if let Some(root_certificates_pem) = protocol_options.root_certificates_pem.as_deref() {
            tls.add_ca_certs_from_pem(root_certificates_pem)?;
        }

        if let Some(requested_trust_anchors) = protocol_options.requested_trust_anchors.as_deref() {
            tls.set_requested_trust_anchors(requested_trust_anchors)?;
        }

        if let Some(ech_config_list) = protocol_options.ech_config_list.as_deref() {
            tls.set_ech_config_list(ech_config_list);
        }

        if let Some(certificate_verifier) = protocol_options.certificate_verifier.clone() {
            tls.set_certificate_verifier(certificate_verifier)?;
        }

        if let Some(verifier) = protocol_options.asynchronous_certificate_verifier.clone() {
            let notified = waker.clone();

            tls.set_asynchronous_certificate_verifier(
                verifier,
                Arc::new(move || {
                    notified.wake().ok();
                }),
            )?;
        }

        if !protocol_options.certificate_compression.is_empty() {
            tls.enable_certificate_compression(protocol_options.certificate_compression.clone())?;
        }

        config.set_tls_config(tls);

        let state = Rc::new(RefCell::new(InternalState::new(
            protocol_options.response_body_limit,
        )));
        let receive_buffer = Rc::new(RefCell::new(vec![0u8; RECEIVE_BUFFER_SIZE]));
        let handler = ClientHandler::new(state.clone(), receive_buffer.clone());
        let sender = Rc::new(UdpSender::new(poll.registry().try_clone()?));
        let endpoint = Endpoint::new(Box::new(config.clone()), Box::new(handler), sender.clone());

        Ok(Self {
            endpoint,
            config,
            sender,
            state,
            receive_buffer,
            poll,
            events: Events::with_capacity(POLL_EVENT_CAPACITY),
            waker,
        })
    }

    fn connect(&mut self, uri: &Url, remote: SocketAddr) -> AnyError<()> {
        let server_name_owned = uri.domain().map(|s| s.to_string());
        let server_name = server_name_owned.as_deref();
        let local_address = self.sender.bind(remote)?;

        let (session, address_token) = {
            let mut state = self.state.borrow_mut();

            (state.sessions.pop_front(), state.address_token.take())
        };
        let config = self.compose_connection_config();

        let connection_index = self.endpoint.connect(
            local_address,
            remote,
            server_name,
            session.as_deref(),
            address_token.as_deref(),
            config.as_ref(),
        )?;

        let mut state = self.state.borrow_mut();

        state.current_connection_index = Some(connection_index);
        state.has_completed_handshake = false;
        state.has_rejected_early_data = false;

        Ok(())
    }

    fn read_socket(&mut self) -> AnyError<()> {
        let sockets = self.sender.sockets.borrow();
        let mut receive_buffer = self.receive_buffer.borrow_mut();

        for socket in [&sockets.ipv4, &sockets.ipv6].into_iter().flatten() {
            loop {
                match socket.socket.receive_from(&mut receive_buffer) {
                    Ok((read_length, remote_address, ecn_codepoint)) => {
                        let packet_info = PacketInfo {
                            src: remote_address,
                            dst: socket.local_address,
                            time: Instant::now(),
                            ecn_codepoint,
                        };

                        let _ = self
                            .endpoint
                            .recv(&mut receive_buffer[..read_length], &packet_info);
                    }

                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,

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

        self.state
            .borrow_mut()
            .reject_early_data(|session| connection.copy_session_without_early_data(session).ok());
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

    fn settle_idle_connection(&mut self) {
        if self.state.borrow().current_connection_index.is_none() {
            return;
        }

        let _ = self.read_socket();

        self.endpoint.on_timeout(Instant::now());

        let _ = self.endpoint.process_connections();

        self.collect_received_sessions();
    }

    fn start_request_on_connection(
        &mut self,
        connection_index: u64,
        exchange_id: u64,
    ) -> AnyError<()> {
        let state_handle = self.state.clone();

        self.endpoint
            .with_connection_mut(connection_index, |connection| {
                let mut state = state_handle.borrow_mut();
                let can_send_body = {
                    let InternalState {
                        http3, exchanges, ..
                    } = &mut *state;
                    let Some(exchange) = exchanges.get_mut(&exchange_id) else {
                        return;
                    };
                    let stream_limit = Some(connection.peer_max_bidi_streams());

                    if exchange.refused_stream_limit == stream_limit {
                        return;
                    }

                    let Some((uri, request)) = exchange.plan.take() else {
                        return;
                    };
                    let Some(http3) = http3.as_mut() else {
                        exchange.fail("failed to initialize http3".to_string());

                        return;
                    };

                    let stream_id = match http3.stream_new(connection) {
                        Ok(stream_id) => stream_id,

                        Err(Http3Error::TransportError(crate::Error::StreamLimitError)) => {
                            exchange.plan = Some((uri, request));
                            exchange.refused_stream_limit = stream_limit;

                            return;
                        }

                        Err(_) => {
                            exchange.fail("failed to open HTTP/3 stream".to_string());

                            return;
                        }
                    };

                    if let Some(priority) = read_request_priority(&request) {
                        http3
                            .send_priority_update_for_request(connection, stream_id, &priority)
                            .ok();
                    }

                    let headers = build_headers(&uri, &request);
                    let has_body = request
                        .body
                        .as_ref()
                        .is_some_and(|body_bytes| !body_bytes.is_empty());

                    let is_head_blocked =
                        match http3.send_headers(connection, stream_id, &headers, !has_body) {
                            Ok(()) => false,
                            Err(Http3Error::StreamBlocked) => true,

                            Err(err) => {
                                http3.stream_cancel(connection, stream_id).ok();
                                exchange.fail(format!("failed to send headers: {err:?}"));

                                return;
                            }
                        };

                    exchange.stream_id = Some(stream_id);
                    exchange.is_request_sent = true;

                    if exchange.can_send_early_data {
                        exchange.resendable_plan = Some((uri.clone(), request.clone()));
                    }

                    if has_body || is_head_blocked {
                        exchange.pending_body =
                            Some(request.body.map(Bytes::from).unwrap_or_default());
                    }

                    has_body && !is_head_blocked
                };

                if can_send_body {
                    state.flush_pending_body(connection, exchange_id);
                }
            })?;

        Ok(())
    }

    fn admit_early_data(&mut self) {
        let index = self.state.borrow().current_connection_index;

        if let Some(connection) = index
            .and_then(|index| self.endpoint.conn_get_mut(index))
            .filter(|connection| connection.is_in_early_data())
        {
            self.state.borrow_mut().admit_requests(connection);
        }
    }

    fn start_planned_requests(&mut self) -> AnyError<()> {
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
        let Some(connection_index) = connection_index.filter(|_| is_connection_ready) else {
            return Ok(());
        };
        let Some((is_in_early_data, is_handshake_flight_sent)) = self
            .endpoint
            .conn_get_mut(connection_index)
            .map(|connection| {
                (
                    connection.is_in_early_data(),
                    connection.check_handshake_flight_sent(),
                )
            })
        else {
            return Ok(());
        };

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
                exchange.plan.is_some()
                    && !exchange.check_waiting_for_handshake(is_early_data_usable)
            })
            .map(|(exchange_id, _)| *exchange_id)
            .collect();

        for exchange_id in planned {
            self.start_request_on_connection(connection_index, exchange_id)?;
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

    fn settle_connection(&mut self) -> Result<(), RequestFailure> {
        self.settle_idle_connection();

        if self.check_usable() {
            return Ok(());
        }

        let reason = if self.check_idle() {
            "the connection is closed"
        } else {
            "the connection goes away"
        };

        Err(RequestFailure::Unprocessed(reason.to_string()))
    }

    pub fn open(&mut self, uri: &Url, remote: SocketAddr) -> Result<(), RequestFailure> {
        match self.settle_connection() {
            Err(_) if self.check_idle() => {
                self.state.borrow_mut().reset_connection();

                self.connect(uri, remote)
                    .map_err(|error| RequestFailure::Unprocessed(error.to_string()))
            }
            settled => settled,
        }
    }

    pub fn start_request<N, V>(
        &mut self,
        uri: &Url,
        request: RequestOptions<N, V>,
    ) -> Result<u64, RequestFailure>
    where
        N: AsRef<str>,
        V: AsRef<str>,
    {
        let owned_headers = request.headers.map(|list| {
            list.into_iter()
                .map(|(name, val)| (name.as_ref().to_string(), val.as_ref().to_string()))
                .collect()
        });
        let owned_request = RequestOptions {
            method: request.method,
            headers: owned_headers,
            body: request.body,
        };

        self.settle_connection()?;

        let mut state = self.state.borrow_mut();
        let exchange_id = state.next_exchange_id;

        state.next_exchange_id += 1;
        state
            .exchanges
            .insert(exchange_id, Exchange::new(uri.clone(), owned_request));

        Ok(exchange_id)
    }

    pub fn set_resumption(&mut self, session: Option<Vec<u8>>, address_token: Option<Vec<u8>>) {
        let mut state = self.state.borrow_mut();

        if let Some(session) = session {
            state.store_session(session);
        }

        if address_token.is_some() {
            state.address_token = address_token;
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
        self.read_socket()?;
        self.endpoint.on_timeout(Instant::now());
        self.endpoint.resume_verified_handshakes();
        self.admit_early_data();
        self.endpoint.process_connections()?;
        self.collect_received_sessions();
        self.start_planned_requests()?;
        self.endpoint.process_connections()?;

        Ok(())
    }

    pub fn wait(&mut self, maximum: Duration) -> AnyError<()> {
        let timeout = self
            .endpoint
            .timeout()
            .map_or(maximum, |timeout| timeout.min(maximum));

        match self.poll.poll(&mut self.events, Some(timeout)) {
            Ok(()) => Ok(()),

            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => Ok(()),

            Err(error) => Err(Box::new(error)),
        }
    }

    pub fn cancel_request(&mut self, exchange_id: u64) {
        let is_finished = self
            .state
            .borrow()
            .exchanges
            .get(&exchange_id)
            .is_none_or(|exchange| exchange.is_finished);

        if !is_finished {
            self.cancel_stream(exchange_id);
        }

        self.state.borrow_mut().exchanges.remove(&exchange_id);
    }

    pub fn fail_requests(&mut self, reason: &str) {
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

    pub fn take_outcome(&mut self, exchange_id: u64) -> Option<Result<Response, RequestFailure>> {
        let mut state = self.state.borrow_mut();

        if !state.exchanges.get(&exchange_id)?.is_finished {
            return None;
        }

        let response_body_limit = state.response_body_limit;
        let exchange = state.exchanges.remove(&exchange_id)?;

        Some(match exchange.error.clone() {
            Some(reason) => Err(exchange.classify_failure(reason, response_body_limit)),
            None => Ok(exchange.build_response()),
        })
    }

    pub fn take_early_hints(&mut self, exchange_id: u64) -> Vec<ResponseHead> {
        self.state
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

    pub fn take_response_head(&mut self, exchange_id: u64) -> Option<ResponseHead> {
        self.state
            .borrow_mut()
            .exchanges
            .get_mut(&exchange_id)?
            .take_head()
    }

    pub fn take_received_sessions(&mut self) -> Vec<Vec<u8>> {
        self.collect_received_sessions();
        self.state.borrow_mut().sessions.drain(..).rev().collect()
    }

    pub fn take_address_token(&mut self) -> Option<Vec<u8>> {
        self.state.borrow_mut().address_token.take()
    }
}

struct ClientHandler {
    state: Rc<RefCell<InternalState>>,
    receive_buffer: Rc<RefCell<Vec<u8>>>,
}

impl ClientHandler {
    fn check_current(&self, connection: &Connection) -> bool {
        self.state
            .borrow()
            .current_connection_index
            .is_none_or(|index| connection.index() == Some(index))
    }

    fn new(state: Rc<RefCell<InternalState>>, receive_buffer: Rc<RefCell<Vec<u8>>>) -> Self {
        Self {
            state,
            receive_buffer,
        }
    }

    fn receive_body(&self, connection: &mut Connection, stream_id: u64, buffer_bytes: &mut [u8]) {
        loop {
            let read_result = {
                let mut state_mut = self.state.borrow_mut();

                match state_mut.http3.as_mut() {
                    Some(http3) => http3.recv_body(connection, stream_id, buffer_bytes),
                    None => return,
                }
            };

            let Ok(read_length) = read_result else {
                return;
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
            let received = exchange.response_body.len() + read_length;

            if response_body_limit.is_some_and(|limit| received > limit) {
                exchange.is_oversized = true;
                exchange.fail("the response body passed its limit".to_string());
                state_mut.cancel_stream(connection, exchange_id);

                return;
            }

            exchange
                .response_body
                .extend_from_slice(&buffer_bytes[..read_length]);
        }
    }
}

impl TransportHandler for ClientHandler {
    fn on_conn_created(&mut self, _: &mut Connection) {}

    fn on_conn_closed(&mut self, conn: &mut Connection) {
        if !self.check_current(conn) {
            return;
        }

        let mut state = self.state.borrow_mut();

        if conn.check_early_data_rejected() {
            state.reject_early_data(|session| conn.copy_session_without_early_data(session).ok());
        }

        for session in conn.take_received_sessions() {
            state.store_session(session);
        }

        state.record_smoothed_rtt(conn);

        let reason = if let Some(local_err) = conn.local_error().filter(|error| !error.is_app) {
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
        } else if conn.is_reset() {
            "stateless reset".to_string()
        } else {
            "connection closed".to_string()
        };

        state.fail_open_exchanges(&reason);
        state.reset_connection();
    }

    fn on_stream_created(&mut self, _: &mut Connection, _stream_id: u64) {}

    fn on_stream_writable(&mut self, connection: &mut Connection, stream_id: u64) {
        let mut state = self.state.borrow_mut();

        if state.current_connection_index != connection.index() {
            return;
        }

        if let Some(exchange_id) = state.read_exchange_id(stream_id) {
            state.flush_pending_body(connection, exchange_id);

            return;
        }

        let Some(http3) = state.http3.as_mut() else {
            return;
        };

        let _ = connection.stream_want_write(stream_id, false);

        if let Err(error) = http3.flush_qpack_streams(connection) {
            state.fail_open_exchanges(&format!("failed to send QPACK instructions: {error:?}"));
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

        let mut state = self.state.borrow_mut();

        state.admit_requests(connection);
        state.has_completed_handshake = true;
    }

    fn on_stream_readable(&mut self, connection: &mut Connection, _stream_id: u64) {
        if !self.check_current(connection) {
            return;
        }

        let mut buffer_bytes = self.receive_buffer.borrow_mut();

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
                    let Some(exchange) = state.exchanges.get_mut(&exchange_id) else {
                        continue;
                    };

                    exchange.receive_headers(headers);

                    if exchange.check_rejected_as_too_early(connection.check_early_data_accepted())
                    {
                        exchange.prepare_resend_without_early_data();
                        state.cancel_stream(connection, exchange_id);
                    }
                }

                Ok((stream_id, Http3Event::Data)) => {
                    self.receive_body(connection, stream_id, &mut buffer_bytes);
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

                    // Chrome closes the connection over an answer that ends before its final head.
                    // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/http/quic_spdy_stream.cc
                    if exchange.response_status.is_none() {
                        let reason = "the stream ended before a response status arrived";

                        state_mut.fail_open_exchanges(reason);
                        let _ = connection.close(
                            true,
                            Http3Error::FrameUnexpected.to_wire(),
                            reason.as_bytes(),
                        );

                        return;
                    }

                    exchange.is_finished = true;

                    state_mut.release_stream(connection, exchange_id);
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
                    state_mut.release_stream(connection, exchange_id);
                }

                Ok((goaway_id, Http3Event::GoAway)) => {
                    let mut state_mut = self.state.borrow_mut();

                    state_mut.is_connection_draining = true;

                    // Chrome leaves the stream without a RESET_STREAM frame.
                    // https://chromium.googlesource.com/chromium/src/+/refs/tags/159.0.8154.104/net/quic/quic_chromium_client_stream.cc
                    for exchange in state_mut.exchanges.values_mut().filter(|exchange| {
                        !exchange.is_finished
                            && exchange
                                .stream_id
                                .is_none_or(|stream_id| stream_id >= goaway_id)
                    }) {
                        exchange.stream_id = None;
                        exchange.pending_body = None;
                        exchange.is_unprocessed = true;
                        exchange.fail(format!("the server goes away below stream {goaway_id}"));
                    }
                }

                Err(Http3Error::Done) => return,

                Err(error) => {
                    self.state
                        .borrow_mut()
                        .fail_open_exchanges(&format!("http3 error: {error:?}"));
                    let _ = connection.close(true, error.to_wire(), b"");

                    return;
                }
            }
        }
    }
}

fn create_client_tls_config(protocol_options: &ClientProtocolOptions) -> crate::Result<TlsConfig> {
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
        TlsConfig::new_client_config_without_trust_anchors(
            application_protocols,
            protocol_options.enable_early_data,
        )
    } else {
        TlsConfig::new_client_config(application_protocols, protocol_options.enable_early_data)
    }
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

fn read_request_priority<N, V>(request: &RequestOptions<N, V>) -> Option<Http3Priority>
where
    N: AsRef<str>,
    V: AsRef<str>,
{
    request
        .headers
        .as_ref()?
        .iter()
        .find(|(name, _)| name.as_ref().eq_ignore_ascii_case(PRIORITY_HEADER_NAME))
        .and_then(|(_, value)| Http3Priority::try_from(value.as_ref().as_bytes()).ok())
        .filter(|priority| *priority != Http3Priority::default())
}

fn build_headers<N, V>(uri: &Url, req: &RequestOptions<N, V>) -> Vec<Header>
where
    N: AsRef<str>,
    V: AsRef<str>,
{
    let host_string = match uri.host_str() {
        Some(host_value) => host_value.to_string(),
        None => String::new(),
    };

    let authority = if let Some(port_value) = uri.port() {
        format!("{}:{}", host_string, port_value)
    } else {
        host_string
    };

    let mut header_list = vec![
        Header::new(b":method", req.method.as_str().as_bytes()),
        Header::new(b":authority", authority.as_bytes()),
        Header::new(b":scheme", uri.scheme().as_bytes()),
        Header::new(b":path", uri[url::Position::BeforePath..].as_bytes()),
    ];
    let mut has_content_length = false;

    if let Some(custom_headers) = &req.headers {
        for (header_name, header_value) in custom_headers {
            has_content_length |= header_name
                .as_ref()
                .eq_ignore_ascii_case(CONTENT_LENGTH_HEADER_NAME);
            header_list.push(Header::new(
                header_name.as_ref().as_bytes(),
                header_value.as_ref().as_bytes(),
            ));
        }
    }

    if let Some(payload_bytes) = req.body.as_ref().filter(|_| !has_content_length) {
        header_list.push(Header::new(
            CONTENT_LENGTH_HEADER_NAME.as_bytes(),
            payload_bytes.len().to_string().as_bytes(),
        ));
    }

    header_list
}

fn build_response_headers(headers: &[Header]) -> Value {
    let mut header_map: BTreeMap<String, Value> = BTreeMap::new();

    for header in headers {
        let name = String::from_utf8_lossy(header.name()).into_owned();
        let value = String::from_utf8_lossy(header.value()).into_owned();

        match header_map.get_mut(&name) {
            Some(existing) => match existing {
                Value::String(prev) => {
                    let arr = vec![Value::String(prev.clone()), Value::String(value)];

                    *existing = Value::Array(arr);
                }

                Value::Array(list) => {
                    list.push(Value::String(value));
                }

                _ => {
                    header_map.insert(name, Value::String(value));
                }
            },
            None => {
                header_map.insert(name, Value::String(value));
            }
        }
    }

    Value::Object(header_map.into_iter().collect())
}

struct ClientSocket {
    socket: EcnSocket,
    local_address: SocketAddr,
    token: Token,
    is_waiting_for_writable: bool,
}

impl ClientSocket {
    fn bind(registry: &Registry, local: SocketAddr, token: Token) -> std::io::Result<Self> {
        let std_socket = std::net::UdpSocket::bind(local)?;

        std_socket.set_nonblocking(true)?;

        let mut udp_socket = UdpSocket::from_std(std_socket);

        registry.register(&mut udp_socket, token, Interest::READABLE)?;

        Ok(Self {
            local_address: udp_socket.local_addr()?,
            socket: EcnSocket::create(udp_socket)?,
            token,
            is_waiting_for_writable: false,
        })
    }

    fn send(
        &mut self,
        registry: &Registry,
        buffer: &[u8],
        destination: SocketAddr,
    ) -> std::io::Result<usize> {
        let result = loop {
            match self.socket.udp_socket.send_to(buffer, destination) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}

                result => break result,
            }
        };
        let is_blocked = result
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::WouldBlock);

        self.wait_for_writable(registry, is_blocked)?;

        result
    }

    fn wait_for_writable(&mut self, registry: &Registry, is_waiting: bool) -> std::io::Result<()> {
        if self.is_waiting_for_writable == is_waiting {
            return Ok(());
        }

        let interest = if is_waiting {
            Interest::READABLE | Interest::WRITABLE
        } else {
            Interest::READABLE
        };

        registry.reregister(&mut self.socket.udp_socket, self.token, interest)?;
        self.is_waiting_for_writable = is_waiting;

        Ok(())
    }
}

#[derive(Default)]
struct ClientSockets {
    ipv4: Option<ClientSocket>,
    ipv6: Option<ClientSocket>,
}

impl ClientSockets {
    fn select(&mut self, address: SocketAddr) -> &mut Option<ClientSocket> {
        if address.is_ipv4() {
            &mut self.ipv4
        } else {
            &mut self.ipv6
        }
    }

    fn check_waiting_for_writable(&self) -> bool {
        [&self.ipv4, &self.ipv6]
            .into_iter()
            .flatten()
            .any(|socket| socket.is_waiting_for_writable)
    }
}

struct UdpSender {
    registry: Registry,
    sockets: RefCell<ClientSockets>,
    no_buffer_space_retry_count: Cell<u32>,
    no_buffer_space_retry_time: Cell<Instant>,
}

impl UdpSender {
    fn new(registry: Registry) -> Self {
        Self {
            registry,
            sockets: RefCell::new(ClientSockets::default()),
            no_buffer_space_retry_count: Cell::new(0),
            no_buffer_space_retry_time: Cell::new(Instant::now()),
        }
    }

    fn bind(&self, remote: SocketAddr) -> std::io::Result<SocketAddr> {
        let (unspecified, token) = if remote.is_ipv4() {
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), IPV4_SOCKET_TOKEN)
        } else {
            (IpAddr::V6(Ipv6Addr::UNSPECIFIED), IPV6_SOCKET_TOKEN)
        };
        let mut sockets = self.sockets.borrow_mut();
        let socket = sockets.select(remote);

        if let Some(socket) = socket {
            return Ok(socket.local_address);
        }

        let local = SocketAddr::new(unspecified, 0);

        Ok(socket
            .insert(ClientSocket::bind(&self.registry, local, token)?)
            .local_address)
    }

    fn send_packet(&self, buffer: &[u8], destination: SocketAddr) -> std::io::Result<usize> {
        self.sockets
            .borrow_mut()
            .select(destination)
            .as_mut()
            .ok_or_else(|| std::io::Error::other("no socket of the destination's family"))?
            .send(&self.registry, buffer, destination)
    }

    fn settle_send_error(&self, error: std::io::Error, sent_count: usize) -> crate::Result<usize> {
        let retry_count = self.no_buffer_space_retry_count.get();

        if error.kind() == std::io::ErrorKind::WouldBlock {
            return Ok(sent_count);
        }

        if error.raw_os_error() == Some(NO_BUFFER_SPACE_ERROR)
            && retry_count < NO_BUFFER_SPACE_RETRY_LIMIT
        {
            self.no_buffer_space_retry_time
                .set(Instant::now() + NO_BUFFER_SPACE_FIRST_RETRY_DELAY * (1 << retry_count));
            self.no_buffer_space_retry_count.set(retry_count + 1);

            return Ok(sent_count);
        }

        if sent_count > 0 {
            return Ok(sent_count);
        }

        self.no_buffer_space_retry_count.set(0);

        if error.raw_os_error() == Some(MESSAGE_TOO_BIG_ERROR) {
            return Err(crate::Error::MessageTooBig);
        }

        Err(error.into())
    }
}

impl PacketSendHandler for UdpSender {
    fn on_packets_send(&self, packets: &[(Vec<u8>, PacketInfo)]) -> crate::Result<usize> {
        if Instant::now() < self.no_buffer_space_retry_time.get() {
            return Ok(0);
        }

        for (sent_count, (buffer, packet_info)) in packets.iter().enumerate() {
            if let Err(error) = self.send_packet(buffer, packet_info.dst) {
                return self.settle_send_error(error, sent_count);
            }

            self.no_buffer_space_retry_count.set(0);
        }

        Ok(packets.len())
    }

    fn retry_time(&self) -> Option<Instant> {
        (!self.sockets.borrow().check_waiting_for_writable())
            .then(|| self.no_buffer_space_retry_time.get())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_NO_BUFFER_SPACE_RETRY_DELAYS_MILLISECONDS: [u64; 12] =
        [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048];
    const RECEIVE_TIMEOUT: Duration = Duration::from_secs(5);
    const HELD_RETRY_DELAY: Duration = Duration::from_secs(3600);
    const REFUSED_PORT: u16 = 443;
    const OVERSIZED_DATAGRAM_LENGTH: usize = u16::MAX as usize + 1;

    fn build_sender() -> (Poll, UdpSender, std::net::UdpSocket, SocketAddr) {
        let poll = Poll::new().unwrap();
        let sender = UdpSender::new(poll.registry().try_clone().unwrap());
        let receiver =
            std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let source = sender.bind(receiver.local_addr().unwrap()).unwrap();

        receiver.set_read_timeout(Some(RECEIVE_TIMEOUT)).unwrap();

        (poll, sender, receiver, source)
    }

    fn build_packet(
        payload: &[u8],
        source: SocketAddr,
        destination: SocketAddr,
    ) -> (Vec<u8>, PacketInfo) {
        (
            payload.to_vec(),
            PacketInfo {
                src: source,
                dst: destination,
                time: Instant::now(),
                ecn_codepoint: crate::EcnCodepoint::NotEct,
            },
        )
    }

    fn build_no_buffer_space_error() -> std::io::Error {
        std::io::Error::from_raw_os_error(NO_BUFFER_SPACE_ERROR)
    }

    #[test]
    fn no_buffer_space_is_retried_twelve_times_with_doubling_delays_before_the_write_fails() {
        let (_, sender, ..) = build_sender();
        let retry_limit = CHROME_NO_BUFFER_SPACE_RETRY_DELAYS_MILLISECONDS.len();
        let attempts: Vec<(Option<usize>, Duration, Duration)> = (0..=retry_limit)
            .map(|_| {
                let before = Instant::now();
                let result = sender.settle_send_error(build_no_buffer_space_error(), 0);
                let after = Instant::now();
                let retry_time = sender.no_buffer_space_retry_time.get();

                (
                    result.ok(),
                    retry_time.saturating_duration_since(after),
                    retry_time.saturating_duration_since(before),
                )
            })
            .collect();
        let (retries, failure) = attempts.split_at(retry_limit);
        let are_retries_scheduled = retries
            .iter()
            .zip(CHROME_NO_BUFFER_SPACE_RETRY_DELAYS_MILLISECONDS)
            .all(|((result, shortest, longest), milliseconds)| {
                let delay = Duration::from_millis(milliseconds);

                *result == Some(0) && *shortest <= delay && delay <= *longest
            });

        assert_eq!(
            (
                are_retries_scheduled,
                failure.first().map(|(result, ..)| *result),
                sender.no_buffer_space_retry_count.get()
            ),
            (true, Some(None), 0),
            "QuicChromiumPacketWriter retries ERR_NO_BUFFER_SPACE after 1 << retry_count milliseconds up to kMaxRetries, 12 times, and then reports the write error and starts counting again"
        );
    }

    #[test]
    fn a_datagram_waits_out_a_no_buffer_space_retry_and_a_sent_datagram_clears_the_retries() {
        let (_, sender, receiver, source) = build_sender();
        let destination = receiver.local_addr().unwrap();
        let mut buffer = [0; 16];

        sender
            .settle_send_error(build_no_buffer_space_error(), 0)
            .unwrap();
        sender
            .no_buffer_space_retry_time
            .set(Instant::now() + HELD_RETRY_DELAY);

        let held = sender.on_packets_send(&[build_packet(b"held", source, destination)]);

        sender.no_buffer_space_retry_time.set(Instant::now());

        let sent = sender.on_packets_send(&[build_packet(b"sent", source, destination)]);
        let received = receiver
            .recv(&mut buffer)
            .map(|length| buffer[..length].to_vec())
            .ok();

        assert_eq!(
            (
                held.ok(),
                sent.ok(),
                received,
                sender.no_buffer_space_retry_count.get()
            ),
            (Some(0), Some(1), Some(b"sent".to_vec()), 0),
            "a write waits for the retry timer of ERR_NO_BUFFER_SPACE without touching the socket, and a completed write resets the retry count as QuicChromiumPacketWriter::OnWriteComplete does"
        );
    }

    #[test]
    fn only_an_error_on_the_first_datagram_of_a_send_other_than_would_block_is_a_write_error() {
        let (_, sender, ..) = build_sender();
        let would_block = sender.settle_send_error(std::io::ErrorKind::WouldBlock.into(), 0);
        let after_sent = sender.settle_send_error(std::io::ErrorKind::PermissionDenied.into(), 1);
        let first = sender.settle_send_error(std::io::ErrorKind::PermissionDenied.into(), 0);

        assert_eq!(
            (
                would_block.ok(),
                after_sent.ok(),
                matches!(first, Err(crate::Error::IoError(_)))
            ),
            (Some(0), Some(1), true),
            "a socket that would block holds the datagram as ERR_IO_PENDING does, the datagrams sent before an error count as sent and the failed one is tried again at the head of the next send, and an error on that one is the write error"
        );
    }

    #[test]
    fn a_blocked_socket_wakes_the_wait_once_writable_and_its_next_datagram_stops_the_wakes() {
        let (mut poll, sender, receiver, source) = build_sender();
        let destination = receiver.local_addr().unwrap();
        let mut events = Events::with_capacity(POLL_EVENT_CAPACITY);
        let mut check_woken = |timeout| {
            poll.poll(&mut events, Some(timeout)).unwrap();
            events
                .iter()
                .any(|event| event.token() == IPV4_SOCKET_TOKEN && event.is_writable())
        };

        sender
            .sockets
            .borrow_mut()
            .select(destination)
            .as_mut()
            .unwrap()
            .wait_for_writable(&sender.registry, true)
            .unwrap();

        let blocked_retry_time = sender.retry_time();
        let is_woken = check_woken(RECEIVE_TIMEOUT);
        let sent = sender.on_packets_send(&[build_packet(b"sent", source, destination)]);
        let is_woken_after_sent = check_woken(Duration::ZERO);

        assert_eq!(
            (
                blocked_retry_time,
                is_woken,
                sent.ok(),
                is_woken_after_sent,
                sender.retry_time().is_some()
            ),
            (None, true, Some(1), false, true),
            "QuicChromiumPacketWriter answers ERR_IO_PENDING by waiting for the socket's write callback instead of a timer, so a blocked socket asks the poll for writability and sets no retry time, and the next completed write stops asking, so the wait neither spins nor misses the socket draining"
        );
    }

    #[test]
    fn a_datagram_the_system_refuses_is_a_write_error() {
        let (_, sender, _, source) = build_sender();
        let broadcast = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), REFUSED_PORT);
        let refused = sender.on_packets_send(&[build_packet(b"refused", source, broadcast)]);

        assert!(
            matches!(refused, Err(crate::Error::IoError(_))),
            "a datagram to the broadcast address from a socket without SO_BROADCAST fails with EACCES or WSAEACCES on every system, which is reported instead of being held as a would-block, got {refused:?}"
        );
    }

    #[test]
    fn a_datagram_longer_than_udp_carries_is_a_message_too_big_write_error() {
        let (_, sender, receiver, source) = build_sender();
        let destination = receiver.local_addr().unwrap();
        let oversized = vec![0; OVERSIZED_DATAGRAM_LENGTH];
        let alone = sender.on_packets_send(&[build_packet(&oversized, source, destination)]);
        let behind_sent = sender.on_packets_send(&[
            build_packet(b"sent", source, destination),
            build_packet(&oversized, source, destination),
        ]);

        assert_eq!(
            (alone, behind_sent),
            (Err(crate::Error::MessageTooBig), Ok(1)),
            "a datagram the system refuses as too long, with EMSGSIZE or WSAEMSGSIZE on every system, is ERR_MSG_TOO_BIG to QuicChromiumPacketWriter and the message-too-big write error QuicConnection answers with a CONNECTION_CLOSE, while the datagrams sent before it count as sent"
        );
    }

    #[test]
    fn a_connection_whose_datagram_the_system_refuses_closes_at_once_and_holds_nothing() {
        let mut client = Client::new(None).unwrap();
        let url = Url::parse("https://example.com/").unwrap();

        client
            .open(
                &url,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), REFUSED_PORT),
            )
            .unwrap();

        let started =
            client.start_request(&url, RequestOptions::<String, String>::new(HttpMethod::Get));

        client.service().unwrap();

        assert_eq!(
            (started, client.check_open(), client.endpoint.timeout()),
            (
                Err(RequestFailure::Unprocessed(
                    "the connection is closed".to_string()
                )),
                false,
                None
            ),
            "QuicConnection::OnWriteError closes the connection at the first failed write so the request is returned unwritten and nothing is left queued or timed, instead of the datagram being retried every millisecond until the handshake times out"
        );
    }

    #[test]
    fn a_default_client_uses_cubic_with_the_windows_and_pacing_of_the_quiche_default_sender() {
        let client = Client::new(None).unwrap();
        let recovery = &client.config.recovery;

        assert_eq!(
            (
                recovery.congestion_control_algorithm,
                recovery.initial_congestion_window,
                recovery.min_congestion_window,
                recovery.enable_pacing,
            ),
            (CongestionControlAlgorithm::Cubic, 32, 2, true),
            "QuicConnection takes GetDefaultCongestionControlType, which is kCubicBytes while quic_default_to_bbr and quic_default_to_bbr_v2 keep their external value false, and TcpCubicSenderBytes starts at kInitialCongestionWindow 32 segments with kDefaultMinimumCongestionWindow 2 segments, paced by PacingSender"
        );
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
        let request_options = RequestOptions::new(HttpMethod::Extension("PROPFIND".to_string()));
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
        let uri = Url::parse("https://example.com:8443/path?q=1").unwrap();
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

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use crate::codec::Decoder;
    use crate::h3::frame::{HEADERS_FRAME_TYPE, Http3Frame};
    use crate::h3::qpack::{QpackDecoder, QpackEncoder};
    use crate::h3::stream::{
        HTTP3_CONTROL_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE,
    };
    use crate::trans_param::TransportParams;
    use bytes::Buf;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    const DYNAMIC_TABLE_CAPACITY: u64 = 4096;
    const DYNAMIC_TABLE_BLOCKED_STREAMS: u64 = 1;
    const DYNAMIC_TABLE_WAIT_ROUNDS: u32 = 200;
    const FRAME_BUFFER_LENGTH: usize = 1024;
    const PROBE_HEADER_NAME: &str = "x-probe";
    const PROBE_HEADER_VALUE: &str = "dynamic";
    const PADDING_HEADER_NAME: &str = "x-padding";
    const PADDING_LENGTH: usize = 1500;
    const SMALL_STREAM_WINDOW: u32 = 512;
    const LAZY_ENCODER_STREAM_DELAY: Duration = Duration::from_millis(50);
    const TOO_EARLY_PATH_PREFIX: &str = "/too-early";
    const QUIC_EARLY_DATA_SIZE: u32 = u32::MAX;
    const ANSWER_BEFORE_BODY_PATH: &str = "/answer-before-body";
    const ANSWER_BEFORE_BODY_DELAY: Duration = Duration::from_millis(100);
    const ANSWER_BEFORE_BODY: &[u8] = b"too large";
    const PAYLOAD_TOO_LARGE_STATUS: u16 = 413;
    const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
    const RECEIVE_DEADLINE: Duration = Duration::from_secs(5);
    const HELD_PATH: &str = "/held";
    const HELD_ANSWER_DELAY: Duration = Duration::from_millis(100);
    const SMALL_CONNECTION_WINDOW: u32 = 16 * 1024;
    const LARGE_BODY_LENGTH: usize = 200_000;
    const IDLE_OBSERVATION: Duration = Duration::from_millis(200);
    const IDLE_WAKE_LIMIT: usize = 40;
    const LOCAL_CLOSE_ERROR_CODE: u64 = 0xa;
    const LOCAL_CLOSE_REASON: &str = "protocol violation";

    static ANSWERED_PATHS: std::sync::LazyLock<Mutex<std::collections::HashMap<String, usize>>> =
        std::sync::LazyLock::new(|| Mutex::new(std::collections::HashMap::new()));

    struct Loopback {
        address: SocketAddr,
        roots: tempfile::NamedTempFile,
        _runtime: tokio::runtime::Runtime,
    }

    #[derive(Default)]
    struct DynamicTableRecord {
        uni_streams: Vec<(u64, u64)>,
        sections: Vec<(usize, u64)>,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Departure {
        Stays,
        GoesAwayAfterAccepting,
    }

    #[derive(Clone, Copy, Debug)]
    enum UploadEnd {
        Answer(&'static str),
        Reset,
        GoAway,
    }

    fn serve_with_transport<F: Future<Output = ()> + Send + 'static>(
        transport: quinn::TransportConfig,
        max_early_data_size: u32,
        serve_endpoint: impl FnOnce(quinn::Endpoint) -> F,
    ) -> Loopback {
        let certified = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
        ])
        .unwrap();
        let mut roots = tempfile::NamedTempFile::new().unwrap();

        roots.write_all(certified.cert.pem().as_bytes()).unwrap();
        roots.flush().unwrap();

        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der());
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certified.cert.der().clone()], key.into())
        .unwrap();

        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.max_early_data_size = max_early_data_size;

        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));

        server.transport_config(Arc::new(transport));

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let endpoint = {
            let _entered = runtime.enter();

            quinn::Endpoint::server(server, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .unwrap()
        };
        let address = endpoint.local_addr().unwrap();

        runtime.spawn(serve_endpoint(endpoint));

        Loopback {
            address,
            roots,
            _runtime: runtime,
        }
    }

    fn serve_with_early_data<F: Future<Output = ()> + Send + 'static>(
        stream_window: u32,
        max_early_data_size: u32,
        serve_endpoint: impl FnOnce(quinn::Endpoint) -> F,
    ) -> Loopback {
        let mut transport = quinn::TransportConfig::default();

        transport.stream_receive_window(stream_window.into());

        serve_with_transport(transport, max_early_data_size, serve_endpoint)
    }

    fn serve<F: Future<Output = ()> + Send + 'static>(
        stream_window: u32,
        serve_endpoint: impl FnOnce(quinn::Endpoint) -> F,
    ) -> Loopback {
        serve_with_early_data(stream_window, 0, serve_endpoint)
    }

    async fn answer_request(
        request: http::Request<()>,
        mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ) {
        if request.uri().path() == ANSWER_BEFORE_BODY_PATH {
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            tokio::time::sleep(ANSWER_BEFORE_BODY_DELAY).await;

            let response = http::Response::builder()
                .status(PAYLOAD_TOO_LARGE_STATUS)
                .body(())
                .unwrap();

            if stream.send_response(response).await.is_ok()
                && stream
                    .send_data(Bytes::from_static(ANSWER_BEFORE_BODY))
                    .await
                    .is_ok()
            {
                let _ = stream.finish().await;
            }

            return;
        }

        let mut received = 0;

        while let Ok(Some(chunk)) = stream.recv_data().await {
            received += chunk.remaining();
        }

        match request.uri().path() {
            HELD_PATH => tokio::time::sleep(HELD_ANSWER_DELAY).await,

            "/reset" => {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);

                return;
            }

            "/rejected" => {
                stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);

                return;
            }

            "/informational" => {
                let early_hints = http::Response::builder()
                    .status(EARLY_HINTS_STATUS)
                    .header("alt-svc", "h3=\":443\"")
                    .body(())
                    .unwrap();
                let continuing = http::Response::builder().status(100).body(()).unwrap();
                let response = http::Response::builder()
                    .status(200)
                    .header("x-final", "yes")
                    .body(())
                    .unwrap();
                let mut trailers = http::HeaderMap::new();

                trailers.insert("x-trailer", http::HeaderValue::from_static("yes"));

                if stream.send_response(early_hints).await.is_ok()
                    && stream.send_response(continuing).await.is_ok()
                    && stream.send_response(response).await.is_ok()
                    && stream.send_data(Bytes::from_static(b"body")).await.is_ok()
                    && stream.send_trailers(trailers).await.is_ok()
                {
                    let _ = stream.finish().await;
                }

                return;
            }

            "/reset-after-headers" => {
                let response = http::Response::builder().status(200).body(()).unwrap();

                if stream.send_response(response).await.is_ok()
                    && stream
                        .send_data(Bytes::from_static(b"partial"))
                        .await
                        .is_ok()
                {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    stream.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
                }

                return;
            }

            _ => {}
        }

        let path = request.uri().path().to_string();
        let answers = {
            let mut answered = ANSWERED_PATHS.lock().unwrap();
            let answers = answered.entry(path.clone()).or_default();

            *answers += 1;
            *answers
        };
        let status = if path.starts_with(TOO_EARLY_PATH_PREFIX) && answers == 1 {
            TOO_EARLY_STATUS
        } else {
            200
        };
        let response = http::Response::builder().status(status).body(()).unwrap();
        let body = if request.uri().path() == "/large" {
            Bytes::from(vec![b'a'; 64 * 1024])
        } else {
            Bytes::from(received.to_string())
        };

        if stream.send_response(response).await.is_ok() {
            let _ = stream.send_data(body).await;
            let _ = stream.finish().await;
        }
    }

    async fn serve_requests(connection: quinn::Connection, departure: Departure) {
        let Ok(mut http3) =
            h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection)).await
        else {
            return;
        };

        while let Ok(Some(resolver)) = http3.accept().await {
            if departure == Departure::GoesAwayAfterAccepting {
                let _ = http3.shutdown(1).await;
            }

            tokio::spawn(async move {
                if let Ok((request, stream)) = resolver.resolve_request().await {
                    answer_request(request, stream).await;
                }
            });
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    async fn serve_connections(endpoint: quinn::Endpoint, departure: Departure) {
        let mut connections = 0;

        while let Some(incoming) = endpoint.accept().await {
            connections += 1;

            let departure = if connections == 1 {
                departure
            } else {
                Departure::Stays
            };

            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    serve_requests(connection, departure).await;
                }
            });
        }
    }

    fn serve_loopback_departing(stream_window: u32, departure: Departure) -> Loopback {
        serve(stream_window, move |endpoint| {
            serve_connections(endpoint, departure)
        })
    }

    struct ServerCloser {
        requests: std::sync::mpsc::Sender<()>,
        confirmations: std::sync::mpsc::Receiver<()>,
    }

    impl ServerCloser {
        fn close_connection(&self) {
            self.requests.send(()).unwrap();
            self.confirmations
                .recv_timeout(VERIFICATION_DEADLINE)
                .unwrap();
        }
    }

    fn serve_loopback_closing_on_request() -> (Loopback, ServerCloser) {
        let (requests, requested) = std::sync::mpsc::channel();
        let (confirms, confirmations) = std::sync::mpsc::channel();
        let loopback = serve(1 << 20, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(connection) = incoming.await
            {
                tokio::spawn(serve_requests(connection.clone(), Departure::Stays));

                if let Ok(Ok(())) = tokio::task::spawn_blocking(move || requested.recv()).await {
                    connection.close(0u32.into(), b"done");
                    endpoint.wait_idle().await;
                    let _ = confirms.send(());
                }
            }

            serve_connections(endpoint, Departure::Stays).await;
        });

        (
            loopback,
            ServerCloser {
                requests,
                confirmations,
            },
        )
    }

    fn serve_loopback(stream_window: u32) -> Loopback {
        serve_loopback_departing(stream_window, Departure::Stays)
    }

    async fn read_varint(stream: &mut quinn::RecvStream) -> Option<u64> {
        let mut first = [0u8; 1];
        stream.read_exact(&mut first).await.ok()?;

        let length = 1 << (first[0] >> 6);
        let mut bytes = [0u8; 8];
        bytes[0] = first[0] & 0x3f;
        stream.read_exact(&mut bytes[1..length]).await.ok()?;

        Some(
            bytes[..length]
                .iter()
                .fold(0, |value, byte| (value << 8) | u64::from(*byte)),
        )
    }

    async fn read_headers_frame(stream: &mut quinn::RecvStream) -> Option<Vec<u8>> {
        loop {
            let frame_type = read_varint(stream).await?;
            let length = read_varint(stream).await?;
            let mut payload = vec![0; usize::try_from(length).ok()?];
            stream.read_exact(&mut payload).await.ok()?;

            if frame_type == HEADERS_FRAME_TYPE {
                return Some(payload);
            }
        }
    }

    fn encode_frame(frame: Http3Frame) -> Vec<u8> {
        let mut bytes = vec![0; FRAME_BUFFER_LENGTH];
        let length = frame.encode(&mut bytes).unwrap();
        bytes.truncate(length);

        bytes
    }

    async fn read_uni_stream(
        mut stream: quinn::RecvStream,
        decoder: Arc<Mutex<QpackDecoder>>,
        record: Arc<Mutex<DynamicTableRecord>>,
    ) {
        let Some(stream_type) = read_varint(&mut stream).await else {
            return;
        };

        record
            .lock()
            .unwrap()
            .uni_streams
            .push((u64::from(stream.id()), stream_type));

        let mut buffer = [0u8; FRAME_BUFFER_LENGTH];
        while let Ok(Some(read)) = stream.read(&mut buffer).await {
            if stream_type == QPACK_ENCODER_STREAM_TYPE {
                decoder.lock().unwrap().process(&buffer[..read]).unwrap();
            }
        }
    }

    async fn decode_request(
        decoder: &Mutex<QpackDecoder>,
        stream_id: u64,
        section: &[u8],
    ) -> Option<(Vec<Header>, u64, Vec<u8>)> {
        let required_insert_count = decoder.lock().unwrap().decode_prefix(section).ok()?.0;

        for _ in 0..DYNAMIC_TABLE_WAIT_ROUNDS {
            if decoder.lock().unwrap().inserted_count() >= required_insert_count {
                break;
            }

            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut decoder = decoder.lock().unwrap();
        let (headers, _) = decoder.decode(section, u64::MAX).ok()?;
        decoder
            .finish_section(stream_id, required_insert_count)
            .ok()?;

        Some((headers, required_insert_count, decoder.take_instructions()))
    }

    async fn serve_dynamic_table_connection(
        connection: quinn::Connection,
        record: Arc<Mutex<DynamicTableRecord>>,
    ) {
        let decoder = Arc::new(Mutex::new(QpackDecoder::with_maximum_capacity(
            DYNAMIC_TABLE_CAPACITY,
        )));
        let mut settings = vec![HTTP3_CONTROL_STREAM_TYPE as u8];
        settings.extend(encode_frame(Http3Frame::Settings {
            max_field_section_size: None,
            qpack_max_table_capacity: Some(DYNAMIC_TABLE_CAPACITY),
            qpack_blocked_streams: Some(DYNAMIC_TABLE_BLOCKED_STREAMS),
            connect_protocol_enabled: None,
            raw: None,
        }));

        let Ok(mut control) = connection.open_uni().await else {
            return;
        };
        let Ok(mut decoder_stream) = connection.open_uni().await else {
            return;
        };
        if control.write_all(&settings).await.is_err()
            || decoder_stream
                .write_all(&[QPACK_DECODER_STREAM_TYPE as u8])
                .await
                .is_err()
        {
            return;
        }

        let uni_connection = connection.clone();
        let uni_decoder = decoder.clone();
        let uni_record = record.clone();
        tokio::spawn(async move {
            while let Ok(stream) = uni_connection.accept_uni().await {
                tokio::spawn(read_uni_stream(
                    stream,
                    uni_decoder.clone(),
                    uni_record.clone(),
                ));
            }
        });

        while let Ok((mut send, mut receive)) = connection.accept_bi().await {
            let Some(section) = read_headers_frame(&mut receive).await else {
                return;
            };
            let Some((headers, required_insert_count, instructions)) =
                decode_request(&decoder, u64::from(receive.id()), &section).await
            else {
                return;
            };

            record
                .lock()
                .unwrap()
                .sections
                .push((section.len(), required_insert_count));

            if decoder_stream.write_all(&instructions).await.is_err() {
                return;
            }

            let probe = headers
                .iter()
                .find(|header| header.name() == PROBE_HEADER_NAME.as_bytes())
                .map(|header| header.value().to_vec())
                .unwrap_or_default();
            let mut response = encode_frame(Http3Frame::Headers {
                field_section: QpackEncoder::new()
                    .encode(0, &[Header::new(b":status", b"200")])
                    .unwrap(),
            });
            response.extend(encode_frame(Http3Frame::Data { data: probe }));

            if send.write_all(&response).await.is_err() {
                return;
            }

            let _ = send.finish();
        }
    }

    async fn serve_dynamic_table_connections(
        endpoint: quinn::Endpoint,
        record: Arc<Mutex<DynamicTableRecord>>,
    ) {
        while let Some(incoming) = endpoint.accept().await {
            let record = record.clone();

            tokio::spawn(async move {
                if let Ok(connection) = incoming.await {
                    serve_dynamic_table_connection(connection, record).await;
                }
            });
        }
    }

    fn serve_dynamic_table_loopback(
        stream_window: u32,
    ) -> (Loopback, Arc<Mutex<DynamicTableRecord>>) {
        let record = Arc::new(Mutex::new(DynamicTableRecord::default()));
        let served_record = record.clone();
        let loopback = serve_with_early_data(stream_window, QUIC_EARLY_DATA_SIZE, |endpoint| {
            serve_dynamic_table_connections(endpoint, served_record)
        });

        (loopback, record)
    }

    async fn answer_before_typing_the_encoder_stream(
        connection: quinn::Connection,
        is_section_blocking: Arc<AtomicBool>,
        is_reset: bool,
    ) {
        let mut settings = vec![HTTP3_CONTROL_STREAM_TYPE as u8];
        settings.extend(encode_frame(Http3Frame::Settings {
            max_field_section_size: None,
            qpack_max_table_capacity: None,
            qpack_blocked_streams: None,
            connect_protocol_enabled: None,
            raw: None,
        }));

        let Ok(mut control) = connection.open_uni().await else {
            return;
        };
        if control.write_all(&settings).await.is_err() {
            return;
        }

        let Ok((mut send, mut receive)) = connection.accept_bi().await else {
            return;
        };
        if read_headers_frame(&mut receive).await.is_none() {
            return;
        }

        let mut encoder = QpackEncoder::new();
        if encoder
            .update_capacity(CHROMIUM_QPACK_MAX_TABLE_CAPACITY, DYNAMIC_TABLE_CAPACITY)
            .is_err()
        {
            return;
        }
        encoder.update_blocked_streams(CHROMIUM_QPACK_BLOCKED_STREAMS);
        encoder.update_encoder_stream_buffered(Some(0));

        let Ok(field_section) = encoder.encode(
            u64::from(send.id()),
            &[
                Header::new(b":status", b"204"),
                Header::new(PROBE_HEADER_NAME.as_bytes(), PROBE_HEADER_VALUE.as_bytes()),
            ],
        ) else {
            return;
        };

        is_section_blocking.store(field_section.first() != Some(&0), Ordering::SeqCst);

        if send
            .write_all(&encode_frame(Http3Frame::Headers { field_section }))
            .await
            .is_err()
        {
            return;
        }

        if !is_reset {
            let _ = send.finish();
        }

        tokio::time::sleep(LAZY_ENCODER_STREAM_DELAY).await;

        if is_reset {
            let _ = send.reset(0u32.into());

            connection.closed().await;

            return;
        }

        let Ok(mut encoder_stream) = connection.open_uni().await else {
            return;
        };
        let mut instructions = vec![QPACK_ENCODER_STREAM_TYPE as u8];
        instructions.extend(encoder.take_instructions());
        if encoder_stream.write_all(&instructions).await.is_err() {
            return;
        }

        connection.closed().await;
    }

    fn serve_lazy_encoder_stream_loopback(is_reset: bool) -> (Loopback, Arc<AtomicBool>) {
        let is_section_blocking = Arc::new(AtomicBool::new(false));
        let served_flag = is_section_blocking.clone();
        let loopback = serve(1 << 20, move |endpoint| async move {
            while let Some(incoming) = endpoint.accept().await {
                let served_flag = served_flag.clone();

                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        answer_before_typing_the_encoder_stream(connection, served_flag, is_reset)
                            .await;
                    }
                });
            }
        });

        (loopback, is_section_blocking)
    }

    fn read_failure(outcome: AnyError<Response>) -> Option<RequestFailure> {
        outcome
            .err()
            .and_then(|error| error.downcast_ref::<RequestFailure>().cloned())
    }

    fn complete_request<N: AsRef<str>, V: AsRef<str>>(
        client: &mut Client,
        address: SocketAddr,
        path: &str,
        options: RequestOptions<N, V>,
    ) -> AnyError<Response> {
        let url = Url::parse(&format!("https://127.0.0.1:{}{path}", address.port())).unwrap();
        let deadline = Instant::now() + REQUEST_TIMEOUT;

        client.open(&url, address)?;

        let exchange_id = client.start_request(&url, options)?;

        loop {
            if let Err(error) = client.service() {
                client.fail_requests(&error.to_string());
            }

            if let Some(outcome) = client.take_outcome(exchange_id) {
                return Ok(outcome?);
            }

            let remaining = deadline.saturating_duration_since(Instant::now());

            if remaining.is_zero() {
                client.cancel_request(exchange_id);

                return Err("request timeout".into());
            }

            client.wait(remaining)?;
        }
    }

    fn request_loopback(
        client: &mut Client,
        loopback: &Loopback,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> AnyError<Response> {
        let options: RequestOptions<String, String> = RequestOptions {
            method: if body.is_some() {
                HttpMethod::Post
            } else {
                HttpMethod::Get
            },
            headers: None,
            body,
        };

        complete_request(client, loopback.address, path, options)
    }

    fn build_trusting_client(loopback: &Loopback) -> Client {
        Client::new(Some(ClientProtocolOptions {
            root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
            ..Default::default()
        }))
        .unwrap()
    }

    fn request_probe(client: &mut Client, loopback: &Loopback, padding: Option<&str>) -> Vec<u8> {
        let mut headers = vec![(PROBE_HEADER_NAME, PROBE_HEADER_VALUE)];
        headers.extend(padding.map(|padding| (PADDING_HEADER_NAME, padding)));
        let options = RequestOptions {
            method: HttpMethod::Get,
            headers: Some(headers),
            body: None,
        };

        complete_request(client, loopback.address, "/", options)
            .unwrap()
            .body
    }

    const CLIENT_DATAGRAM_LIMIT: usize = 1250;
    const ACKNOWLEDGEMENT_PACKET_LIMIT: usize = 60;
    const RELAY_READ_TIMEOUT: Duration = Duration::from_millis(50);
    // The path's delay keeps the probe timeout, which follows the round trip time, above the
    // time the server takes to compute its handshake flight.
    const RELAY_SERVER_DATAGRAM_DELAY: Duration = Duration::from_millis(20);
    const CLIENT_HELLO_DATAGRAMS: usize = 2;
    const CONTROL_STREAM_FLIGHT_DATAGRAMS: usize = 3;
    const EARLY_REQUEST_FLIGHT_DATAGRAMS: usize = 4;
    const LONG_HEADER_BIT: u8 = 0x80;
    const LONG_PACKET_TYPE_MASK: u8 = 0x30;
    const INITIAL_PACKET_TYPE: u8 = 0x00;
    const HANDSHAKE_PACKET_TYPE: u8 = 0x20;

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum WirePacket {
        Initial,
        ZeroRtt,
        Handshake,
        Short,
    }

    struct Relay {
        address: SocketAddr,
        datagrams: Arc<Mutex<Vec<Vec<u8>>>>,
        is_stopped: Arc<AtomicBool>,
        is_server_muted: Arc<AtomicBool>,
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.is_stopped.store(true, Ordering::SeqCst);
        }
    }

    fn read_wire_varint(bytes: &[u8], offset: &mut usize) -> Option<usize> {
        let first = *bytes.get(*offset)?;
        let length = 1usize << (first >> 6);
        let mut value = u64::from(first & 0x3f);

        for index in 1..length {
            value = (value << 8) | u64::from(*bytes.get(*offset + index)?);
        }

        *offset += length;

        usize::try_from(value).ok()
    }

    fn read_wire_packets(datagram: &[u8]) -> Option<Vec<(WirePacket, usize)>> {
        let mut packets = Vec::new();
        let mut offset = 0;

        while offset < datagram.len() {
            let first = datagram[offset];

            if first & LONG_HEADER_BIT == 0 {
                packets.push((WirePacket::Short, datagram.len() - offset));

                return Some(packets);
            }

            let start = offset;
            let packet_type = match first & LONG_PACKET_TYPE_MASK {
                INITIAL_PACKET_TYPE => WirePacket::Initial,
                HANDSHAKE_PACKET_TYPE => WirePacket::Handshake,
                _ => WirePacket::ZeroRtt,
            };

            offset += 5;
            offset += 1 + usize::from(*datagram.get(offset)?);
            offset += 1 + usize::from(*datagram.get(offset)?);

            if packet_type == WirePacket::Initial {
                let token_length = read_wire_varint(datagram, &mut offset)?;

                offset += token_length;
            }

            let length = read_wire_varint(datagram, &mut offset)?;

            offset += length;
            packets.push((packet_type, offset - start));
        }

        (offset == datagram.len()).then_some(packets)
    }

    fn find_releasable(recorded: usize, first_flight_length: usize) -> std::ops::Range<usize> {
        match recorded.cmp(&first_flight_length) {
            std::cmp::Ordering::Less => recorded..recorded,
            std::cmp::Ordering::Equal => 0..recorded,
            std::cmp::Ordering::Greater => recorded - 1..recorded,
        }
    }

    fn relay_to(server: SocketAddr, first_flight_length: usize) -> Relay {
        let socket =
            std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let address = socket.local_addr().unwrap();
        let datagrams = Arc::new(Mutex::new(Vec::new()));
        let is_stopped = Arc::new(AtomicBool::new(false));
        let record = datagrams.clone();
        let stop = is_stopped.clone();
        let is_server_muted = Arc::new(AtomicBool::new(false));
        let mute = is_server_muted.clone();
        let delivery = socket.try_clone().unwrap();
        let (delayed, due) = std::sync::mpsc::channel::<(Instant, SocketAddr, Vec<u8>)>();

        socket.set_read_timeout(Some(RELAY_READ_TIMEOUT)).unwrap();
        std::thread::spawn(move || {
            for (due_time, client, datagram) in due {
                std::thread::sleep(due_time.saturating_duration_since(Instant::now()));

                if !mute.load(Ordering::SeqCst) {
                    let _ = delivery.send_to(&datagram, client);
                }
            }
        });
        std::thread::spawn(move || {
            let mut buffer = vec![0u8; RECEIVE_BUFFER_SIZE];
            let mut client = None;

            while !stop.load(Ordering::SeqCst) {
                let Ok((length, source)) = socket.recv_from(&mut buffer) else {
                    continue;
                };

                if source == server {
                    if let Some(client) = client {
                        let due_time = Instant::now() + RELAY_SERVER_DATAGRAM_DELAY;
                        let _ = delayed.send((due_time, client, buffer[..length].to_vec()));
                    }

                    continue;
                }

                client = Some(source);
                let mut datagrams = record.lock().unwrap();
                datagrams.push(buffer[..length].to_vec());
                for datagram in &datagrams[find_releasable(datagrams.len(), first_flight_length)] {
                    let _ = socket.send_to(datagram, server);
                }
            }
        });

        Relay {
            address,
            datagrams,
            is_stopped,
            is_server_muted,
        }
    }

    fn request_address(client: &mut Client, address: SocketAddr, path: &str) -> AnyError<Response> {
        let options: RequestOptions<String, String> = RequestOptions::new(HttpMethod::Get);

        complete_request(client, address, path, options)
    }

    #[test]
    fn a_full_handshake_acknowledges_the_server_flight_before_its_finished_as_chrome_does() {
        let loopback = serve_loopback(1 << 20);
        let relay = relay_to(loopback.address, CLIENT_HELLO_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);
        let status = request_address(&mut client, relay.address, "/")
            .map(|response| response.status)
            .ok();
        let datagrams: Vec<Vec<u8>> = relay.datagrams.lock().unwrap().clone();
        let shapes: Vec<Vec<(WirePacket, usize)>> = datagrams
            .iter()
            .map(|datagram| read_wire_packets(datagram).unwrap_or_default())
            .collect();
        let first_handshake = shapes
            .iter()
            .position(|packets| {
                packets
                    .iter()
                    .any(|(kind, _)| *kind == WirePacket::Handshake)
            })
            .unwrap();
        let acknowledgement = &shapes[first_handshake];
        let finished = &shapes[first_handshake + 1];

        assert_eq!(status, Some(200));
        assert!(
            datagrams
                .iter()
                .all(|datagram| datagram.len() <= CLIENT_DATAGRAM_LIMIT),
            "Chrome never sends a datagram above 1250 bytes, path MTU probes included"
        );
        assert!(
            datagrams
                .iter()
                .zip(&shapes)
                .filter(|(_, packets)| packets.iter().any(|(kind, _)| *kind == WirePacket::Initial))
                .all(
                    |(datagram, packets)| datagram.len() == CLIENT_DATAGRAM_LIMIT
                        && !packets.is_empty()
                ),
            "a datagram with an Initial packet is 1250 bytes long and its padding is inside the Initial packet, so its packets cover it whole"
        );
        assert!(
            acknowledgement
                .iter()
                .all(|(kind, length)| *kind != WirePacket::Short
                    && (*kind != WirePacket::Handshake || *length < ACKNOWLEDGEMENT_PACKET_LIMIT)),
            "the first Handshake packet only acknowledges the server flight, as Chrome's does while it verifies the certificate, got {acknowledgement:?}"
        );
        assert_eq!(
            finished.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
            vec![WirePacket::Handshake, WirePacket::Short],
            "the Finished leaves after the acknowledgement, coalesced with the control streams in a 1-RTT packet"
        );
    }

    #[test]
    fn a_session_and_round_trip_time_kept_from_one_client_resume_the_connection_of_the_next() {
        let loopback = serve_loopback(1 << 20);
        let mut first = build_trusting_client(&loopback);
        let first_status = request_loopback(&mut first, &loopback, "/", None)
            .map(|response| response.status)
            .ok();
        let sessions = first.take_received_sessions();
        let smoothed_rtt = first.read_smoothed_rtt();
        let was_first_resumed = check_resumed(&mut first);
        let mut next = build_trusting_client(&loopback);

        next.set_resumption(sessions.last().cloned(), first.take_address_token());
        next.set_initial_rtt_estimate(smoothed_rtt);

        let sent_rtt = next
            .compose_connection_config()
            .and_then(|config| config.local_transport_params.google_initial_rtt);
        let next_status = request_loopback(&mut next, &loopback, "/", None)
            .map(|response| response.status)
            .ok();

        assert_eq!(
            (
                first_status,
                was_first_resumed,
                sessions.is_empty(),
                next_status,
                check_resumed(&mut next)
            ),
            (Some(200), false, false, Some(200), true),
            "the tickets a connection received resume a later connection made by another client, as Chrome's session cache outlives the session"
        );
        assert_eq!(
            sent_rtt,
            smoothed_rtt.and_then(|rtt| u32::try_from(rtt.as_micros()).ok())
        );
    }

    const CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS: std::ops::RangeInclusive<usize> = 67..=82;
    const CHROME_RESUMED_FINISHED_PACKET_LENGTH: usize = 74;
    const CHROME_SERVER_CONNECTION_ID_LENGTH: usize = 4;
    const QUINN_CONNECTION_ID_LENGTH: usize = 8;

    fn read_finished_packet_lengths() -> std::ops::RangeInclusive<usize> {
        let length = CHROME_RESUMED_FINISHED_PACKET_LENGTH - CHROME_SERVER_CONNECTION_ID_LENGTH
            + QUINN_CONNECTION_ID_LENGTH;

        length..=length + 1
    }

    fn serve_loopback_with_early_data() -> Loopback {
        serve_with_early_data(1 << 20, QUIC_EARLY_DATA_SIZE, |endpoint| {
            serve_connections(endpoint, Departure::Stays)
        })
    }

    fn take_sessions_from(loopback: &Loopback) -> Vec<Vec<u8>> {
        let mut issued = build_trusting_client(loopback);

        request_loopback(&mut issued, loopback, "/", None).unwrap();

        issued.take_received_sessions()
    }

    fn read_shapes(relay: &Relay) -> Vec<Vec<(WirePacket, usize)>> {
        relay
            .datagrams
            .lock()
            .unwrap()
            .iter()
            .map(|datagram| read_wire_packets(datagram).unwrap_or_default())
            .collect()
    }

    fn list_kinds(shapes: &[Vec<(WirePacket, usize)>]) -> Vec<Vec<WirePacket>> {
        shapes
            .iter()
            .map(|packets| packets.iter().map(|(kind, _)| *kind).collect())
            .collect()
    }

    fn list_zero_rtt_lengths(shapes: &[Vec<(WirePacket, usize)>]) -> Vec<usize> {
        shapes
            .iter()
            .flatten()
            .filter(|(kind, _)| *kind == WirePacket::ZeroRtt)
            .map(|(_, length)| *length)
            .collect()
    }

    fn check_resumed(client: &mut Client) -> bool {
        let index = client.state.borrow().current_connection_index;

        index
            .and_then(|index| client.endpoint.conn_get_mut(index))
            .is_some_and(|connection| connection.is_resumed())
    }

    fn check_early_data_accepted(client: &mut Client) -> bool {
        let index = client.state.borrow().current_connection_index;

        index
            .and_then(|index| client.endpoint.conn_get_mut(index))
            .is_some_and(|connection| connection.check_early_data_accepted())
    }

    fn count_answers(path: &str) -> usize {
        ANSWERED_PATHS
            .lock()
            .unwrap()
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    #[test]
    fn a_resumed_connection_sends_its_control_stream_and_then_its_request_in_0_rtt_as_chrome_does()
    {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let relay = relay_to(loopback.address, EARLY_REQUEST_FLIGHT_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);
        let path = "/early-data/accepted";

        client.set_resumption(sessions.last().cloned(), None);

        let status = request_address(&mut client, relay.address, path)
            .map(|response| response.status)
            .ok();
        let lengths: Vec<usize> = relay
            .datagrams
            .lock()
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect();
        let kinds = list_kinds(&read_shapes(&relay));

        assert_eq!(
            (
                status,
                check_early_data_accepted(&mut client),
                count_answers(path)
            ),
            (Some(200), true, 1)
        );
        assert_eq!(
            kinds.get(..5),
            Some(
                &[
                    vec![WirePacket::Initial],
                    vec![WirePacket::Initial],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::Handshake],
                ][..]
            ),
            "Chrome sends its ClientHello in two Initial datagrams, its control stream in a 0-RTT datagram of its own, its request in the next one, and its Finished alone in a Handshake datagram, got {kinds:?} of {lengths:?}"
        );
        assert!(
            lengths[..2] == [CLIENT_DATAGRAM_LIMIT, CLIENT_DATAGRAM_LIMIT]
                && CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS.contains(&lengths[2])
                && read_finished_packet_lengths().contains(&lengths[4]),
            "the control stream packet is as long as Chrome's, 75 to 82 bytes as QuicSendControlStream draws a GREASE setting value of four or eight bytes and zero to three bytes of GREASE frame payload, 77 to 81 in the capture, and four bytes less for each GREASE identifier it draws below 2^30, and the Finished packet is Chrome's but for the server's connection ID and an acknowledgement delay of up to two bytes, got {lengths:?}"
        );
    }

    #[test]
    fn a_resumed_connection_keeps_its_request_in_0_rtt_after_asynchronous_verification() {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let relay = relay_to(loopback.address, EARLY_REQUEST_FLIGHT_DATAGRAMS);
        let mut client = Client::new(Some(ClientProtocolOptions {
            asynchronous_certificate_verifier: Some(Arc::new(|_chain, verification| {
                std::thread::spawn(move || verification.complete(true));
            })),
            ..Default::default()
        }))
        .unwrap();
        let path = "/early-data/verified";

        client.set_resumption(sessions.last().cloned(), None);

        let status = request_address(&mut client, relay.address, path)
            .map(|response| response.status)
            .ok();
        let kinds = list_kinds(&read_shapes(&relay));

        assert_eq!(
            (
                status,
                check_early_data_accepted(&mut client),
                count_answers(path)
            ),
            (Some(200), true, 1)
        );
        assert_eq!(
            kinds.get(..5),
            Some(
                &[
                    vec![WirePacket::Initial],
                    vec![WirePacket::Initial],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::Handshake],
                ][..]
            ),
            "a resumed handshake enters early data only once the certificate of its session was verified again, so a verifier that answers from another thread delays the control stream and the request and keeps both in 0-RTT, got {kinds:?}"
        );
    }

    #[test]
    fn a_connection_opened_before_its_request_sends_the_request_in_0_rtt_after_its_control_stream()
    {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let relay = relay_to(loopback.address, EARLY_REQUEST_FLIGHT_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);
        let path = "/early-data/opened";
        let url = Url::parse(&format!("https://127.0.0.1:{}{path}", relay.address.port())).unwrap();

        client.set_resumption(sessions.last().cloned(), None);
        client.open(&url, relay.address).unwrap();
        client.service().unwrap();

        let is_in_early_data = client.check_in_early_data();
        let status = request_address(&mut client, relay.address, path)
            .map(|response| response.status)
            .ok();
        let kinds = list_kinds(&read_shapes(&relay));

        assert_eq!(
            (
                is_in_early_data,
                status,
                check_early_data_accepted(&mut client),
                count_answers(path)
            ),
            (true, Some(200), true, 1)
        );
        assert_eq!(
            kinds.get(..5),
            Some(
                &[
                    vec![WirePacket::Initial],
                    vec![WirePacket::Initial],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::ZeroRtt],
                    vec![WirePacket::Handshake],
                ][..]
            ),
            "a connection opened before its request is usable in 0-RTT once its control stream left, as Chrome's session is before its stream, and the request follows in the next 0-RTT datagram, got {kinds:?}"
        );
    }

    #[test]
    fn a_connection_that_requires_confirmation_sends_only_its_control_stream_in_0_rtt() {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let relay = relay_to(loopback.address, CONTROL_STREAM_FLIGHT_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);
        let path = "/early-data/confirmed";

        client.set_resumption(sessions.last().cloned(), None);
        client.set_confirmation_required(true);

        let status = request_address(&mut client, relay.address, path)
            .map(|response| response.status)
            .ok();
        let shapes = read_shapes(&relay);

        let zero_rtt_lengths = list_zero_rtt_lengths(&shapes);

        assert_eq!(
            (status, check_early_data_accepted(&mut client)),
            (Some(200), true)
        );
        assert!(
            zero_rtt_lengths.len() == 1
                && CHROME_ZERO_RTT_CONTROL_STREAM_PACKET_LENGTHS.contains(&zero_rtt_lengths[0]),
            "a session that requires confirmation still sends its SETTINGS in 0-RTT and holds its requests until the handshake completes, got {:?} of {:?}",
            list_kinds(&shapes),
            zero_rtt_lengths
        );
    }

    #[test]
    fn a_server_that_rejects_early_data_receives_the_request_again_after_the_handshake() {
        let issuer = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&issuer);
        let rejecting = serve_loopback_with_early_data();
        let relay = relay_to(rejecting.address, EARLY_REQUEST_FLIGHT_DATAGRAMS);
        let mut client = build_trusting_client(&rejecting);
        let path = "/early-data/rejected";
        let kept = sessions.first().cloned().unwrap();

        client.set_resumption(Some(kept.clone()), None);
        client.set_resumption(sessions.last().cloned(), None);

        let status = request_address(&mut client, relay.address, path)
            .map(|response| response.status)
            .ok();
        let kinds = list_kinds(&read_shapes(&relay));
        let first_handshake = kinds
            .iter()
            .position(|packets| packets.contains(&WirePacket::Handshake))
            .unwrap_or(kinds.len());

        assert_eq!(
            (
                status,
                client.check_early_data_rejected(),
                count_answers(path),
                client.state.borrow().sessions.contains(&kept)
            ),
            (Some(200), true, 1, false)
        );
        assert!(
            kinds[..first_handshake]
                .iter()
                .flatten()
                .any(|kind| *kind == WirePacket::ZeroRtt)
                && !kinds[first_handshake..]
                    .iter()
                    .flatten()
                    .any(|kind| *kind == WirePacket::ZeroRtt)
                && kinds[first_handshake..]
                    .iter()
                    .flatten()
                    .any(|kind| *kind == WirePacket::Short),
            "the request sent in 0-RTT goes again in 1-RTT and nothing more leaves in 0-RTT once the server rejects it, got {kinds:?}"
        );
    }

    #[test]
    fn a_rejection_of_early_data_and_a_completed_handshake_are_still_reported_once_the_connection_closed()
     {
        let issuer = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&issuer);
        let rejecting = serve_loopback_with_early_data();
        let mut client = build_trusting_client(&rejecting);

        client.set_resumption(sessions.last().cloned(), None);
        request_loopback(&mut client, &rejecting, "/early-data/closed", None).unwrap();
        client.close(0, b"70:net error").unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);

        while client.check_open() {
            assert!(Instant::now() < deadline);
            client.service().unwrap();
            client.wait(Duration::from_millis(10)).unwrap();
        }

        assert_eq!(
            (
                client.check_early_data_rejected(),
                client.check_handshake_completed()
            ),
            (true, true),
            "a caller that learns of the rejection after the connection closed still clears early data from the tickets it keeps, as TlsClientHandshaker::HandleZeroRttReject does at the moment of the rejection"
        );
    }

    #[test]
    fn a_0_rtt_request_to_a_server_that_never_answers_ends_at_the_idle_timeout_before_the_handshake()
     {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let silent =
            std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
        let mut client = Client::new(Some(ClientProtocolOptions {
            root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
            idle_timeout_before_handshake: Some(2000),
            ..Default::default()
        }))
        .unwrap();

        client.set_resumption(sessions.last().cloned(), None);

        let started = Instant::now();
        let is_failed = request_address(
            &mut client,
            silent.local_addr().unwrap(),
            "/early-data/unanswered",
        )
        .is_err();
        let elapsed = started.elapsed();
        let mut datagram = [0; 1500];
        let mut has_zero_rtt = false;

        silent.set_read_timeout(Some(RELAY_READ_TIMEOUT)).unwrap();

        while let Ok(length) = silent.recv(&mut datagram) {
            has_zero_rtt |= read_wire_packets(&datagram[..length])
                .unwrap_or_default()
                .iter()
                .any(|(kind, _)| *kind == WirePacket::ZeroRtt);
        }

        assert!(
            is_failed && has_zero_rtt && elapsed < Duration::from_secs(5),
            "QuicConfig::ProcessTransportParameters leaves negotiated_ false for the parameters of a resumed session, so QuicConnection::SetFromConfig keeps the timeouts before the handshake until the handshake completes, 0-RTT data included, got {elapsed:?}"
        );
    }

    #[test]
    fn a_ticket_copied_without_early_data_by_a_client_without_a_connection_resumes_without_0_rtt() {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let original = sessions.last().cloned().unwrap();
        let mut copier = build_trusting_client(&loopback);
        let copied = copier.copy_session_without_early_data(&original).unwrap();
        let relay = relay_to(loopback.address, CLIENT_HELLO_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);

        client.set_resumption(Some(copied.clone()), None);

        let status = request_address(&mut client, relay.address, "/early-data/copied")
            .map(|response| response.status)
            .ok();
        let shapes = read_shapes(&relay);

        assert_eq!(
            (
                status,
                check_resumed(&mut client),
                copied == original,
                list_zero_rtt_lengths(&shapes)
            ),
            (Some(200), true, false, vec![])
        );
    }

    #[test]
    fn a_too_early_answer_is_sent_again_once_only_when_the_server_accepted_early_data() {
        let loopback = serve_loopback_with_early_data();
        let sessions = take_sessions_from(&loopback);
        let mut resumed = build_trusting_client(&loopback);
        let mut full = build_trusting_client(&loopback);
        let resumed_path = "/too-early/resumed";
        let full_path = "/too-early/full";

        resumed.set_resumption(sessions.last().cloned(), None);

        let resumed_status = request_loopback(&mut resumed, &loopback, resumed_path, None)
            .map(|response| response.status)
            .ok();
        let full_status = request_loopback(&mut full, &loopback, full_path, None)
            .map(|response| response.status)
            .ok();

        assert_eq!(
            (
                resumed_status,
                count_answers(resumed_path),
                full_status,
                count_answers(full_path)
            ),
            (Some(200), 2, Some(TOO_EARLY_STATUS), 1)
        );
    }

    #[test]
    fn requests_started_together_share_one_connection() {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();

        let first = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();
        let second = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();
        let mut outcomes = BTreeMap::new();
        let deadline = Instant::now() + REQUEST_TIMEOUT;

        while outcomes.len() < 2 && Instant::now() < deadline {
            client.service().unwrap();

            for exchange_id in [first, second] {
                if let Some(outcome) = client.take_outcome(exchange_id) {
                    outcomes.insert(exchange_id, outcome.map(|response| response.status));
                }
            }

            client.wait(REQUEST_TIMEOUT).unwrap();
        }

        assert_eq!(
            outcomes.into_values().collect::<Vec<_>>(),
            vec![Ok(200), Ok(200)]
        );
        assert!(client.check_usable() && client.check_idle());
    }

    #[test]
    fn a_cancelled_request_leaves_its_connection_usable() {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();

        let cancelled = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();

        client.service().unwrap();
        client.cancel_request(cancelled);

        let next = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();

        assert_eq!(
            (next, client.take_outcome(cancelled).is_none()),
            (Some(200), true),
            "Chrome resets the stream of a cancelled request and keeps its session for the next one"
        );
    }

    type ResetCodes = (Option<u64>, Option<u64>);

    fn serve_reset_recorder(
        answer: Vec<u8>,
    ) -> (
        Loopback,
        std::sync::mpsc::Receiver<()>,
        std::sync::mpsc::Receiver<ResetCodes>,
    ) {
        let (heads, head) = std::sync::mpsc::channel();
        let (resets, reset) = std::sync::mpsc::channel();
        let loopback = serve(1 << 20, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(connection) = incoming.await
                && let Ok((mut send, mut receive)) = connection.accept_bi().await
                && read_headers_frame(&mut receive).await.is_some()
                && send.write_all(&answer).await.is_ok()
            {
                let _ = heads.send(());
                let stopped = send.stopped().await.ok().flatten();
                let received = receive.received_reset().await.ok().flatten();
                let codes = (stopped.map(u64::from), received.map(u64::from));
                let _ = resets.send(codes);

                connection.closed().await;
            }
        });

        (loopback, head, reset)
    }

    fn start_get(client: &mut Client, loopback: &Loopback) -> u64 {
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();
        client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap()
    }

    #[test]
    fn a_cancelled_request_stops_and_resets_its_fully_sent_stream_at_the_size_it_sent() {
        let (loopback, head, reset) = serve_reset_recorder(Vec::new());
        let mut client = build_trusting_client(&loopback);
        let cancelled = start_get(&mut client, &loopback);

        receive_while_serving(&mut client, &head);
        client.cancel_request(cancelled);

        let cancelled_code = Some(Http3Error::RequestCancelled.to_wire());

        assert_eq!(
            receive_while_serving(&mut client, &reset),
            (cancelled_code, cancelled_code),
            "a request whose HEADERS and FIN were all sent is cancelled with STOP_SENDING and a RESET_STREAM whose final size equals the bytes sent, as QuicStream::ResetWithError sends both through MaybeSendStopSending and MaybeSendRstStream with stream_bytes_written; a wrong final size closes the server connection with FINAL_SIZE_ERROR instead"
        );
    }

    #[test]
    fn a_field_section_past_the_local_limit_resets_its_stream_and_keeps_the_connection() {
        let padding = vec![b'a'; CHROMIUM_MAX_FIELD_SECTION_SIZE as usize];
        let fields = [Header::new(PADDING_HEADER_NAME.as_bytes(), &padding)];
        let field_section = QpackEncoder::new().encode(0, &fields).unwrap();
        let mut answer = vec![0; field_section.len() + FRAME_BUFFER_LENGTH];
        let length = Http3Frame::Headers { field_section }
            .encode(&mut answer)
            .unwrap();

        answer.truncate(length);

        let (loopback, _, reset) = serve_reset_recorder(answer);
        let mut client = build_trusting_client(&loopback);
        let refused = start_get(&mut client, &loopback);
        let codes = receive_while_serving(&mut client, &reset);
        let refusal = client.take_outcome(refused);
        let excessive_load = Some(Http3Error::ExcessiveLoad.to_wire());

        assert_eq!(
            (
                codes,
                refusal.map(|outcome| outcome.is_err()),
                client.check_usable(),
            ),
            ((excessive_load, excessive_load), Some(true), true),
            "a response field section larger than SETTINGS_MAX_FIELD_SECTION_SIZE fails its request alone, as QuicSpdyStream::OnHeadersTooLarge resets the stream with QUIC_HEADERS_TOO_LARGE, which RstStreamErrorCodeToIetfResetStreamErrorCode sends as H3_EXCESSIVE_LOAD in STOP_SENDING and RESET_STREAM"
        );
    }

    fn encode_head(fields: &[(&str, &str)]) -> Vec<u8> {
        let fields: Vec<Header> = fields
            .iter()
            .map(|(name, value)| Header::new(name.as_bytes(), value.as_bytes()))
            .collect();
        let field_section = QpackEncoder::new().encode(0, &fields).unwrap();

        encode_frame(Http3Frame::Headers { field_section })
    }

    fn serve_frames(
        settings: Http3Frame,
        answer: Vec<u8>,
    ) -> (Loopback, std::sync::mpsc::Receiver<quinn::ConnectionError>) {
        let (closings, closed) = std::sync::mpsc::channel();
        let serve_connection = async move |incoming: quinn::Incoming| {
            let connection = incoming.await?;
            let mut control = connection.open_uni().await?;
            let mut frames = vec![HTTP3_CONTROL_STREAM_TYPE as u8];

            frames.extend(encode_frame(settings));
            let _ = control.write_all(&frames).await;

            while let Ok((mut send, mut receive)) = connection.accept_bi().await {
                read_headers_frame(&mut receive).await;
                let _ = send.write_all(&answer).await;
                let _ = send.finish();
            }

            Err::<(), _>(connection.closed().await)
        };
        let serve_endpoint = move |endpoint: quinn::Endpoint| async move {
            while let Some(incoming) = endpoint.accept().await {
                let serve_connection = serve_connection.clone();
                let closings = closings.clone();

                tokio::spawn(async move {
                    if let Err(closing) = serve_connection(incoming).await {
                        let _ = closings.send(closing);
                    }
                });
            }
        };

        let mut transport = quinn::TransportConfig::default();

        transport.receive_window((1u32 << 20).into());

        (
            serve_with_transport(transport, QUIC_EARLY_DATA_SIZE, serve_endpoint),
            closed,
        )
    }

    fn read_close_code(closing: quinn::ConnectionError) -> Option<(bool, u64)> {
        match closing {
            quinn::ConnectionError::ApplicationClosed(close) => {
                Some((true, close.error_code.into_inner()))
            }
            quinn::ConnectionError::ConnectionClosed(close) => {
                Some((false, close.error_code.into()))
            }
            _ => None,
        }
    }

    fn build_settings(max_field_section_size: Option<u64>) -> Http3Frame {
        Http3Frame::Settings {
            max_field_section_size,
            qpack_max_table_capacity: None,
            qpack_blocked_streams: None,
            connect_protocol_enabled: None,
            raw: None,
        }
    }

    #[test]
    fn an_answer_that_ends_before_its_final_head_closes_the_connection_as_an_unexpected_frame() {
        for answer in [vec![], encode_head(&[(":status", "103")])] {
            let (loopback, closed) = serve_frames(build_settings(None), answer);
            let mut client = build_trusting_client(&loopback);
            let outcome = request_loopback(&mut client, &loopback, "/", None);
            let close = read_close_code(closed.recv_timeout(RECEIVE_DEADLINE).unwrap());

            assert_eq!(
                (outcome.is_err(), client.check_usable(), close),
                (
                    true,
                    false,
                    Some((true, Http3Error::FrameUnexpected.to_wire()))
                ),
                "QuicSpdyStream::OnDataAvailable closes the connection with QUIC_HTTP_INVALID_FRAME_SEQUENCE_ON_SPDY_STREAM when the FIN comes before the final head"
            );
        }
    }

    /// Change what a session remembers of the server that issued it.
    fn alter_session(
        mut session: &[u8],
        alter: fn(&mut TransportParams),
        settings: &[(u64, u64)],
    ) -> Vec<u8> {
        let mut read_part = || {
            let length = session.read_u64().unwrap() as usize;

            session.read(length).unwrap()
        };
        let ticket = read_part();
        let (mut parameters, _) = TransportParams::decode(&read_part()).unwrap();
        let mut bytes = vec![0; 1024];

        alter(&mut parameters);

        let length = TransportParams::encode(&parameters, &mut bytes).unwrap();

        [
            &(ticket.len() as u64).to_be_bytes()[..],
            &ticket,
            &(length as u64).to_be_bytes(),
            &bytes[..length],
            &settings
                .iter()
                .flat_map(|(id, value)| [id.to_be_bytes(), value.to_be_bytes()].concat())
                .collect::<Vec<u8>>(),
        ]
        .concat()
    }

    #[test]
    fn a_server_that_changes_what_early_data_was_sent_with_closes_the_connection_as_in_chrome() {
        const FIELD_SECTION: u64 = 0x6;
        const TABLE: u64 = 0x1;
        const BLOCKED: u64 = 0x7;
        const ERROR_OF_CLIENT: Option<(bool, u64)> = Some((false, 0x1));
        const LIMITS_REDUCED: Option<(bool, u64)> = Some((false, 0xa));
        const SETTINGS_CHANGED: Option<(bool, u64)> = Some((true, 0x109));

        let keep: fn(&mut TransportParams) = |_| ();
        let sent = Http3Frame::Settings {
            max_field_section_size: Some(1000),
            qpack_max_table_capacity: Some(100),
            qpack_blocked_streams: Some(10),
            connect_protocol_enabled: None,
            raw: None,
        };
        let omitted = build_settings(None);
        let cases: [(&str, &Http3Frame, fn(&mut TransportParams), _, _, _); 13] = [
            (
                "nothing",
                &sent,
                keep,
                [(FIELD_SECTION, 1000), (TABLE, 100), (BLOCKED, 10)].to_vec(),
                None,
                None,
            ),
            (
                "settings that grow",
                &sent,
                keep,
                vec![(FIELD_SECTION, 999), (BLOCKED, 9)],
                None,
                None,
            ),
            (
                "the connection window",
                &sent,
                |parameters| parameters.initial_max_data += 1,
                vec![],
                LIMITS_REDUCED,
                ERROR_OF_CLIENT,
            ),
            (
                "the number of requests",
                &sent,
                |parameters| parameters.initial_max_streams_bidi += 1,
                vec![],
                LIMITS_REDUCED,
                ERROR_OF_CLIENT,
            ),
            (
                "the number of unidirectional streams",
                &sent,
                |parameters| parameters.initial_max_streams_uni += 1,
                vec![],
                LIMITS_REDUCED,
                ERROR_OF_CLIENT,
            ),
            (
                "the window of a request",
                &sent,
                |parameters| parameters.initial_max_stream_data_bidi_remote += 1,
                vec![],
                LIMITS_REDUCED,
                ERROR_OF_CLIENT,
            ),
            (
                "the window of a unidirectional stream",
                &sent,
                |parameters| parameters.initial_max_stream_data_uni += 1,
                vec![],
                LIMITS_REDUCED,
                ERROR_OF_CLIENT,
            ),
            (
                "a lower limit of fields",
                &sent,
                keep,
                vec![(FIELD_SECTION, 1001)],
                SETTINGS_CHANGED,
                ERROR_OF_CLIENT,
            ),
            (
                "fewer blocked streams",
                &sent,
                keep,
                vec![(BLOCKED, 11)],
                SETTINGS_CHANGED,
                ERROR_OF_CLIENT,
            ),
            (
                "a smaller table",
                &sent,
                keep,
                vec![(TABLE, 101)],
                SETTINGS_CHANGED,
                ERROR_OF_CLIENT,
            ),
            (
                "a larger table",
                &sent,
                keep,
                vec![(TABLE, 99)],
                SETTINGS_CHANGED,
                ERROR_OF_CLIENT,
            ),
            (
                "a table that is not named again",
                &omitted,
                keep,
                vec![(TABLE, 100)],
                SETTINGS_CHANGED,
                None,
            ),
            (
                "blocked streams that are not named again",
                &omitted,
                keep,
                vec![(BLOCKED, 10)],
                SETTINGS_CHANGED,
                None,
            ),
        ];

        for (name, settings, alter, remembered, accepted, rejected) in cases {
            for (is_accepted, close) in [(true, accepted), (false, rejected)] {
                let serve = || serve_frames(settings.clone(), encode_head(&[(":status", "200")]));
                let (issuer, _) = serve();
                let (other, closed) = serve();
                let session = match is_accepted {
                    true => take_sessions_from(&other),
                    false => take_sessions_from(&issuer),
                }
                .pop()
                .unwrap();
                let mut client = build_trusting_client(&other);

                client.set_resumption(Some(alter_session(&session, alter, &remembered)), None);

                let outcomes = [(); 2].map(|()| {
                    request_loopback(&mut client, &other, "/", None)
                        .map(|answer| answer.status)
                        .ok()
                });
                let was_accepted = check_early_data_accepted(&mut client);

                if close.is_none() {
                    assert_eq!(
                        (outcomes, was_accepted, client.check_usable()),
                        ([Some(200); 2], is_accepted, true),
                        "{name}"
                    );

                    continue;
                }

                let closing = closed.recv_timeout(RECEIVE_DEADLINE).unwrap();

                assert_eq!(
                    read_close_code(closing),
                    close,
                    "{name}, accepted {is_accepted}"
                );
            }
        }
    }

    #[test]
    fn a_request_above_the_field_section_limit_of_the_server_is_sent_all_the_same() {
        let (loopback, _) =
            serve_frames(build_settings(Some(1)), encode_head(&[(":status", "200")]));
        let mut client = build_trusting_client(&loopback);
        let statuses = [(); 2].map(|()| {
            request_loopback(&mut client, &loopback, "/", None)
                .map(|response| response.status)
                .ok()
        });

        assert_eq!(
            (statuses, client.check_usable()),
            ([Some(200); 2], true),
            "Chrome keeps SETTINGS_MAX_FIELD_SECTION_SIZE of the server only to compare it with the one it remembered for 0-RTT"
        );
    }

    #[test]
    fn a_closed_connection_sends_its_transport_error_and_reason_once() {
        let (closings, closed) = std::sync::mpsc::channel();
        let loopback = serve(1 << 20, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(connection) = incoming.await
            {
                let _ = closings.send(connection.closed().await);
            }
        });
        let mut client = build_trusting_client(&loopback);
        let without_connection = client.close(0, b"70:net error").is_ok();
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();
        client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();

        let handshake_deadline = Instant::now() + Duration::from_secs(5);
        let check_confirmed = |client: &mut Client| {
            let index = client.state.borrow().current_connection_index;

            index
                .and_then(|index| client.endpoint.conn_get_mut(index))
                .is_some_and(|connection| connection.is_confirmed())
        };

        while !check_confirmed(&mut client) {
            assert!(Instant::now() < handshake_deadline);
            client.service().unwrap();
            client.wait(Duration::from_millis(10)).unwrap();
        }

        let first = client.close(0, b"70:net error").is_ok();
        let second = client.close(0, b"70:net error").is_ok();
        let is_usable = client.check_usable();
        let received = match closed.recv_timeout(Duration::from_secs(5)).unwrap() {
            quinn::ConnectionError::ConnectionClosed(close) => {
                Some((close.error_code, close.reason.to_vec()))
            }
            _ => None,
        };

        assert_eq!(
            (without_connection, first, second, is_usable, received),
            (
                false,
                true,
                false,
                false,
                Some((
                    quinn::TransportErrorCode::NO_ERROR,
                    b"70:net error".to_vec()
                )),
            ),
            "a close sends one transport CONNECTION_CLOSE with the given code and reason phrase, as QuicConnection::CloseConnection does with SEND_CONNECTION_CLOSE_PACKET, leaves the connection unusable, and is refused without a connection or once the connection is closing"
        );
    }

    #[test]
    fn a_local_close_fails_the_open_requests_in_the_service_that_sends_it() {
        let loopback = serve(1 << 20, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(connection) = incoming.await
            {
                let _ = connection.closed().await;
            }
        });
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();
        let deadline = Instant::now() + REQUEST_TIMEOUT;

        client.open(&url, loopback.address).unwrap();

        let exchange_id = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();

        while !client.state.borrow().exchanges[&exchange_id].is_request_sent {
            assert!(Instant::now() < deadline);
            client.service().unwrap();
            client.wait(VERIFICATION_POLL).unwrap();
        }

        let index = client.state.borrow().current_connection_index.unwrap();

        client
            .endpoint
            .conn_get_mut(index)
            .unwrap()
            .close(false, LOCAL_CLOSE_ERROR_CODE, LOCAL_CLOSE_REASON.as_bytes())
            .unwrap();
        client.service().unwrap();

        assert_eq!(
            (
                client.take_outcome(exchange_id).and_then(Result::err),
                client.state.borrow().current_connection_index,
            ),
            (
                Some(RequestFailure::Failed(format!(
                    "local error: code={LOCAL_CLOSE_ERROR_CODE}, reason={LOCAL_CLOSE_REASON}"
                ))),
                None,
            ),
            "QuicConnection::CloseConnection tears the connection down as it sends its CONNECTION_CLOSE and QuicSession::OnConnectionClosed closes every open stream, so a local close fails the open requests in the same pass instead of three PTOs later"
        );
    }

    #[test]
    fn a_close_before_the_handshake_is_confirmed_leaves_at_every_level_the_client_holds_keys_for() {
        let (closings, closed) = std::sync::mpsc::channel();
        let loopback = serve(1 << 20, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await {
                let close = match incoming.await {
                    Ok(connection) => connection.closed().await,
                    Err(error) => error,
                };
                let _ = closings.send(close);
            }
        });
        let relay = relay_to(loopback.address, CLIENT_HELLO_DATAGRAMS);
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", relay.address.port())).unwrap();

        client.open(&url, relay.address).unwrap();
        client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);

        while !client.check_handshake_completed() {
            assert!(Instant::now() < deadline);
            client.service().unwrap();
            client.wait(Duration::from_millis(10)).unwrap();
        }

        relay.is_server_muted.store(true, Ordering::SeqCst);

        let index = client.state.borrow().current_connection_index.unwrap();
        let expected = client
            .endpoint
            .conn_get_mut(index)
            .unwrap()
            .list_close_packet_types()
            .into_iter()
            .map(|packet_type| match packet_type {
                crate::packet::PacketType::Initial => WirePacket::Initial,
                crate::packet::PacketType::Handshake => WirePacket::Handshake,
                crate::packet::PacketType::ZeroRTT => WirePacket::ZeroRtt,
                _ => WirePacket::Short,
            })
            .collect::<Vec<_>>();
        let sent_before = relay.datagrams.lock().unwrap().len();

        client.close(0, b"70:net error").unwrap();

        let received = match closed.recv_timeout(Duration::from_secs(5)).unwrap() {
            quinn::ConnectionError::ConnectionClosed(close) => {
                Some((close.error_code, close.reason.to_vec()))
            }
            _ => None,
        };
        let datagrams = relay.datagrams.lock().unwrap()[sent_before..].to_vec();
        let packets = datagrams
            .first()
            .and_then(|datagram| read_wire_packets(datagram))
            .unwrap_or_default();
        let packet_types = packets
            .iter()
            .map(|(packet_type, _)| *packet_type)
            .collect::<Vec<_>>();
        let expected_length = if expected.contains(&WirePacket::Initial) {
            CLIENT_DATAGRAM_LIMIT
        } else {
            packets.iter().map(|(_, length)| length).sum()
        };

        assert!(expected.ends_with(&[WirePacket::Handshake, WirePacket::Short]));
        assert_eq!(
            (
                datagrams.len(),
                packet_types,
                datagrams.first().map(Vec::len),
                received
            ),
            (
                1,
                expected,
                Some(expected_length),
                Some((
                    quinn::TransportErrorCode::NO_ERROR,
                    b"70:net error".to_vec()
                )),
            ),
            "QuicConnection::SendConnectionClosePacket sends the CONNECTION_CLOSE at every encryption level it still holds keys for, coalesced into one datagram from Initial to 1-RTT, and a datagram that carries an Initial packet is padded to the full packet size, so a server whose handshake is not confirmed yet reads the close"
        );
    }

    #[test]
    fn a_server_with_a_dynamic_table_reads_the_fields_the_encoder_stream_inserts() {
        let (loopback, record) = serve_dynamic_table_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);

        let bodies: Vec<Vec<u8>> = (0..3)
            .map(|_| request_probe(&mut client, &loopback, None))
            .collect();
        let record = record.lock().unwrap();
        let mut uni_streams = record.uni_streams.clone();
        uni_streams.sort();

        assert_eq!(bodies, vec![PROBE_HEADER_VALUE.as_bytes().to_vec(); 3]);
        assert_eq!(
            uni_streams,
            vec![
                (2, HTTP3_CONTROL_STREAM_TYPE),
                (10, QPACK_ENCODER_STREAM_TYPE)
            ],
            "the decoder stream is reserved before the encoder stream and stays unsent while it has nothing to say"
        );
        assert!(
            record.sections[2].1 > 0,
            "the fields of a request are inserted into the dynamic table of a server that allows one, got {:?}",
            record.sections
        );
        assert_eq!(
            record.sections[1], record.sections[2],
            "a request repeating acknowledged fields refers to their entries again"
        );
    }

    #[test]
    fn a_request_in_0_rtt_uses_the_dynamic_table_its_session_remembers() {
        let (loopback, record) = serve_dynamic_table_loopback(1 << 20);
        let mut issued = build_trusting_client(&loopback);
        let mut client = build_trusting_client(&loopback);

        request_probe(&mut issued, &loopback, None);
        client.set_resumption(issued.take_received_sessions().pop(), None);

        let body = request_probe(&mut client, &loopback, None);
        let record = record.lock().unwrap();

        assert_eq!(body, PROBE_HEADER_VALUE.as_bytes());
        assert!(
            check_early_data_accepted(&mut client) && record.sections[1].1 > 0,
            "TlsClientHandshaker::PrepareZeroRttConfig applies the SETTINGS stored with the ticket before the first request, got {:?}",
            record.sections
        );
    }

    #[test]
    fn fields_larger_than_the_window_of_the_encoder_stream_arrive_whole() {
        let (loopback, record) = serve_dynamic_table_loopback(SMALL_STREAM_WINDOW);
        let mut client = build_trusting_client(&loopback);
        let padding = "a".repeat(PADDING_LENGTH);

        let bodies = [
            request_probe(&mut client, &loopback, None),
            request_probe(&mut client, &loopback, Some(&padding)),
        ];

        assert_eq!(bodies, [PROBE_HEADER_VALUE.as_bytes(); 2]);
        assert!(
            record.lock().unwrap().sections[1].1 > 0,
            "the padding goes into the dynamic table through an encoder stream whose window it outgrows"
        );
    }

    #[test]
    fn a_body_less_answer_waiting_for_inserts_from_an_encoder_stream_typed_after_it_arrives() {
        let (loopback, is_section_blocking) = serve_lazy_encoder_stream_loopback(false);
        let mut client = build_trusting_client(&loopback);

        let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

        assert!(
            is_section_blocking.load(Ordering::SeqCst),
            "the answer refers to an entry the encoder stream inserts after it"
        );
        assert_eq!(response.status, 204);
        assert_eq!(response.headers[PROBE_HEADER_NAME], PROBE_HEADER_VALUE);
    }

    #[test]
    fn a_stream_reset_while_its_head_waits_for_inserts_is_a_failure_of_the_request() {
        let (loopback, is_section_blocking) = serve_lazy_encoder_stream_loopback(true);
        let mut client = build_trusting_client(&loopback);
        let request = start_get(&mut client, &loopback);
        let start = Instant::now();
        let status = drive_exchange(&mut client, request);

        assert!(is_section_blocking.load(Ordering::SeqCst));
        assert_eq!(status, None);
        assert!(
            start.elapsed() < VERIFICATION_DEADLINE,
            "the reset is read although the head still waits, as QuicSpdyStream::OnStreamReset drops it"
        );
    }

    #[test]
    fn a_client_with_a_certificate_verifier_of_its_own_loads_no_trust_anchor() {
        let immediate: CertificateVerifier = Arc::new(|_chain: &[&[u8]]| true);
        let asynchronous: AsynchronousCertificateVerifier =
            Arc::new(|_chain: Vec<Vec<u8>>, _verification: crate::CertificateVerification| {});
        let counts = [
            ClientProtocolOptions {
                certificate_verifier: Some(immediate),
                ..Default::default()
            },
            ClientProtocolOptions {
                asynchronous_certificate_verifier: Some(asynchronous),
                ..Default::default()
            },
        ]
        .iter()
        .map(|protocol_options| {
            create_client_tls_config(protocol_options)
                .unwrap()
                .count_trust_anchors()
        })
        .collect::<Vec<_>>();
        let default_count = create_client_tls_config(&ClientProtocolOptions::default())
            .unwrap()
            .count_trust_anchors();

        assert!(
            counts == [0, 0] && (cfg!(not(windows)) || default_count > 0),
            "a verifier the caller gives decides the handshake from the peer chain alone, so the store of its context is never read and the system roots are not loaded into it, while a client without one verifies against them, {counts:?}, {default_count}"
        );
    }

    #[test]
    fn a_certificate_verifier_decides_the_handshake_from_the_peer_chain_alone() {
        let loopback = serve_loopback(1 << 20);
        let mut outcomes = Vec::new();

        for is_accepted in [true, false] {
            let chains = Arc::new(Mutex::new(Vec::new()));
            let verifier: CertificateVerifier = Arc::new({
                let chains = chains.clone();

                move |chain: &[&[u8]]| {
                    chains.lock().unwrap().push(
                        chain
                            .iter()
                            .map(|certificate| certificate.len())
                            .collect::<Vec<_>>(),
                    );

                    is_accepted
                }
            });
            let mut client = Client::new(Some(ClientProtocolOptions {
                certificate_verifier: Some(verifier),
                ..Default::default()
            }))
            .unwrap();
            let response = request_loopback(&mut client, &loopback, "/", None);
            let chains = chains.lock().unwrap().clone();

            outcomes.push((
                response.map(|response| response.status).ok(),
                chains.len() == 1 && chains[0].iter().all(|length| *length > 0),
            ));
        }

        assert_eq!(
            outcomes,
            [(Some(200), true), (None, true)],
            "TlsHandshaker::VerifyCert hands the peer chain to the proof verifier in place of BoringSSL's own verification, so a server no root signs is accepted when the verifier says so and refused when it does not"
        );
    }

    const VERIFICATION_POLL: Duration = Duration::from_millis(20);
    const VERIFICATION_DEADLINE: Duration = Duration::from_secs(5);
    const PENDING_ROUNDS: usize = 10;

    fn drive_exchange(client: &mut Client, exchange_id: u64) -> Option<u16> {
        loop {
            if let Err(error) = client.service() {
                client.fail_requests(&error.to_string());
            }

            if let Some(outcome) = client.take_outcome(exchange_id) {
                return outcome.ok().map(|response| response.status);
            }

            client.wait(VERIFICATION_POLL).unwrap();
        }
    }

    fn build_asynchronous_client(verifier: AsynchronousCertificateVerifier) -> Client {
        Client::new(Some(ClientProtocolOptions {
            asynchronous_certificate_verifier: Some(verifier),
            ..Default::default()
        }))
        .unwrap()
    }

    fn start_probe_exchange(client: &mut Client, loopback: &Loopback) -> u64 {
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();
        client
            .start_request(
                &url,
                RequestOptions::<String, String> {
                    method: HttpMethod::Get,
                    headers: None,
                    body: None,
                },
            )
            .unwrap()
    }

    fn receive_while_serving<T>(client: &mut Client, receiver: &std::sync::mpsc::Receiver<T>) -> T {
        let deadline = Instant::now() + VERIFICATION_DEADLINE;

        loop {
            client.service().unwrap();

            if let Ok(received) = receiver.try_recv() {
                return received;
            }

            assert!(
                Instant::now() < deadline,
                "the awaited message arrives while the client serves its connection"
            );
            client.wait(VERIFICATION_POLL).unwrap();
        }
    }

    #[test]
    fn an_asynchronous_certificate_verifier_holds_the_handshake_until_its_answer_arrives() {
        let loopback = serve_loopback(1 << 20);
        let mut outcomes = Vec::new();

        for is_accepted in [true, false] {
            let (sender, receiver) =
                std::sync::mpsc::channel::<(usize, crate::CertificateVerification)>();
            let mut client =
                build_asynchronous_client(Arc::new(move |chain: Vec<Vec<u8>>, verification| {
                    sender.send((chain.len(), verification)).unwrap();
                }));
            let exchange_id = start_probe_exchange(&mut client, &loopback);
            let (chain_length, verification) = receive_while_serving(&mut client, &receiver);

            for _ in 0..PENDING_ROUNDS {
                client.service().unwrap();
                client.wait(VERIFICATION_POLL).unwrap();
            }

            let is_held =
                client.take_outcome(exchange_id).is_none() && receiver.try_recv().is_err();
            let completion = std::thread::spawn(move || verification.complete(is_accepted));

            completion.join().unwrap();
            outcomes.push((
                chain_length > 0,
                is_held,
                drive_exchange(&mut client, exchange_id),
            ));
        }

        assert_eq!(
            outcomes,
            [(true, true, Some(200)), (true, true, None)],
            "ProofVerifierChromium answers QUIC_PENDING and TlsClientHandshaker answers ssl_verify_retry, so the handshake waits without blocking the connection thread, the verification starts once, and the answer completed on another thread resumes the handshake that it then accepts or refuses"
        );
    }

    #[test]
    fn a_verification_dropped_without_an_answer_refuses_the_handshake_and_wakes_the_client() {
        let loopback = serve_loopback(1 << 20);
        let (sender, receiver) = std::sync::mpsc::channel::<crate::CertificateVerification>();
        let mut client =
            build_asynchronous_client(Arc::new(move |_chain: Vec<Vec<u8>>, verification| {
                sender.send(verification).unwrap();
            }));
        let exchange_id = start_probe_exchange(&mut client, &loopback);
        let verification = receive_while_serving(&mut client, &receiver);

        std::thread::spawn(move || drop(verification))
            .join()
            .unwrap();
        client.wait(VERIFICATION_DEADLINE).unwrap();

        let is_woken = client
            .events
            .iter()
            .any(|event| event.token() == WAKER_TOKEN);

        assert_eq!(
            (is_woken, drive_exchange(&mut client, exchange_id)),
            (true, None),
            "a verification that goes away without an answer, as the task of one that panicked does, refuses the handshake and wakes the connection, so the handshake never waits for an answer that cannot come"
        );
    }

    #[test]
    fn a_verifier_that_panics_in_the_callback_refuses_the_handshake_without_unwinding_into_boringssl()
     {
        let loopback = serve_loopback(1 << 20);
        let immediate: CertificateVerifier =
            Arc::new(|_chain: &[&[u8]]| -> bool { panic!("the verifier failed") });
        let asynchronous: AsynchronousCertificateVerifier = Arc::new(
            |_chain: Vec<Vec<u8>>, _verification: crate::CertificateVerification| {
                panic!("the verifier failed")
            },
        );
        let clients = [
            Client::new(Some(ClientProtocolOptions {
                certificate_verifier: Some(immediate),
                ..Default::default()
            }))
            .unwrap(),
            build_asynchronous_client(asynchronous),
        ];
        let statuses = clients
            .into_iter()
            .map(|mut client| {
                let exchange_id = start_probe_exchange(&mut client, &loopback);

                drive_exchange(&mut client, exchange_id)
            })
            .collect::<Vec<_>>();

        assert_eq!(
            statuses,
            [None, None],
            "a panic inside the custom verify callback is caught at the boundary and refuses the certificate with an internal_error alert, so it never unwinds through BoringSSL"
        );
    }

    #[test]
    fn a_certificate_a_given_root_signs_is_accepted() {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);
        let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, b"0".as_slice()),
            "a root the caller names is trusted beside the roots of the system"
        );
    }

    #[test]
    fn a_certificate_a_root_of_a_given_pem_bundle_signs_is_accepted() {
        let loopback = serve_loopback(1 << 20);
        let mut client = Client::new(Some(ClientProtocolOptions {
            root_certificates_pem: Some(std::fs::read(loopback.roots.path()).unwrap()),
            ..Default::default()
        }))
        .unwrap();
        let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, b"0".as_slice()),
            "a root the caller hands over as PEM is trusted beside the roots of the system"
        );
    }

    #[test]
    fn a_pem_bundle_with_a_certificate_that_does_not_parse_is_refused() {
        let outcome = Client::new(Some(ClientProtocolOptions {
            root_certificates_pem: Some(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_vec(),
            ),
            ..Default::default()
        }));

        assert!(
            outcome.is_err(),
            "a bundle whose certificate does not parse fails the client instead of trusting fewer roots than the caller named"
        );
    }

    #[test]
    fn a_client_requesting_trust_anchors_talks_to_a_server_that_ignores_them() {
        let loopback = serve_loopback(1 << 20);
        let mut client = Client::new(Some(ClientProtocolOptions {
            root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
            requested_trust_anchors: Some(vec![5, 0x82, 0xdf, 0x13, 0x02, 0x01]),
            ..Default::default()
        }))
        .unwrap();
        let response = request_loopback(&mut client, &loopback, "/", None).unwrap();

        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, b"0".as_slice()),
            "the trust anchors a client requests only let a server pick a chain, and a server that knows none of them answers with its usual one"
        );
    }

    #[test]
    fn a_trust_anchor_list_with_an_empty_identifier_is_refused() {
        let outcome = Client::new(Some(ClientProtocolOptions {
            requested_trust_anchors: Some(vec![0]),
            ..Default::default()
        }));

        assert!(
            outcome.is_err(),
            "a trust anchor list BoringSSL cannot put on the wire fails the client"
        );
    }

    fn create_ech_config_list(public_name: &str) -> Vec<u8> {
        unsafe {
            let key = boring_sys_vendit::EVP_HPKE_KEY_new();
            assert_eq!(
                boring_sys_vendit::EVP_HPKE_KEY_generate(
                    key,
                    boring_sys_vendit::EVP_hpke_x25519_hkdf_sha256()
                ),
                1
            );

            let public_name = std::ffi::CString::new(public_name).unwrap();
            let mut config = std::ptr::null_mut();
            let mut config_length = 0;
            assert_eq!(
                boring_sys_vendit::SSL_marshal_ech_config(
                    &mut config,
                    &mut config_length,
                    1,
                    key,
                    public_name.as_ptr(),
                    0
                ),
                1
            );

            let encoded = std::slice::from_raw_parts(config, config_length).to_vec();
            boring_sys_vendit::OPENSSL_free(config.cast());
            boring_sys_vendit::EVP_HPKE_KEY_free(key);

            let mut list = u16::try_from(encoded.len()).unwrap().to_be_bytes().to_vec();
            list.extend(encoded);

            list
        }
    }

    #[test]
    fn an_ech_config_list_goes_into_the_client_hello_and_a_malformed_one_fails_the_connection() {
        let loopback = serve_loopback(1 << 20);
        let outcomes = [
            None,
            Some(create_ech_config_list("public.example")),
            Some(vec![0, 1, 0]),
        ]
        .map(|ech_config_list| {
            let mut client = Client::new(Some(ClientProtocolOptions {
                root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
                ech_config_list,
                ..Default::default()
            }))
            .unwrap();

            request_loopback(&mut client, &loopback, "/", None).is_ok()
        });

        assert_eq!(
            outcomes,
            [true, false, false],
            "a server without the ECH key answers the outer ClientHello, which BoringSSL rejects as ECH not negotiated, and a list SSL_set1_ech_config_list refuses fails the connection"
        );
    }

    #[test]
    fn an_early_hints_head_comes_apart_from_the_final_head_without_other_interim_heads_or_trailers()
    {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!(
            "https://127.0.0.1:{}/informational",
            loopback.address.port()
        ))
        .unwrap();

        client.open(&url, loopback.address).unwrap();

        let exchange_id = client
            .start_request(&url, RequestOptions::<String, String>::default())
            .unwrap();
        let read_header = |headers: &Value, name: &str| {
            headers
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let mut early_hints = Vec::new();
        let mut heads = Vec::new();
        let outcome = loop {
            client.service().unwrap();
            early_hints.extend(
                client
                    .take_early_hints(exchange_id)
                    .into_iter()
                    .map(|head| (head.status, read_header(&head.headers, "alt-svc"))),
            );
            heads.extend(client.take_response_head(exchange_id).map(|head| {
                (
                    head.status,
                    read_header(&head.headers, "x-final"),
                    read_header(&head.headers, "x-trailer"),
                )
            }));

            if let Some(outcome) = client.take_outcome(exchange_id) {
                break outcome;
            }

            client.wait(Duration::from_millis(100)).unwrap();
        };
        let response = outcome.unwrap();

        assert_eq!(
            (
                early_hints,
                heads,
                response.status,
                read_header(&response.headers, "alt-svc"),
                read_header(&response.headers, "x-trailer"),
                response.body,
            ),
            (
                vec![(EARLY_HINTS_STATUS, Some("h3=\":443\"".to_string()))],
                vec![(200, Some("yes".to_string()), None)],
                200,
                None,
                None,
                b"body".to_vec(),
            ),
            "QuicChromiumClientStream::OnInitialHeadersComplete hands a 103 over as early hints and skips any other informational head, the first final head is the response once only, and OnTrailingHeadersComplete keeps trailers out of it"
        );
    }

    #[test]
    fn a_stream_the_peer_resets_is_a_failure_of_the_request() {
        let loopback = serve_loopback(1 << 20);
        let cancelled = read_failure(request_loopback(
            &mut build_trusting_client(&loopback),
            &loopback,
            "/reset",
            None,
        ));
        let rejected = read_failure(request_loopback(
            &mut build_trusting_client(&loopback),
            &loopback,
            "/rejected",
            None,
        ));

        assert!(
            matches!(cancelled, Some(RequestFailure::Failed(_)))
                && matches!(rejected, Some(RequestFailure::Rejected(_))),
            "a stream that is reset before its response arrived carries no answer, and only a reset with H3_REQUEST_REJECTED tells that the server did not process it, so only that one may be sent again elsewhere, and it is told apart from a request a GOAWAY left unprocessed; got {cancelled:?} and {rejected:?}"
        );
    }

    #[test]
    fn a_stream_the_peer_resets_after_its_response_began_interrupts_the_response() {
        let loopback = serve_loopback(1 << 20);
        let interrupted = read_failure(request_loopback(
            &mut build_trusting_client(&loopback),
            &loopback,
            "/reset-after-headers",
            None,
        ));

        assert!(
            matches!(interrupted, Some(RequestFailure::Interrupted(_))),
            "a stream reset after its response headers arrived is told apart from one reset before them, since HttpNetworkTransaction::HandleIOError never sends a request again once its response began and DoReadBodyComplete returns an error while reading the body as it is; got {interrupted:?}"
        );
    }

    #[test]
    fn a_server_that_goes_away_finishes_the_requests_below_its_limit() {
        let loopback = serve_loopback_departing(1 << 20, Departure::GoesAwayAfterAccepting);
        let mut client = build_trusting_client(&loopback);
        let finished = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();
        let next = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();

        assert_eq!(
            (finished, next),
            (Some(200), Some(200)),
            "a GOAWAY names the first request the server will not process, so a request below it is answered as usual and the next request goes out on a new connection"
        );
    }

    #[test]
    fn a_connection_after_an_answered_one_carries_the_round_trip_time_it_measured() {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);
        let first_contact = client.compose_connection_config().is_some();
        let status = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();
        let measured = client.state.borrow().last_smoothed_rtt_microseconds;
        let sent = client
            .compose_connection_config()
            .and_then(|config| config.local_transport_params.google_initial_rtt);

        assert_eq!(
            (first_contact, status, measured.is_some(), sent),
            (false, Some(200), true, measured),
            "Chrome sends the initial RTT parameter only toward a server whose smoothed round-trip time it kept from an earlier connection, so a first connection goes without it and the next one carries the time the last one measured"
        );
    }

    #[test]
    fn a_connection_the_server_closed_while_idle_is_replaced_before_a_request() {
        let (loopback, closer) = serve_loopback_closing_on_request();
        let mut client = build_trusting_client(&loopback);
        let first = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();

        closer.close_connection();

        let second = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .map_err(|error| error.to_string());

        assert_eq!(
            (first, second),
            (Some(200), Ok(200)),
            "the packets a kept connection received while it was idle are read before the next request, so a connection the server closed meanwhile is replaced instead of carrying the request into a close"
        );
    }

    #[test]
    fn a_response_body_past_the_limit_stops_the_request() {
        let loopback = serve_loopback(1 << 20);
        let mut client = Client::new(Some(ClientProtocolOptions {
            root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
            response_body_limit: Some(16 * 1024),
            ..Default::default()
        }))
        .unwrap();
        let outcome = read_failure(request_loopback(&mut client, &loopback, "/large", None));

        assert_eq!(
            outcome,
            Some(RequestFailure::Oversized(16 * 1024)),
            "a response body is read only up to the limit its caller can deliver; read whole first, an endless or huge body holds memory the caller refuses afterwards"
        );
    }

    #[test]
    fn a_body_larger_than_the_window_of_its_stream_arrives_whole() {
        let loopback = serve_loopback(16 * 1024);
        let mut client = build_trusting_client(&loopback);
        let body = vec![b'a'; 200_000];
        let response = request_loopback(&mut client, &loopback, "/", Some(body)).unwrap();

        assert_eq!(
            (
                response.status,
                String::from_utf8_lossy(&response.body).into_owned()
            ),
            (200, "200000".to_string()),
            "a request body is written as far as the flow control credit of its stream reaches, and the rest follows as the peer grants more; left where the first write stopped, the stream never ends and the server waits for a body its content length announced"
        );
    }

    fn serve_unread_upload(end: UploadEnd) -> (Loopback, std::sync::mpsc::Receiver<Option<u64>>) {
        let (resets, reset) = std::sync::mpsc::channel();
        let loopback = serve(SMALL_CONNECTION_WINDOW, move |endpoint| async move {
            if let Some(incoming) = endpoint.accept().await
                && let Ok(connection) = incoming.await
                && let Ok((mut send, mut receive)) = connection.accept_bi().await
                && read_headers_frame(&mut receive).await.is_some()
                && let Ok(mut control) = connection.open_uni().await
            {
                match end {
                    UploadEnd::Answer(status) => {
                        let _ = send.write_all(&encode_head(&[(":status", status)])).await;
                        let _ = send.finish();
                    }

                    UploadEnd::Reset => {
                        let _ = send.reset(0u32.into());
                    }

                    UploadEnd::GoAway => {
                        let mut frames = vec![HTTP3_CONTROL_STREAM_TYPE as u8];

                        frames.extend(encode_frame(build_settings(None)));
                        frames.extend(encode_frame(Http3Frame::GoAway { id: 0 }));
                        let _ = control.write_all(&frames).await;
                    }
                }

                let received = receive.received_reset().await.ok().flatten();
                let _ = resets.send(received.map(u64::from));

                connection.closed().await;
            }
        });

        (loopback, reset)
    }

    #[test]
    fn an_upload_that_ends_before_its_body_was_sent_resets_its_stream() {
        let cancelled = Http3Error::RequestCancelled;
        let refused = Http3Error::GeneralProtocolError;

        for (end, error, answered) in [
            (
                UploadEnd::Answer("413"),
                cancelled.clone(),
                Some(PAYLOAD_TOO_LARGE_STATUS),
            ),
            (UploadEnd::Answer("abc"), refused.clone(), None),
            (UploadEnd::Answer("101"), refused, None),
            (UploadEnd::Reset, cancelled, None),
        ] {
            let (loopback, reset) = serve_unread_upload(end);
            let mut client = build_trusting_client(&loopback);
            let url =
                Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();
            let options: RequestOptions<String, String> = RequestOptions {
                method: HttpMethod::Post,
                headers: None,
                body: Some(vec![b'a'; LARGE_BODY_LENGTH]),
            };

            client.open(&url, loopback.address).unwrap();

            let upload = client.start_request(&url, options).unwrap();
            let code = receive_while_serving(&mut client, &reset);
            let status = client
                .take_outcome(upload)
                .and_then(|outcome| outcome.ok())
                .map(|response| response.status);

            assert_eq!(
                (code, status),
                (Some(error.to_wire()), answered),
                "{end:?}: a stream whose body is not sent to its end is reset once its request is over, as QuicHttpStream::Close does, or it stays open and its pings keep the connection, and with QUIC_BAD_APPLICATION_PAYLOAD for a status that QuicChromiumClientStream::OnInitialHeadersComplete refuses"
            );
        }
    }

    #[test]
    fn an_upload_that_a_goaway_refuses_leaves_its_stream_without_a_reset() {
        let (loopback, reset) = serve_unread_upload(UploadEnd::GoAway);
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();
        let options: RequestOptions<String, String> = RequestOptions {
            method: HttpMethod::Post,
            headers: None,
            body: Some(vec![b'a'; LARGE_BODY_LENGTH]),
        };

        client.open(&url, loopback.address).unwrap();

        let upload = client.start_request(&url, options).unwrap();
        let deadline = Instant::now() + VERIFICATION_DEADLINE;
        let outcome = loop {
            client.service().unwrap();

            if let Some(outcome) = client.take_outcome(upload) {
                break outcome;
            }

            assert!(Instant::now() < deadline, "the request ends");
            client.wait(VERIFICATION_POLL).unwrap();
        };
        let settled = Instant::now() + Duration::from_millis(100);

        while Instant::now() < settled {
            client.service().unwrap();
            client.wait(VERIFICATION_POLL).unwrap();
        }

        assert!(matches!(outcome, Err(RequestFailure::Unprocessed(_))));
        assert!(
            reset.try_recv().is_err(),
            "QuicChromiumClientStream::Handle::OnError lets go of the stream, so QuicHttpStream::Close has none to reset"
        );
    }

    #[test]
    fn a_head_that_flow_control_holds_back_goes_out_once_the_server_grants_more() {
        let small_stream_window = {
            let mut transport = quinn::TransportConfig::default();

            transport.stream_receive_window(SMALL_STREAM_WINDOW.into());
            transport
        };
        let small_connection_window = {
            let mut transport = quinn::TransportConfig::default();

            transport.receive_window(SMALL_CONNECTION_WINDOW.into());
            transport
        };

        for transport in [small_stream_window, small_connection_window] {
            let loopback = serve_with_transport(transport, 0, |endpoint| {
                serve_connections(endpoint, Departure::Stays)
            });
            let mut client = build_trusting_client(&loopback);
            let url =
                Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();
            let padding = "a".repeat(PADDING_LENGTH);

            client.open(&url, loopback.address).unwrap();

            let requests = [Some(vec![b'a'; LARGE_BODY_LENGTH]), None].map(|body| {
                client
                    .start_request(
                        &url,
                        RequestOptions {
                            method: HttpMethod::Post,
                            headers: Some(vec![(PADDING_HEADER_NAME, padding.as_str())]),
                            body,
                        },
                    )
                    .unwrap()
            });

            assert_eq!(
                requests.map(|exchange_id| drive_exchange(&mut client, exchange_id)),
                [Some(200), Some(200)]
            );
        }
    }

    #[test]
    fn a_request_past_the_stream_limit_reports_it_once_and_goes_out_when_the_limit_is_raised() {
        let served = Arc::new(Mutex::new(None));
        let mut transport = quinn::TransportConfig::default();

        transport.max_concurrent_bidi_streams(1u32.into());

        let loopback = serve_with_transport(transport, 0, {
            let served = served.clone();

            |endpoint| async move {
                if let Some(incoming) = endpoint.accept().await
                    && let Ok(connection) = incoming.await
                {
                    *served.lock().unwrap() = Some(connection.clone());
                    serve_requests(connection, Departure::Stays).await;
                }
            }
        });
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!(
            "https://127.0.0.1:{}{HELD_PATH}",
            loopback.address.port()
        ))
        .unwrap();

        client.open(&url, loopback.address).unwrap();

        let requests = [(); 2].map(|()| {
            client
                .start_request(&url, RequestOptions::new(HttpMethod::Get))
                .unwrap()
        });
        let statuses = requests.map(|exchange_id| drive_exchange(&mut client, exchange_id));
        let reports = served
            .lock()
            .unwrap()
            .as_ref()
            .map(|connection| connection.stats().frame_rx.streams_blocked_bidi);

        assert_eq!(
            (statuses, reports),
            ([Some(200), Some(200)], Some(1)),
            "a request asks for a stream when it starts and again when MAX_STREAMS arrives, as QuicChromiumClientSession::TryCreateStream and OnCanCreateNewOutgoingStream do, and each refusal sends one STREAMS_BLOCKED"
        );
    }

    #[test]
    fn an_idle_connection_wakes_its_client_only_for_packets_and_timers() {
        let loopback = serve_loopback(1 << 20);
        let mut client = build_trusting_client(&loopback);

        request_loopback(&mut client, &loopback, "/", None).unwrap();

        let end = Instant::now() + IDLE_OBSERVATION;
        let wakes = std::iter::from_fn(|| {
            let wait = end.checked_duration_since(Instant::now())?;

            client.service().unwrap();
            client.wait(wait).unwrap();

            Some(())
        })
        .count();

        assert!(
            wakes < IDLE_WAKE_LIMIT,
            "a stream with nothing left to write no longer counts as writable; it wakes the client every millisecond otherwise ({wakes} times)"
        );
    }

    #[test]
    fn a_complete_response_that_stopped_the_upload_of_its_body_is_the_answer() {
        let loopback = serve_loopback(16 * 1024);
        let mut client = build_trusting_client(&loopback);
        let answer = request_loopback(
            &mut client,
            &loopback,
            ANSWER_BEFORE_BODY_PATH,
            Some(vec![b'a'; 200_000]),
        )
        .map(|response| (response.status, response.body))
        .map_err(|error| error.to_string());

        assert_eq!(
            (answer, client.check_usable()),
            (
                Ok((PAYLOAD_TOO_LARGE_STATUS, ANSWER_BEFORE_BODY.to_vec())),
                true
            ),
            "a server that answers before the request body arrived may stop it with STOP_SENDING, and RFC 9114 section 4.1 forbids discarding the complete response that follows, so the rest of the body is dropped and the response is the answer, as QuicChromiumClientStream keeps reading after its write side was reset"
        );
    }

    #[test]
    fn a_closed_connection_fails_requests_unprocessed_until_the_caller_opens_the_next() {
        let (loopback, closer) = serve_loopback_closing_on_request();
        let mut client = build_trusting_client(&loopback);
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();

        client.open(&url, loopback.address).unwrap();

        let answered = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .ok()
            .and_then(|exchange_id| drive_exchange(&mut client, exchange_id));

        closer.close_connection();

        let was_usable = client.check_usable();
        let refused = client
            .start_request(&url, RequestOptions::new(HttpMethod::Get))
            .map_err(|failure| matches!(failure, RequestFailure::Unprocessed(_)));
        let is_reopened = client.open(&url, loopback.address).is_ok() && client.check_usable();

        assert_eq!(
            (answered, was_usable, refused, is_reopened),
            (Some(200), true, Err(true), true),
            "a request that finds the connection closed, even when the close is read only as the request starts, fails unprocessed without being sent, as the client never connects on its own, and the caller opens the next connection"
        );
    }

    #[test]
    fn a_certificate_no_trusted_root_signs_is_refused() {
        let loopback = serve_loopback(1 << 20);
        let mut client = Client::new(None).unwrap();
        let outcome = request_loopback(&mut client, &loopback, "/", None);

        assert!(
            outcome.is_err(),
            "a server whose certificate no trusted root signs is not talked to; a handshake that goes on past a failed verification hands the request, its session headers included, to whoever answers on the address, got {:?}",
            outcome.map(|response| response.status)
        );
    }
}
