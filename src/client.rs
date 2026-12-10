use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use mio::net::UdpSocket;
use serde_json::{Value, json};
use url::Url;

use crate::PacketSendHandler;
use crate::h3::connection::{Http3Connection, Http3Priority};
use crate::h3::{Header, Http3Config, Http3Error, Http3Event, NameValue};
use crate::{CertCompressionAlgorithm, CongestionControlAlgorithm};
use crate::{Config, Endpoint, MultipathAlgorithm};
use crate::{Connection, PacketInfo, TlsConfig, TransportHandler};

const CHROMIUM_QPACK_MAX_TABLE_CAPACITY: u64 = 64 * 1024;

const CHROMIUM_MAX_FIELD_SECTION_SIZE: u64 = 256 * 1024;

const CHROMIUM_QPACK_BLOCKED_STREAMS: u64 = 100;

const PRIORITY_HEADER_NAME: &str = "priority";

const CONTENT_LENGTH_HEADER_NAME: &str = "content-length";

type AnyError<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFailure {
    Unprocessed(String),
    Failed(String),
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
            RequestFailure::Failed(reason) => write!(formatter, "{reason}"),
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
    pub initial_rtt: Option<u64>,
    pub pto_linear_factor: Option<u64>,
    pub max_pto: Option<u64>,
    pub cid_len: Option<usize>,
    pub send_batch_size: Option<usize>,
    pub disable_encryption: Option<bool>,
    pub root_certificates: Option<String>,
    pub root_certificates_pem: Option<Vec<u8>>,
    pub requested_trust_anchors: Option<Vec<u8>>,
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
            initial_rtt: Some(333),
            pto_linear_factor: Some(10),
            max_pto: Some(10000),
            cid_len: Some(8),
            send_batch_size: Some(1),
            disable_encryption: None,
            root_certificates: None,
            root_certificates_pem: None,
            requested_trust_anchors: None,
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
    pub status_text: String,
    pub headers: Value,
    pub body: Vec<u8>,
}

impl Response {
    pub fn body_text(&self) -> String {
        let content_encoding = match &self.headers {
            Value::Object(map) => {
                if let Some(v) = map.get("content-encoding") {
                    match v {
                        Value::String(s) => Some(s.to_ascii_lowercase()),

                        Value::Array(list) => list.iter().find_map(|item| match item {
                            Value::String(s) => Some(s.to_ascii_lowercase()),

                            _ => None,
                        }),

                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(encoding) = content_encoding.as_deref() {
            if encoding == "gzip" {
                let mut decoder = flate2::read::GzDecoder::new(&self.body[..]);
                let mut output_string = String::new();

                if std::io::Read::read_to_string(&mut decoder, &mut output_string).is_ok() {
                    return output_string;
                }
            }

            if encoding == "deflate" {
                let mut decoder = flate2::read::DeflateDecoder::new(&self.body[..]);
                let mut output_string = String::new();

                if std::io::Read::read_to_string(&mut decoder, &mut output_string).is_ok() {
                    return output_string;
                }
            }

            if encoding == "br" {
                let mut decoder = brotli::Decompressor::new(&self.body[..], 4096);
                let mut output_bytes = Vec::new();

                if std::io::copy(&mut decoder, &mut output_bytes).is_ok()
                    && let Ok(decoded_string) = String::from_utf8(output_bytes)
                {
                    return decoded_string;
                }
            }

            if encoding == "zstd"
                && let Ok(mut decoder) = zstd::Decoder::new(&self.body[..])
            {
                let mut output_string = String::new();

                if std::io::Read::read_to_string(&mut decoder, &mut output_string).is_ok() {
                    return output_string;
                }
            }
        }

        String::from_utf8(self.body.clone())
            .unwrap_or_else(|_| String::from_utf8_lossy(&self.body).into_owned())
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
}

impl HttpMethod {
    fn as_str(&self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Delete => "DELETE",
            HttpMethod::Options => "OPTIONS",
            HttpMethod::Trace => "TRACE",
            HttpMethod::Patch => "PATCH",
        }
    }

    fn check_safe(&self) -> bool {
        matches!(
            self,
            HttpMethod::Get | HttpMethod::Head | HttpMethod::Options | HttpMethod::Trace
        )
    }
}

struct InternalState {
    request_plan: Option<(Url, RequestOptions<String, String>)>,
    response_headers: Vec<Header>,
    response_body: Vec<u8>,
    response_status: Option<u16>,
    finished: bool,
    connection_ready: bool,
    active_stream_id: Option<u64>,
    http3: Option<Http3Connection>,
    error: Option<String>,
    session_cache: Option<Vec<u8>>,
    address_token: Option<Vec<u8>>,
    last_smoothed_rtt_microseconds: Option<u32>,
    current_connection_index: Option<u64>,
    pending_body: Option<Bytes>,
    request_sent: bool,
    is_unprocessed: bool,
    is_oversized: bool,
    is_connection_draining: bool,
    response_body_limit: Option<usize>,
}

impl InternalState {
    fn new(response_body_limit: Option<usize>) -> Self {
        Self {
            request_plan: None,
            response_headers: vec![],
            response_body: vec![],
            response_status: None,
            finished: false,
            connection_ready: false,
            active_stream_id: None,
            http3: None,
            error: None,
            session_cache: None,
            address_token: None,
            last_smoothed_rtt_microseconds: None,
            current_connection_index: None,
            pending_body: None,
            request_sent: false,
            is_unprocessed: false,
            is_oversized: false,
            is_connection_draining: false,
            response_body_limit,
        }
    }

    fn classify_failure(&self, reason: String) -> RequestFailure {
        match self.response_body_limit {
            Some(limit) if self.is_oversized => RequestFailure::Oversized(limit),
            _ if self.is_unprocessed || !self.request_sent => RequestFailure::Unprocessed(reason),
            _ => RequestFailure::Failed(reason),
        }
    }

    fn fail(&mut self, reason: String) {
        self.error.get_or_insert(reason);
        self.finished = true;
    }

    fn flush_pending_body(&mut self, connection: &mut Connection, stream_id: u64) {
        while let Some(body) = self.pending_body.take() {
            let Some(http3) = self.http3.as_mut() else {
                self.pending_body = Some(body);

                return;
            };

            match http3.send_body(connection, stream_id, body.clone(), true) {
                Ok(written) if written >= body.len() => return,

                Ok(written) => self.pending_body = Some(body.slice(written..)),

                Err(Http3Error::NoError) => self.pending_body = Some(body),

                Err(Http3Error::Done) => {
                    self.pending_body = Some(body);

                    return;
                }

                Err(error) => {
                    self.fail(format!("failed to send body: {error:?}"));

                    return;
                }
            }
        }
    }
}

pub struct Client {
    endpoint: Endpoint,
    config: Config,
    socket_ipv4: Option<Arc<UdpSocket>>,
    socket_ipv6: Option<Arc<UdpSocket>>,
    state: Rc<RefCell<InternalState>>,
    receive_buffer: Vec<u8>,
}

impl Client {
    pub fn new(protocol_options: Option<ClientProtocolOptions>) -> AnyError<Self> {
        let protocol_options = protocol_options.unwrap_or_default();

        let mut config = Config::new()?;

        config.set_omit_client_initial_scid(true);
        config.enable_stateless_reset(!protocol_options.disable_stateless_reset);

        if let Some(value) = protocol_options.handshake_timeout {
            config.set_max_handshake_timeout(value);
        }

        if let Some(value) = protocol_options.idle_timeout {
            config.set_max_idle_timeout(value);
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

        let alpn_list = protocol_options
            .alpn
            .clone()
            .unwrap_or_else(|| vec!["h3".to_string()]);
        let mut tls = TlsConfig::new_client_config(
            alpn_list.into_iter().map(|s| s.into_bytes()).collect(),
            protocol_options.enable_early_data,
        )?;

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

        if !protocol_options.certificate_compression.is_empty() {
            tls.enable_certificate_compression(protocol_options.certificate_compression.clone())?;
        }

        config.set_tls_config(tls);

        let local_v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let local_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
        let socket_ipv4 = bind_udp(local_v4).ok().map(Arc::new);
        let socket_ipv6 = bind_udp(local_v6).ok().map(Arc::new);
        let state = Rc::new(RefCell::new(InternalState::new(
            protocol_options.response_body_limit,
        )));
        let handler = ClientHandler::new(state.clone());
        let sender = std::rc::Rc::new(UdpSender {
            socket_ipv4: socket_ipv4.clone(),
            socket_ipv6: socket_ipv6.clone(),
        });
        let endpoint = Endpoint::new(Box::new(config.clone()), Box::new(handler), sender);

        Ok(Self {
            endpoint,
            config,
            socket_ipv4,
            socket_ipv6,
            state,
            receive_buffer: vec![0u8; 65536],
        })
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
        let owned_headers = request.headers.map(|list| {
            list.into_iter()
                .map(|(name, val)| (name.as_ref().to_string(), val.as_ref().to_string()))
                .collect()
        });

        let owned_req = RequestOptions {
            method: request.method,
            headers: owned_headers,
            body: request.body,
        };

        self.settle_idle_connection();

        let should_reconnect = {
            let mut state = self.state.borrow_mut();

            state.response_headers.clear();
            state.response_body.clear();
            state.response_status = None;
            state.error = None;
            state.finished = false;
            state.pending_body = None;
            state.request_sent = false;
            state.is_unprocessed = false;
            state.is_oversized = false;

            let needs_new_connection = state.current_connection_index.is_none()
                || !state.connection_ready
                || state.is_connection_draining;

            if needs_new_connection {
                state.http3 = None;
                state.connection_ready = false;
                state.is_connection_draining = false;
            }

            state.active_stream_id = None;
            state.request_plan = Some((uri.clone(), owned_req));

            needs_new_connection
        };

        let outcome = if should_reconnect {
            self.connect()
        } else {
            Ok(())
        };
        let outcome = match outcome {
            Ok(()) => self.run().await,
            Err(error) => Err(error),
        };
        let state = self.state.borrow();
        let failure = match outcome {
            Err(error) => Some(error.to_string()),
            Ok(()) => state.error.clone(),
        };

        if let Some(reason) = failure {
            return Err(Box::new(state.classify_failure(reason)));
        }

        drop(state);

        Ok(self.build_response())
    }

    fn settle_idle_connection(&mut self) {
        let Some(index) = self.state.borrow().current_connection_index else {
            return;
        };

        let _ = self.read_socket();

        self.endpoint.on_timeout(Instant::now());

        let _ = self.endpoint.process_connections();

        let is_usable = self.endpoint.conn_get_mut(index).is_some_and(|connection| {
            !connection.is_draining() && !connection.is_closing() && !connection.is_closed()
        });

        if !is_usable {
            self.state.borrow_mut().connection_ready = false;
        }
    }

    fn compose_connection_config(&self) -> Option<Config> {
        let smoothed_rtt = self.state.borrow().last_smoothed_rtt_microseconds?;
        let mut config = self.config.clone();

        config.set_google_initial_rtt_us(smoothed_rtt);

        Some(config)
    }

    fn connect(&mut self) -> AnyError<()> {
        let (uri, _) = self
            .state
            .borrow_mut()
            .request_plan
            .clone()
            .ok_or_else(|| "no request".to_string())?;
        let remote = resolve_remote(&uri)?;
        let server_name_owned = uri.domain().map(|s| s.to_string());
        let server_name = server_name_owned.as_deref();

        let local_address = if remote.is_ipv4() {
            let socket = self
                .socket_ipv4
                .as_ref()
                .ok_or_else(|| "no ipv4 socket".to_string())?;
            socket.local_addr()?
        } else {
            let socket = self
                .socket_ipv6
                .as_ref()
                .ok_or_else(|| "no ipv6 socket".to_string())?;
            socket.local_addr()?
        };

        let session_bytes = self.state.borrow().session_cache.clone();
        let address_token = self.state.borrow_mut().address_token.take();
        let config = self.compose_connection_config();

        let connection_index = self.endpoint.connect(
            local_address,
            remote,
            server_name,
            session_bytes.as_deref(),
            address_token.as_deref(),
            config.as_ref(),
        )?;

        self.state.borrow_mut().current_connection_index = Some(connection_index);
        self.state.borrow_mut().connection_ready = false;

        Ok(())
    }

    fn ensure_request_stream(&mut self) -> AnyError<()> {
        let (connection_idx, uri, request) = {
            let mut state = self.state.borrow_mut();

            if !state.connection_ready || state.active_stream_id.is_some() {
                return Ok(());
            }

            let Some(plan) = state.request_plan.take() else {
                return Ok(());
            };

            let Some(idx) = state.current_connection_index else {
                state.request_plan = Some(plan);
                return Ok(());
            };

            (idx, plan.0, plan.1)
        };

        let is_waiting_for_handshake = !request.method.check_safe()
            && self
                .endpoint
                .conn_get_mut(connection_idx)
                .is_some_and(|connection| connection.is_in_early_data());

        if is_waiting_for_handshake {
            self.state.borrow_mut().request_plan = Some((uri, request));
            return Ok(());
        }

        self.start_request_on_connection(connection_idx, uri, request)
    }

    fn start_request_on_connection(
        &mut self,
        connection_idx: u64,
        uri: Url,
        request: RequestOptions<String, String>,
    ) -> AnyError<()> {
        let state_handle = self.state.clone();
        self.endpoint
            .with_connection_mut(connection_idx, |connection| {
                {
                    let mut state_mut = state_handle.borrow_mut();
                    if state_mut.http3.is_none() {
                        if let Ok(h3_config) = create_chromium_http3_config() {
                            state_mut.http3 =
                                Http3Connection::new_with_quic_conn(connection, &h3_config).ok();
                        }
                    }
                }

                let mut state_mut = state_handle.borrow_mut();

                let Some(http3) = state_mut.http3.as_mut() else {
                    state_mut.error = Some("failed to initialize http3".to_string());
                    state_mut.finished = true;

                    return;
                };

                let Ok(stream_id) = http3.stream_new(connection) else {
                    state_mut.error = Some("failed to open HTTP/3 stream".to_string());
                    state_mut.finished = true;

                    return;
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
                    .map(|body_bytes| !body_bytes.is_empty())
                    .unwrap_or(false);

                if let Err(err) = http3.send_headers(connection, stream_id, &headers, !has_body) {
                    http3.stream_close(connection, stream_id).ok();
                    state_mut.error = Some(format!("failed to send headers: {err:?}"));
                    state_mut.finished = true;

                    return;
                }

                state_mut.active_stream_id = Some(stream_id);
                state_mut.request_sent = true;

                if has_body {
                    state_mut.pending_body = request.body.map(Bytes::from);
                    state_mut.flush_pending_body(connection, stream_id);
                }
            })?;

        Ok(())
    }

    async fn run(&mut self) -> AnyError<()> {
        let start = Instant::now();
        loop {
            self.ensure_request_stream()?;
            self.endpoint.process_connections()?;
            self.ensure_request_stream()?;

            if self.state.borrow().finished {
                break;
            }

            self.read_socket()?;
            self.endpoint.process_connections()?;
            self.ensure_request_stream()?;

            if self.state.borrow().finished {
                break;
            }

            if let Some(wait) = self.endpoint.timeout() {
                let max_sleep_duration = Duration::from_millis(5);

                let sleep_duration = if wait > max_sleep_duration {
                    max_sleep_duration
                } else {
                    wait
                };

                if !sleep_duration.is_zero() {
                    std::thread::sleep(sleep_duration);
                }
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }

            self.endpoint.on_timeout(Instant::now());

            self.ensure_request_stream()?;
            if self.state.borrow().finished {
                break;
            }

            if Instant::now().duration_since(start).as_secs() > 60 {
                let mut state_mut = self.state.borrow_mut();

                if state_mut.error.is_none() {
                    state_mut.error = Some("request timeout".to_string());
                }

                state_mut.finished = true;

                break;
            }
        }
        Ok(())
    }

    fn read_socket(&mut self) -> AnyError<()> {
        if let Some(socket) = &self.socket_ipv4 {
            loop {
                match socket.recv_from(&mut self.receive_buffer) {
                    Ok((read_length, remote_address)) => {
                        let packet_info = PacketInfo {
                            src: remote_address,
                            dst: socket.local_addr()?,
                            time: Instant::now(),
                        };

                        self.endpoint
                            .recv(&mut self.receive_buffer[..read_length], &packet_info)?;
                    }

                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,

                    Err(error) => return Err(Box::new(error)),
                }
            }
        }

        if let Some(socket) = &self.socket_ipv6 {
            loop {
                match socket.recv_from(&mut self.receive_buffer) {
                    Ok((read_length, remote_address)) => {
                        let packet_info = PacketInfo {
                            src: remote_address,
                            dst: socket.local_addr()?,
                            time: Instant::now(),
                        };
                        self.endpoint
                            .recv(&mut self.receive_buffer[..read_length], &packet_info)?;
                    }

                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,

                    Err(error) => return Err(Box::new(error)),
                }
            }
        }

        Ok(())
    }

    fn build_response(&self) -> Response {
        let snapshot = self.state.borrow();
        let status = snapshot.response_status.unwrap_or(0);
        let status_text = status_text(status).to_string();
        let mut header_map: BTreeMap<String, Value> = BTreeMap::new();

        for header in &snapshot.response_headers {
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

        let headers = Value::Object(header_map.into_iter().collect());

        Response {
            status,
            status_text,
            headers,
            body: snapshot.response_body.clone(),
        }
    }
}

struct ClientHandler {
    state: Rc<RefCell<InternalState>>,
}

impl ClientHandler {
    fn new(state: Rc<RefCell<InternalState>>) -> Self {
        Self { state }
    }

    fn ensure_http3_initialized(&self, connection: &mut Connection) {
        let need_initialize = {
            let state_ref = self.state.borrow();
            state_ref.http3.is_none()
        };

        if !need_initialize {
            return;
        }

        if let Ok(h3_config) = create_chromium_http3_config() {
            self.state.borrow_mut().http3 =
                Http3Connection::new_with_quic_conn(connection, &h3_config).ok();
        }
    }
}

impl TransportHandler for ClientHandler {
    fn on_conn_created(&mut self, connection: &mut Connection) {
        if let Some(current_idx) = self.state.borrow().current_connection_index {
            if connection.index() != Some(current_idx) {
                return;
            }
        }

        if !connection.is_in_early_data() {
            return;
        }

        self.ensure_http3_initialized(connection);
        self.state.borrow_mut().connection_ready = true;
    }

    fn on_conn_closed(&mut self, conn: &mut Connection) {
        if let Some(current_idx) = self.state.borrow().current_connection_index {
            if conn.index() != Some(current_idx) {
                return;
            }
        }

        let mut state = self.state.borrow_mut();
        state.connection_ready = false;
        state.active_stream_id = None;
        state.current_connection_index = None;

        if state.session_cache.is_none() {
            if let Some(buf) = conn.session() {
                state.session_cache = Some(buf.to_vec());
            }
        }

        if let Some(local_err) = conn.local_error() {
            if !local_err.is_app {
                state.error = Some(format!(
                    "local error: code={}, reason={}",
                    local_err.error_code,
                    String::from_utf8_lossy(&local_err.reason)
                ));
            }
        } else if let Some(peer_err) = conn.peer_error() {
            state.error = Some(format!(
                "peer error: code={}, reason={}",
                peer_err.error_code,
                String::from_utf8_lossy(&peer_err.reason)
            ));
        } else if conn.is_handshake_timeout() {
            state.error = Some("handshake timeout".to_string());
        } else if conn.is_idle_timeout() {
            state.error = Some("idle timeout".to_string());
        } else if conn.is_reset() {
            state.error = Some("stateless reset".to_string());
        } else if state.error.is_none() {
            state.error = Some("connection closed".to_string());
        }

        state.finished = true;
    }

    fn on_stream_created(&mut self, _: &mut Connection, _stream_id: u64) {}

    fn on_stream_writable(&mut self, connection: &mut Connection, stream_id: u64) {
        let mut state = self.state.borrow_mut();

        if state.current_connection_index != connection.index() {
            return;
        }

        if state.active_stream_id == Some(stream_id) {
            state.flush_pending_body(connection, stream_id);

            return;
        }

        let Some(http3) = state.http3.as_mut() else {
            return;
        };

        if let Err(error) = http3.flush_qpack_streams(connection) {
            state.fail(format!("failed to send QPACK instructions: {error:?}"));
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
        if let Some(current_idx) = self.state.borrow().current_connection_index {
            if connection.index() != Some(current_idx) {
                return;
            }
        }

        self.ensure_http3_initialized(connection);
        self.state.borrow_mut().connection_ready = true;
    }

    fn on_stream_readable(&mut self, connection: &mut Connection, _stream_id: u64) {
        if let Some(current_idx) = self.state.borrow().current_connection_index {
            if connection.index() != Some(current_idx) {
                return;
            }
        }

        let mut buffer_bytes = vec![0u8; 65536];

        loop {
            let event = {
                let mut state_mut = self.state.borrow_mut();

                match state_mut.http3.as_mut() {
                    Some(http3) => http3.poll(connection),
                    None => return,
                }
            };

            match event {
                Ok((_, Http3Event::Headers { headers, .. })) => {
                    let mut state = self.state.borrow_mut();
                    for header in headers {
                        if header.name().eq_ignore_ascii_case(b":status")
                            && let Ok(status_text_str) = std::str::from_utf8(header.value())
                            && let Ok(status_code) = status_text_str.parse::<u16>()
                        {
                            state.response_status = Some(status_code);
                        }

                        state.response_headers.push(header);
                    }
                }

                Ok((stream_id, Http3Event::Data)) => loop {
                    let read_result = {
                        let mut state_mut = self.state.borrow_mut();

                        if let Some(http3) = state_mut.http3.as_mut() {
                            match http3.recv_body(connection, stream_id, &mut buffer_bytes) {
                                Ok(len) => Some(Ok(len)),
                                Err(Http3Error::Done) => Some(Err(Http3Error::Done)),
                                Err(e) => Some(Err(e)),
                            }
                        } else {
                            None
                        }
                    };

                    match read_result {
                        Some(Ok(read_length)) => {
                            if read_length == 0 {
                                break;
                            }

                            let mut state_mut = self.state.borrow_mut();
                            let received = state_mut.response_body.len() + read_length;

                            if state_mut
                                .response_body_limit
                                .is_some_and(|limit| received > limit)
                            {
                                state_mut.is_oversized = true;
                                state_mut.active_stream_id = None;
                                state_mut.fail("the response body passed its limit".to_string());
                                drop(state_mut);

                                let _ = connection.close(true, 0x00, b"oversized");

                                return;
                            }

                            state_mut
                                .response_body
                                .extend_from_slice(&buffer_bytes[..read_length]);

                            continue;
                        }

                        Some(Err(Http3Error::Done)) | None => break,

                        Some(Err(_)) => {
                            break;
                        }
                    }
                },

                Ok((stream_id, Http3Event::Finished)) => {
                    if let Some(buf) = connection.session() {
                        self.state.borrow_mut().session_cache = Some(buf.to_vec());
                    }

                    if let Ok(path) = connection.get_active_path() {
                        self.state.borrow_mut().last_smoothed_rtt_microseconds =
                            u32::try_from(path.recovery.rtt.smoothed_rtt().as_micros()).ok();
                    }

                    {
                        let mut state_mut = self.state.borrow_mut();
                        if state_mut.active_stream_id == Some(stream_id) {
                            state_mut.active_stream_id = None;
                        }

                        if state_mut.response_status.is_none() {
                            state_mut.fail(
                                "the stream ended before a response status arrived".to_string(),
                            );
                        }

                        state_mut.finished = true;
                    }

                    return;
                }

                Ok((stream_id, Http3Event::Reset(code))) => {
                    {
                        let mut state_mut = self.state.borrow_mut();
                        if state_mut.active_stream_id == Some(stream_id) {
                            state_mut.active_stream_id = None;
                        }
                        state_mut.is_unprocessed = code == Http3Error::RequestRejected.to_wire();
                        state_mut.fail(format!("stream reset with code {code:#x}"));
                    }
                    let _ = connection.close(true, 0x00, b"reset");

                    return;
                }

                Ok((goaway_id, Http3Event::GoAway)) => {
                    let mut state_mut = self.state.borrow_mut();

                    state_mut.is_connection_draining = true;

                    if state_mut
                        .active_stream_id
                        .is_some_and(|stream_id| stream_id >= goaway_id)
                    {
                        state_mut.active_stream_id = None;
                        state_mut.is_unprocessed = true;
                        state_mut.fail(format!("the server goes away below stream {goaway_id}"));

                        return;
                    }
                }

                Ok((_, Http3Event::PriorityUpdate)) => {}

                Err(Http3Error::Done) => return,

                Err(error) => {
                    {
                        let mut state_mut = self.state.borrow_mut();
                        state_mut.active_stream_id = None;
                        state_mut.fail(format!("http3 error: {error:?}"));
                    }
                    let _ = connection.close(true, 0x00, b"err");

                    return;
                }
            }
        }
    }
}

fn resolve_remote(target: &Url) -> AnyError<SocketAddr> {
    let port = target.port().unwrap_or(443);
    let list = target.socket_addrs(|| Some(port))?;

    let mut addr = *list.first().ok_or_else(|| "resolve".to_string())?;

    if addr.is_ipv4() && addr.ip() == Ipv4Addr::UNSPECIFIED {
        addr.set_ip(Ipv4Addr::LOCALHOST.into());
    }

    if addr.is_ipv6() && addr.ip() == Ipv6Addr::UNSPECIFIED {
        addr.set_ip(Ipv6Addr::LOCALHOST.into());
    }

    Ok(addr)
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

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "",
    }
}

struct UdpSender {
    socket_ipv4: Option<Arc<UdpSocket>>,
    socket_ipv6: Option<Arc<UdpSocket>>,
}

impl PacketSendHandler for UdpSender {
    fn on_packets_send(&self, packets: &[(Vec<u8>, PacketInfo)]) -> crate::Result<usize> {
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

                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,

                Err(_) => break,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_google_request() {
        futures::executor::block_on(async {
            let mut client = Client::new(None).unwrap();
            let request_options: RequestOptions<String, String> = RequestOptions {
                method: HttpMethod::Get,
                headers: None,
                body: None,
            };
            let response = client
                .request(
                    &Url::parse("https://www.google.com/").unwrap(),
                    request_options,
                )
                .await
                .unwrap();

            assert!(response.status == 200);
        });
    }

    #[test]
    fn test_google_request_with_headers() {
        futures::executor::block_on(async {
            let mut client = Client::new(None).unwrap();
            let request_options = RequestOptions {
                method: HttpMethod::Get,
                headers: Some(vec![
                    ("accept", "*/*"),
                    ("accept-encoding", "gzip, deflate, br, zstd"),
                    ("accept-language", "ko-KR,ko;q=0.9,en-US;q=0.8,en;q=0.7"),
                    ("cache-control", "no-cache"),
                    ("pragma", "no-cache"),
                    ("priority", "u=0, i"),
                    (
                        "sec-ch-ua",
                        "\"Google Chrome\";v=\"141\", \"Not?A_Brand\";v=\"8\", \"Chromium\";v=\"141\"",
                    ),
                    ("sec-ch-ua-arch", "\"x86\""),
                    ("sec-ch-ua-itness", "\"64\""),
                    ("sec-ch-ua-full-version", "\"141.0.7390.108\""),
                    (
                        "sec-ch-ua-full-version-list",
                        "Google Chrome;v=\"141.0.7390.108\", Not?A_Brand;v=\"8.0.0.0\", Chromium;v=\"141.0.7390.108\"",
                    ),
                    ("sec-ch-ua-moile", "?0"),
                    ("sec-ch-ua-model", "\"\""),
                    ("sec-ch-ua-platform", "\"Windows\""),
                    ("sec-ch-ua-platform-version", "\"19.0.0\""),
                    ("sec-fetch-dest", "document"),
                    ("sec-fetch-mode", "navigate"),
                    ("sec-fetch-site", "same-origin"),
                    ("sec-fetch-user", "?1"),
                    ("upgrade-insecure-requests", "1"),
                    (
                        "user-agent",
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
                    ),
                ]),
                body: None,
            };

            let response = client
                .request(
                    &Url::parse("https://www.google.com/").unwrap(),
                    request_options,
                )
                .await
                .unwrap();

            assert!(response.status == 200);
        });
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
        assert!(map.get("content-length").is_none());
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

    #[test]
    fn test_response_body_text_plain_utf8() {
        let body = b"hello world".to_vec();
        let response = Response {
            status: 200,
            status_text: "OK".into(),
            headers: json!({"content-type": "text/plain"}),
            body,
        };

        assert_eq!(response.body_text(), "hello world");
    }

    #[test]
    fn test_response_body_text_gzip() {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());

        encoder.write_all(b"hello gzip").unwrap();

        let body = encoder.finish().unwrap();
        let response = Response {
            status: 200,
            status_text: "OK".into(),
            headers: json!({"content-encoding": "gzip"}),
            body,
        };

        assert_eq!(response.body_text(), "hello gzip");
    }

    #[test]
    fn test_response_body_text_deflate() {
        let mut encoder =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());

        encoder.write_all(b"hello deflate").unwrap();

        let body = encoder.finish().unwrap();
        let response = Response {
            status: 200,
            status_text: "OK".into(),
            headers: json!({"content-encoding": "deflate"}),
            body,
        };

        assert_eq!(response.body_text(), "hello deflate");
    }

    #[test]
    fn test_response_body_text_brotli() {
        let mut compressed = Vec::new();

        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            writer.write_all(b"hello br").unwrap();
        }

        let response = Response {
            status: 200,
            status_text: "OK".into(),
            headers: json!({"content-encoding": "br"}),
            body: compressed,
        };

        assert_eq!(response.body_text(), "hello br");
    }

    #[test]
    fn test_response_body_text_zstd() {
        let body = zstd::stream::encode_all(&b"hello zstd"[..], 0).unwrap();
        let response = Response {
            status: 200,
            status_text: "OK".into(),
            headers: json!({"content-encoding": "zstd"}),
            body,
        };

        assert_eq!(response.body_text(), "hello zstd");
    }

    #[test]
    fn test_resolve_remote_unspecified_ipv4() {
        let url = Url::parse("https://0.0.0.0/").unwrap();
        let address = resolve_remote(&url).unwrap();

        assert!(address.is_ipv4());
        assert_eq!(address.ip(), Ipv4Addr::LOCALHOST);
        assert_eq!(address.port(), 443);
    }

    #[test]
    fn test_resolve_remote_unspecified_ipv6() {
        let url = Url::parse("https://[::]/").unwrap();
        let address = resolve_remote(&url).unwrap();

        assert!(address.is_ipv6());
        assert_eq!(address.ip(), Ipv6Addr::LOCALHOST);
        assert_eq!(address.port(), 443);
    }
}

#[cfg(test)]
mod loopback_tests {
    use super::*;
    use crate::h3::frame::{HEADERS_FRAME_TYPE, Http3Frame};
    use crate::h3::qpack::{QpackDecoder, QpackEncoder};
    use crate::h3::stream::{
        HTTP3_CONTROL_STREAM_TYPE, QPACK_DECODER_STREAM_TYPE, QPACK_ENCODER_STREAM_TYPE,
    };
    use bytes::Buf;
    use std::io::Write;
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
        ClosesAfterAnswering,
    }

    fn serve<F: Future<Output = ()> + Send + 'static>(
        stream_window: u32,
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

        let mut server = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();

        transport.stream_receive_window(quinn::VarInt::from_u32(stream_window));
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

    async fn answer_request(
        request: http::Request<()>,
        mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ) {
        let mut received = 0;

        while let Ok(Some(chunk)) = stream.recv_data().await {
            received += chunk.remaining();
        }

        match request.uri().path() {
            "/reset" => {
                stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);

                return;
            }

            "/rejected" => {
                stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);

                return;
            }

            _ => {}
        }

        let response = http::Response::builder().status(200).body(()).unwrap();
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
                let Ok(connection) = incoming.await else {
                    return;
                };
                let closer = connection.clone();
                let Ok(mut http3) =
                    h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection))
                        .await
                else {
                    return;
                };

                while let Ok(Some(resolver)) = http3.accept().await {
                    let closer = closer.clone();

                    if departure == Departure::GoesAwayAfterAccepting {
                        let _ = http3.shutdown(1).await;
                    }

                    tokio::spawn(async move {
                        if let Ok((request, stream)) = resolver.resolve_request().await {
                            answer_request(request, stream).await;
                        }

                        if departure == Departure::ClosesAfterAnswering {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            closer.close(0u32.into(), b"done");
                        }
                    });
                }

                tokio::time::sleep(Duration::from_secs(1)).await;
            });
        }
    }

    fn serve_loopback_departing(stream_window: u32, departure: Departure) -> Loopback {
        serve(stream_window, move |endpoint| {
            serve_connections(endpoint, departure)
        })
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
        let required_insert_count = decoder
            .lock()
            .unwrap()
            .read_required_insert_count(section)
            .ok()?;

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
        let loopback = serve(stream_window, move |endpoint| {
            serve_dynamic_table_connections(endpoint, served_record)
        });

        (loopback, record)
    }

    async fn answer_before_typing_the_encoder_stream(
        connection: quinn::Connection,
        is_section_blocking: Arc<AtomicBool>,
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
        let _ = send.finish();

        tokio::time::sleep(LAZY_ENCODER_STREAM_DELAY).await;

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

    fn serve_lazy_encoder_stream_loopback() -> (Loopback, Arc<AtomicBool>) {
        let is_section_blocking = Arc::new(AtomicBool::new(false));
        let served_flag = is_section_blocking.clone();
        let loopback = serve(1 << 20, move |endpoint| async move {
            while let Some(incoming) = endpoint.accept().await {
                let served_flag = served_flag.clone();

                tokio::spawn(async move {
                    if let Ok(connection) = incoming.await {
                        answer_before_typing_the_encoder_stream(connection, served_flag).await;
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

    fn request_loopback(
        client: &mut Client,
        loopback: &Loopback,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> AnyError<Response> {
        let url = Url::parse(&format!(
            "https://127.0.0.1:{}{path}",
            loopback.address.port()
        ))
        .unwrap();
        let options: RequestOptions<String, String> = RequestOptions {
            method: if body.is_some() {
                HttpMethod::Post
            } else {
                HttpMethod::Get
            },
            headers: None,
            body,
        };

        futures::executor::block_on(client.request(&url, options))
    }

    fn build_trusting_client(loopback: &Loopback) -> Client {
        Client::new(Some(ClientProtocolOptions {
            root_certificates: Some(loopback.roots.path().to_string_lossy().into_owned()),
            ..Default::default()
        }))
        .unwrap()
    }

    fn request_probe(client: &mut Client, loopback: &Loopback, padding: Option<&str>) -> Vec<u8> {
        let url = Url::parse(&format!("https://127.0.0.1:{}/", loopback.address.port())).unwrap();
        let mut headers = vec![(PROBE_HEADER_NAME, PROBE_HEADER_VALUE)];
        headers.extend(padding.map(|padding| (PADDING_HEADER_NAME, padding)));
        let options = RequestOptions {
            method: HttpMethod::Get,
            headers: Some(headers),
            body: None,
        };

        futures::executor::block_on(client.request(&url, options))
            .unwrap()
            .body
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
        let (loopback, is_section_blocking) = serve_lazy_encoder_stream_loopback();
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
                && matches!(rejected, Some(RequestFailure::Unprocessed(_))),
            "a stream that is reset before its response arrived carries no answer, and only a reset that says the request was rejected tells that the server did not process it, so only that one may be sent again elsewhere; got {cancelled:?} and {rejected:?}"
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
        let loopback = serve_loopback_departing(1 << 20, Departure::ClosesAfterAnswering);
        let mut client = build_trusting_client(&loopback);
        let first = request_loopback(&mut client, &loopback, "/", None)
            .map(|response| response.status)
            .ok();

        std::thread::sleep(Duration::from_millis(300));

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
