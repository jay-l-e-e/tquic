// Copyright (c) 2023 The TQUIC Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! TQUIC is an implementation of the [IETF QUIC protocol](https://quicwg.org/).
//! It is a high-performance, lightweight, and cross-platform QUIC library.
//!
//! ## Features and Advantages
//!
//! * **High Performance**: TQUIC is designed for high performance and low
//!   latency.
//! * **High Throughput**: TQUIC supports various congtestion control algorithms
//!   (CUBIC, BBR, COPA), and Multipath QUIC for utilizing multiple paths within
//!   a single connection.
//! * **High Quality**: TQUIC employs extensive testing techniques, including
//!   unit testing, integration testing,
//!   interoperability testing, and protocol conformance testing.
//! * **Easy to Use**: TQUIC is easy to use, supporting flexible configuration
//!   and detailed observability. It offers APIs for Rust/C/C++.
//! * **Powered by Rust**: TQUIC is written in a memory-safe language, making it
//!   immune to Buffer Overflow vulnerability and other memory-related bugs.
//! * **Rich Features**: TQUIC supports all big features conforming with QUIC,
//!   HTTP/3 RFCs.
//!
//! The [TQUIC project website](https://tquic.net/docs/intro) offers a
//! comprehensive introduction to TQUIC.
//!
//! ## Get started
//!
//! See the [documents](https://tquic.net/docs/category/getting-started) and
//! [examples](https://github.com/tencent/tquic/tree/master/tools/) to get
//! started with TQUIC.
//!
//! ## Feature flags
//!
//! TQUIC defines several feature flags to reduce the amount of compiled code
//! and dependencies:
//!
//! * `ffi`: Build and expose the FFI API
//! * `qlog`: Enable support for qlog
//! * `h3`: Enable support for HTTP/3

mod constants;

use crate::constants::{
  ACK_DECIMATION_DELAY, ACK_DECIMATION_RECEIVED_PACKETS,
  ACK_DECIMATION_THRESHOLD, ANTI_AMPLIFICATION_FACTOR,
  CLIENT_IDLE_TIMEOUT_MARGIN, CONNECTION_WINDOW_FACTOR,
  DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_PTO_LINEAR_FACTOR,
  DEFAULT_SEND_UDP_PAYLOAD_SIZE, GOOGLE_CONNECTION_OPTIONS, INITIAL_RTT,
  KEEP_ALIVE_TIMEOUT, LENGTH_FIELD_LEN, MAX_ACK_RANGES, MAX_CID_LIMIT,
  MAX_CLOSE_REASON_LEN, MAX_CRYPTO_BUFFER_BYTES, MAX_CRYPTO_BUFFER_FRAGMENTS,
  MAX_PTO, MAX_RESET_PACKET_LEN, MAX_STREAMS_PER_TYPE, MAXIMUM_INITIAL_RTT,
  MAXIMUM_PACKETS_AFTER_NEW_MISSING, MIN_PAYLOAD_LEN, MIN_RESET_PACKET_LEN,
  MINIMUM_UNTRUSTED_INITIAL_RTT, RESET_TOKEN_LEN,
};
pub use crate::constants::{
  MAX_CID_LEN, MIN_CLIENT_INITIAL_LEN, QUIC_VERSION, QUIC_VERSION_V1,
  TIMER_GRANULARITY,
};
use std::cmp;
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time;
use std::time::Duration;

use log::debug;
use rand::RngCore;
use ring::aead;
use ring::aead::LessSafeKey;
use ring::aead::UnboundKey;
use ring::hmac;
use rustc_hash::FxHashSet;

use crate::codec::VINT_MAX;
use crate::connection::stream;
use crate::tls::TlsSession;
use crate::token::ResetToken;
use crate::trans_param::TransportParams;

fn generate_grease_version32() -> u32 {
  // Generate GREASE version where each byte is 0x?A (0x0a, 0x1a, ..., 0xfa).
  let mut bytes = [0u8; 4];
  for b in &mut bytes {
    let hi = (rand::rng().next_u32() & 0x0f) as u8;
    *b = (hi << 4) | 0x0a;
  }
  u32::from_be_bytes(bytes)
}

/// Result type for quic operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Connection Id is an identifier used to identify a QUIC connection
/// at an endpoint.
#[repr(C)]
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct ConnectionId {
  /// length of cid
  len: u8,
  /// octets of cid
  data: [u8; MAX_CID_LEN],
}

impl ConnectionId {
  pub fn try_new(bytes: &[u8]) -> Result<Self> {
    if bytes.len() > MAX_CID_LEN {
      return Err(Error::InvalidPacket);
    }
    Ok(Self::new(bytes))
  }
  /// Construct cid from byte slice
  pub fn new(bytes: &[u8]) -> Self {
    let len = bytes.len();
    assert!(len <= MAX_CID_LEN, "connection ID exceeds 20 bytes");
    let mut cid = Self {
      len: len as u8,
      data: [0; MAX_CID_LEN],
    };
    cid.data[..len].copy_from_slice(bytes);
    cid
  }

  /// Construct a random cid.
  pub fn random() -> Self {
    Self {
      len: MAX_CID_LEN as u8,
      data: rand::random::<[u8; MAX_CID_LEN]>(),
    }
  }
}

impl std::ops::Deref for ConnectionId {
  type Target = [u8];
  fn deref(&self) -> &[u8] {
    &self.data[0..self.len as usize]
  }
}

impl fmt::Debug for ConnectionId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    for b in self.iter() {
      write!(f, "{b:02x}")?;
    }
    Ok(())
  }
}

impl fmt::Display for ConnectionId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    fmt::Debug::fmt(self, f)
  }
}

/// Generate QUIC connection ID
pub trait ConnectionIdGenerator {
  /// Generate a new CID
  fn generate(&mut self) -> ConnectionId;

  /// Return the length of a CID
  fn cid_len(&self) -> usize;

  /// Generate a new CID and associated reset token.
  fn generate_cid_and_token(
    &mut self,
    reset_token_key: &hmac::Key,
  ) -> (ConnectionId, u128) {
    let scid = self.generate();
    let reset_token = ResetToken::generate(reset_token_key, &scid);
    (scid, reset_token.to_u128())
  }
}

/// Generates purely random connection IDs of a certain length
#[derive(Debug, Clone, Copy)]
pub struct RandomConnectionIdGenerator {
  cid_len: usize,
}

impl RandomConnectionIdGenerator {
  pub fn new(cid_len: usize) -> Self {
    Self {
      cid_len: cmp::min(cid_len, MAX_CID_LEN),
    }
  }
}

impl ConnectionIdGenerator for RandomConnectionIdGenerator {
  fn generate(&mut self) -> ConnectionId {
    let mut bytes = [0; MAX_CID_LEN];
    rand::rng().fill_bytes(&mut bytes[..self.cid_len]);
    ConnectionId::new(&bytes[..self.cid_len])
  }

  fn cid_len(&self) -> usize {
    self.cid_len
  }
}

/// Meta information about a packet.
#[derive(Clone, Copy, Debug)]
pub struct PacketInfo {
  /// The source address of the packet
  pub src: SocketAddr,

  /// The destination address of the packet
  pub dst: SocketAddr,

  /// The time when the packet arrived or the time to send the packet
  pub time: time::Instant,

  pub ecn_codepoint: EcnCodepoint,
}

impl PacketInfo {
  pub fn new(src: SocketAddr, dst: SocketAddr, time: time::Instant) -> Self {
    Self {
      src,
      dst,
      time,
      ecn_codepoint: EcnCodepoint::NotEct,
    }
  }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EcnCodepoint {
  #[default]
  NotEct,
  Ect1,
  Ect0,
  Ce,
}

impl From<u8> for EcnCodepoint {
  fn from(traffic_class: u8) -> Self {
    match traffic_class & 0b11 {
      0b01 => EcnCodepoint::Ect1,
      0b10 => EcnCodepoint::Ect0,
      0b11 => EcnCodepoint::Ce,
      _ => EcnCodepoint::NotEct,
    }
  }
}

/// Address tuple.
#[derive(Hash, Eq, PartialEq, Debug, Copy, Clone)]
pub struct FourTuple {
  /// The local address
  pub local: SocketAddr,

  /// The remote address
  pub remote: SocketAddr,
}

/// An iterator over FourTuple.
#[derive(Default)]
pub struct FourTupleIter {
  pub(crate) addrs: Vec<FourTuple>,
}

impl Iterator for FourTupleIter {
  type Item = FourTuple;

  #[inline]
  fn next(&mut self) -> Option<Self::Item> {
    self.addrs.pop()
  }
}

impl ExactSizeIterator for FourTupleIter {
  #[inline]
  fn len(&self) -> usize {
    self.addrs.len()
  }
}

/// Check whether the protocol version is supported.
fn check_version_supported(version: u32) -> bool {
  matches!(version, QUIC_VERSION_V1)
}

/// Configurations about QUIC endpoint.
#[derive(Clone)]
pub struct Config {
  /// QUIC transport configuration.
  local_transport_params: TransportParams,

  /// Handshake timeout in microseconds.
  max_handshake_timeout: time::Duration,

  max_idle_timeout_before_handshake: time::Duration,

  /// Maximum number of concurrent connections.
  max_concurrent_conns: u32,

  /// Maximum size of the receiver connection flow control window.
  max_connection_window: u64,

  /// Maximum size of the receiver stream flow control window.
  max_stream_window: u64,

  /// Uses Retry packets to reduce load on servers by forcing the client to
  /// prove ownership of its address
  retry: bool,

  /// Enable stateless reset or not.
  stateless_reset: bool,

  /// Duration after a retry token was issued for which it's considered valid.
  address_token_lifetime: Duration,

  /// Key for address token generation.
  address_token_key: Vec<LessSafeKey>,

  /// Key for stateless reset token generation.
  reset_token_key: hmac::Key,

  /// Length of source cid.
  cid_len: usize,

  /// Omit SCID in client Initial packet headers.
  /// Applicable to Client only.
  omit_client_initial_scid: bool,

  /// Anti-amplification factor.
  /// Total bytes the server can send before the client's address is verified.
  /// The anti-amplification factor.
  anti_amplification_factor: usize,

  /// Maximum numbers of packets sent in a batch.
  send_batch_size: usize,

  /// Buffer size for early incoming zero rtt packets, in packets.
  zerortt_buffer_size: usize,

  /// The maximum number of undecryptable packets that can be stored by one connection, in packets.
  max_undecryptable_packets: usize,

  /// Configurations about loss recovery, congestion control, and pmtu discovery.
  recovery: RecoveryConfig,

  /// Multipath transport configurations.
  multipath: MultipathConfig,

  /// Find TLS config according to server name.
  tls_config_selector: Option<Arc<dyn tls::TlsConfigSelector>>,
}

fn recovery_duration(millis: u64) -> Duration {
  Duration::from_millis(millis.min(u64::from(u32::MAX))).max(TIMER_GRANULARITY)
}

impl Config {
  /// Create default configuration.
  ///
  /// The configuration may be customized by calling related set methods.
  ///
  /// ## Examples:
  ///
  /// ```
  /// let mut conf = tquic_mimic_chromium_client::Config::new()?;
  /// conf.set_max_idle_timeout(30000);
  /// let alpn =  vec![b"h3".to_vec()];
  /// let mut tls_config = tquic_mimic_chromium_client::TlsConfig::new_client_config(alpn, true)?;
  /// conf.set_tls_config(tls_config);
  /// # Ok::<(), tquic_mimic_chromium_client::error::Error>(())
  /// ```
  pub fn new() -> Result<Self> {
    let grease_ver = generate_grease_version32();
    let local_transport_params = TransportParams {
      // Defaults aligned with requested parameters
      max_idle_timeout: 30000,
      max_udp_payload_size: 1472,
      initial_max_data: 15728640,
      initial_max_stream_data_bidi_local: 6291456,
      initial_max_stream_data_bidi_remote: 6291456,
      initial_max_stream_data_uni: 6291456,
      initial_max_streams_bidi: 100,
      initial_max_streams_uni: 103,
      max_datagram_frame_size: 65536,
      // Version information and Google QUIC parameters
      version_information: Some(crate::trans_param::VersionInformation {
        chosen_version: QUIC_VERSION_V1,
        other_versions: vec![grease_ver, QUIC_VERSION_V1],
      }),
      // If not explicitly set by user, this is not sent.
      google_initial_rtt: None,
      google_connection_options: Some(GOOGLE_CONNECTION_OPTIONS.to_vec()),
      ..TransportParams::default()
    };

    let reset_token_key =
      hmac::Key::new(hmac::HMAC_SHA256, &rand::random::<[u8; 32]>());

    Ok(Self {
      local_transport_params,
      max_handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
      max_idle_timeout_before_handshake: time::Duration::ZERO,
      max_concurrent_conns: 1000000,
      max_connection_window: stream::MAX_CONNECTION_WINDOW,
      max_stream_window: stream::MAX_STREAM_WINDOW,
      retry: false,
      stateless_reset: true,
      address_token_lifetime: Duration::from_secs(86400),
      address_token_key: Self::rand_address_token_key()?,
      reset_token_key,
      cid_len: 8,
      omit_client_initial_scid: true,
      anti_amplification_factor: ANTI_AMPLIFICATION_FACTOR,
      send_batch_size: 64,
      zerortt_buffer_size: 1000,
      max_undecryptable_packets: 10,
      recovery: RecoveryConfig::default(),
      multipath: MultipathConfig::default(),
      tls_config_selector: None,
    })
  }

  /// Set the `max_idle_timeout` transport parameter in milliseconds.
  /// Idle timeout defaults to 30000 milliseconds.
  pub fn set_max_idle_timeout(&mut self, v: u64) {
    self.local_transport_params.max_idle_timeout = cmp::min(v, VINT_MAX);
  }

  /// Set handshake timeout in milliseconds. Zero turns the timeout off.
  pub fn set_max_handshake_timeout(&mut self, v: u64) {
    self.max_handshake_timeout = time::Duration::from_millis(v);
  }

  pub fn set_max_idle_timeout_before_handshake(&mut self, v: u64) {
    self.max_idle_timeout_before_handshake = time::Duration::from_millis(v);
  }

  /// Set the `max_udp_payload_size` transport parameter in bytes. It limits
  /// the size of UDP payloads that the endpoint is willing to receive. The
  /// default value is `1472`.
  pub fn set_recv_udp_payload_size(&mut self, v: u16) {
    self.local_transport_params.max_udp_payload_size =
      u64::from(v.clamp(1200, 65527));
  }

  /// Set the `max_datagram_frame_size` transport parameter (QUIC DATAGRAM/RFC 9221).
  /// A value of 0 disables DATAGRAM.
  pub fn set_max_datagram_frame_size(&mut self, v: u64) {
    self.local_transport_params.max_datagram_frame_size = cmp::min(v, VINT_MAX);
  }

  /// Set the `version_information` transport parameter (draft-ietf-quic-version-negotiation).
  pub fn set_version_information(
    &mut self,
    chosen_version: u32,
    other_versions: Vec<u32>,
  ) {
    self.local_transport_params.version_information =
      Some(crate::trans_param::VersionInformation {
        chosen_version,
        other_versions,
      });
  }

  /// Set the Google QUIC version transport parameter (0x4752).
  pub fn set_google_quic_version(&mut self, v: u32) {
    self.local_transport_params.google_quic_version = Some(v);
  }

  /// Set the Google Initial RTT transport parameter in microseconds (0x3127).
  pub fn set_google_initial_rtt_us(&mut self, v: u32) {
    self.local_transport_params.google_initial_rtt = Some(v);
  }

  /// Clear google_initial_rtt so it is not sent.
  pub fn clear_google_initial_rtt(&mut self) {
    self.local_transport_params.google_initial_rtt = None;
  }

  pub fn set_initial_rtt_estimate(&mut self, smoothed_rtt: Duration) {
    let microseconds =
      u32::try_from(smoothed_rtt.as_micros()).unwrap_or(u32::MAX);
    self.local_transport_params.google_initial_rtt = Some(microseconds);
    self.recovery.initial_rtt =
      smoothed_rtt.clamp(MINIMUM_UNTRUSTED_INITIAL_RTT, MAXIMUM_INITIAL_RTT);
  }

  /// Enable the Datagram Packetization Layer Path MTU Discovery
  /// default value is false.
  pub fn enable_dplpmtud(&mut self, v: bool) {
    self.recovery.enable_dplpmtud = v;
  }

  /// Set the maximum outgoing UDP payload size in bytes.
  /// It corresponds to the maximum datagram size that DPLPMTUD tries to discovery.
  /// The default value is `1250` bytes.
  pub fn set_send_udp_payload_size(&mut self, v: usize) {
    self.recovery.max_datagram_size = v.clamp(1200, 65527);
    self.recovery.has_datagram_limit = true;
  }

  /// Set the `initial_max_data` transport parameter. It means the initial
  /// value for the maximum amount of data that can be sent on the connection.
  /// The value is capped by the setting `max_connection_window`.
  /// The default value is `15728640`.
  pub fn set_initial_max_data(&mut self, v: u64) {
    self.local_transport_params.initial_max_data =
      cmp::min(v, self.max_connection_window);
  }

  /// Set the `initial_max_stream_data_bidi_local` transport parameter.
  /// The value is capped by the setting `max_stream_window`.
  /// The default value is `6291456`.
  pub fn set_initial_max_stream_data_bidi_local(&mut self, v: u64) {
    self
      .local_transport_params
      .initial_max_stream_data_bidi_local = cmp::min(v, self.max_stream_window);
  }

  /// Set the `initial_max_stream_data_bidi_remote` transport parameter.
  /// The value is capped by the setting `max_stream_window`.
  /// The default value is `6291456`.
  pub fn set_initial_max_stream_data_bidi_remote(&mut self, v: u64) {
    self
      .local_transport_params
      .initial_max_stream_data_bidi_remote =
      cmp::min(v, self.max_stream_window);
  }

  /// Set the `initial_max_stream_data_uni` transport parameter.
  /// The value is capped by the setting `max_stream_window`.
  /// The default value is `6291456`.
  pub fn set_initial_max_stream_data_uni(&mut self, v: u64) {
    self.local_transport_params.initial_max_stream_data_uni =
      cmp::min(v, self.max_stream_window);
  }

  /// Set the `initial_max_streams_bidi` transport parameter.
  /// The default value is `100`.
  pub fn set_initial_max_streams_bidi(&mut self, v: u64) {
    self.local_transport_params.initial_max_streams_bidi =
      v.min(MAX_STREAMS_PER_TYPE);
  }

  /// Set the `initial_max_streams_uni` transport parameter.
  /// The default value is `103`.
  pub fn set_initial_max_streams_uni(&mut self, v: u64) {
    self.local_transport_params.initial_max_streams_uni =
      v.min(MAX_STREAMS_PER_TYPE);
  }

  /// Set the `ack_delay_exponent` transport parameter.
  /// The default value is `3`.
  pub fn set_ack_delay_exponent(&mut self, v: u64) {
    self.local_transport_params.ack_delay_exponent = v.min(20);
  }

  /// Set the `max_ack_delay` transport parameter.
  /// The default value is `25`.
  pub fn set_max_ack_delay(&mut self, v: u64) {
    self.local_transport_params.max_ack_delay = v.min((1 << 14) - 1);
  }

  /// Set the maximum number of ack-eliciting packets the endpoint receives before
  /// sending an acknowledgment.
  /// The default value is `2`.
  pub fn set_ack_eliciting_threshold(&mut self, v: u64) {
    self.recovery.configured_ack_limit = Some(v.max(1));
    self.recovery.ack_eliciting_threshold = v.max(1);
  }

  /// Set congestion control algorithm that the connection would use.
  /// The default value is Bbr.
  pub fn set_congestion_control_algorithm(
    &mut self,
    cca: CongestionControlAlgorithm,
  ) {
    self.recovery.congestion_control_algorithm = cca;
  }

  /// Set the initial congestion window in packets.
  /// The default value is 10.
  pub fn set_initial_congestion_window(&mut self, packets: u64) {
    self.recovery.initial_congestion_window =
      packets.clamp(1, u64::from(u32::MAX));
  }

  /// Set the minimal congestion window in packets.
  /// The default value is 2.
  pub fn set_min_congestion_window(&mut self, packets: u64) {
    self.recovery.min_congestion_window = packets.clamp(1, u64::from(u32::MAX))
  }

  /// Set the threshold for slow start in packets.
  /// The default value is the maximum value of u64.
  pub fn set_slow_start_thresh(&mut self, packets: u64) {
    self.recovery.slow_start_thresh = packets
  }

  /// Set the minimum duration for BBR ProbeRTT state in milliseconds.
  /// The default value is 200 milliseconds.
  pub fn set_bbr_probe_rtt_duration(&mut self, millis: u64) {
    self.recovery.bbr_probe_rtt_duration = recovery_duration(millis);
  }

  /// Enable using a cwnd based on bdp during ProbeRTT state.
  /// The default value is false.
  pub fn enable_bbr_probe_rtt_based_on_bdp(&mut self, v: bool) {
    self.recovery.bbr_probe_rtt_based_on_bdp = v;
  }

  /// Set the cwnd gain for BBR ProbeRTT state.
  /// This option is meaningful only when `bbr_probe_rtt_based_on_bdp` option
  /// is set to true.
  /// The default value is 0.75
  pub fn set_bbr_probe_rtt_cwnd_gain(&mut self, value: f64) {
    if (f64::EPSILON..=f64::from(u32::MAX)).contains(&value) {
      self.recovery.bbr_probe_rtt_cwnd_gain = value;
    }
  }

  /// Set the length of the BBR RTProp min filter window in milliseconds.
  /// The default value is 10000 milliseconds.
  pub fn set_bbr_rtprop_filter_len(&mut self, millis: u64) {
    self.recovery.bbr_rtprop_filter_len = recovery_duration(millis);
  }

  /// Set the cwnd gain for BBR ProbeBW state.
  /// The default value is 2.0
  pub fn set_bbr_probe_bw_cwnd_gain(&mut self, value: f64) {
    if (f64::EPSILON..=f64::from(u32::MAX)).contains(&value) {
      self.recovery.bbr_probe_bw_cwnd_gain = value;
    }
  }

  /// Set the delta in copa slow start state.
  pub fn set_copa_slow_start_delta(&mut self, value: f64) {
    if (f64::EPSILON..=f64::from(u32::MAX)).contains(&value) {
      self.recovery.copa_slow_start_delta = value;
    }
  }

  /// Set the delta in coap steady state.
  pub fn set_copa_steady_delta(&mut self, value: f64) {
    if (f64::EPSILON..=f64::from(u32::MAX)).contains(&value) {
      self.recovery.copa_steady_delta = value;
    }
  }

  /// Enable Using the rtt standing instead of the latest rtt to calculate queueing delay.
  pub fn enable_copa_use_standing_rtt(&mut self, v: bool) {
    self.recovery.copa_use_standing_rtt = v;
  }

  /// Set the initial RTT in milliseconds. The default value is 333ms.
  ///
  /// The configuration should be changed with caution. Setting a value less than the default
  /// will cause retransmission of handshake packets to be more aggressive.
  pub fn set_initial_rtt(&mut self, millis: u64) {
    self.recovery.initial_rtt = recovery_duration(millis);
  }

  /// Enable pacing to smooth the flow of packets sent onto the network.
  /// The default value is true.
  pub fn enable_pacing(&mut self, v: bool) {
    self.recovery.enable_pacing = v;
  }

  /// Set clock granularity used by the pacer.
  /// The default value is 1 milliseconds.
  pub fn set_pacing_granularity(&mut self, millis: u64) {
    self.recovery.pacing_granularity = recovery_duration(millis);
  }

  /// Set the linear factor for calculating the probe timeout.
  /// The endpoint do not backoff the first `v` consecutive probe timeouts.
  /// The default value is `0`.
  /// The configuration should be changed with caution. Setting a value greater than the default
  /// will cause retransmission to be more aggressive.
  pub fn set_pto_linear_factor(&mut self, v: u64) {
    self.recovery.pto_linear_factor = v;
  }

  /// Set the upper limit of probe timeout in milliseconds.
  /// A Probe Timeout (PTO) triggers the sending of one or two probe datagrams and enables a
  /// connection to recover from loss of tail packets or acknowledgments.
  /// See RFC 9002 Section 6.2.
  pub fn set_max_pto(&mut self, millis: u64) {
    self.recovery.max_pto = recovery_duration(millis);
  }

  /// Set the `active_connection_id_limit` transport parameter.
  /// The default value is `2`. Lower values will be ignored.
  pub fn set_active_connection_id_limit(&mut self, v: u64) {
    if v >= 2 {
      self.local_transport_params.active_conn_id_limit = v.min(MAX_CID_LIMIT);
    }
  }

  /// Set the `enable_multipath` transport parameter.
  /// The default value is false. (Experimental)
  pub fn enable_multipath(&mut self, v: bool) {
    self.local_transport_params.enable_multipath = v;
  }

  /// Set the multipath scheduling algorithm
  /// The default value is MultipathAlgorithm::MinRtt
  pub fn set_multipath_algorithm(&mut self, v: MultipathAlgorithm) {
    self.multipath.multipath_algorithm = v;
  }

  /// Set the maximum size of the connection flow control window.
  /// The default value is MAX_CONNECTION_WINDOW (15 MB).
  pub fn set_max_connection_window(&mut self, v: u64) {
    self.max_connection_window = cmp::min(v, VINT_MAX);
    self.set_initial_max_data(self.local_transport_params.initial_max_data);
    self.set_max_stream_window(self.max_stream_window);
  }

  /// Set the maximum size of the stream flow control window.
  /// The value should not be greater than the setting `max_connection_window`.
  /// The default value is MAX_STREAM_WINDOW (6 MB).
  pub fn set_max_stream_window(&mut self, v: u64) {
    self.max_stream_window = v.min(self.max_connection_window);
    self.set_initial_max_stream_data_uni(
      self.local_transport_params.initial_max_stream_data_uni,
    );
    self.set_initial_max_stream_data_bidi_local(
      self
        .local_transport_params
        .initial_max_stream_data_bidi_local,
    );
    self.set_initial_max_stream_data_bidi_remote(
      self
        .local_transport_params
        .initial_max_stream_data_bidi_remote,
    );
  }

  /// Set the maximum number of concurrent connections.
  /// The default value is `1000000`
  pub fn set_max_concurrent_conns(&mut self, v: u32) {
    self.max_concurrent_conns = v;
  }

  /// Set the key for reset token generation.
  /// Applicable to Server only.
  pub fn set_reset_token_key(&mut self, v: [u8; 64]) {
    // HMAC-SHA256 use a 512-bit block length
    self.reset_token_key = hmac::Key::new(hmac::HMAC_SHA256, &v);
  }

  /// Set the lifetime of address token.
  /// Applicable to Server only.
  pub fn set_address_token_lifetime(&mut self, seconds: u64) {
    self.address_token_lifetime = Duration::from_secs(seconds);
  }

  /// Set the key for address token generation.
  /// Applicable to Server only.
  pub fn set_address_token_key(&mut self, keys: Vec<[u8; 16]>) -> Result<()> {
    if keys.is_empty() {
      return Err(Error::InvalidConfig("address token key empty".into()));
    }

    let mut address_token_key = vec![];
    for key in keys {
      // AES-128 uses a 128-bit key length
      let key = UnboundKey::new(&aead::AES_128_GCM, &key)
        .map_err(|_| Error::CryptoFail)?;
      let key = LessSafeKey::new(key);
      address_token_key.push(key);
    }
    self.address_token_key = address_token_key;

    Ok(())
  }

  /// Set whether stateless retry is allowed. Default is not allowed.
  /// Applicable to Server only.
  pub fn enable_retry(&mut self, enable_retry: bool) {
    self.retry = enable_retry;
  }

  /// Set whether stateless reset is allowed.
  /// Applicable to Endpoint only.
  pub fn enable_stateless_reset(&mut self, enable_stateless_reset: bool) {
    self.stateless_reset = enable_stateless_reset;
  }

  /// Set the length of source cid.
  /// Applicable to Endpoint only.
  pub fn set_cid_len(&mut self, v: usize) {
    self.cid_len = cmp::min(v, MAX_CID_LEN);
  }

  /// Omit SCID in client Initial headers (DCID still present).
  /// Applicable to Client only.
  pub fn set_omit_client_initial_scid(&mut self, v: bool) {
    self.omit_client_initial_scid = v;
  }

  /// Return whether client should omit SCID in Initial.
  pub fn omit_client_initial_scid(&self) -> bool {
    self.omit_client_initial_scid
  }

  /// Set the anti-amplification factor.
  ///
  /// The server limits the data sent to an unvalidated address to
  /// `anti_amplification_factor` times the received data.
  pub fn set_anti_amplification_factor(&mut self, v: usize) {
    self.anti_amplification_factor = cmp::max(v, ANTI_AMPLIFICATION_FACTOR);
  }

  /// Set the batch size for sending packets.
  /// Applicable to Endpoint only.
  pub fn set_send_batch_size(&mut self, v: usize) {
    self.send_batch_size = cmp::max(v, 1);
  }

  /// Set the buffer size for disordered zerortt packets on the server.
  /// The default value is `1000`. A value of 0 will be treated as default value.
  /// Applicable to Server only.
  pub fn set_zerortt_buffer_size(&mut self, v: usize) {
    if v > 0 {
      self.zerortt_buffer_size = v;
    } else {
      self.zerortt_buffer_size = 1000;
    }
  }

  /// Set the maximum number of undecryptable packets that can be stored by one connection.
  /// The default value is `10`. A value of 0 will be treated as default value.
  pub fn set_max_undecryptable_packets(&mut self, v: usize) {
    if v > 0 {
      self.max_undecryptable_packets = v;
    } else {
      self.max_undecryptable_packets = 10;
    }
  }

  /// Enable or disable encryption on 1-RTT packets. (Experimental)
  /// The default value is true.
  /// WARN: The The disable_1rtt_encryption extension is not meant to be used
  /// for any practical application protocol on the open internet.
  pub fn enable_encryption(&mut self, v: bool) {
    self.local_transport_params.disable_encryption = !v;
  }

  /// Set TLS config.
  pub fn set_tls_config(&mut self, tls_config: tls::TlsConfig) {
    self.set_tls_config_selector(Arc::new(tls::DefaultTlsConfigSelector {
      tls_config: Arc::new(tls_config),
    }));
  }

  /// Set TLS config selector. Used for selecting TLS config according to SNI.
  pub fn set_tls_config_selector(
    &mut self,
    tls_config_selector: Arc<dyn tls::TlsConfigSelector>,
  ) {
    self.tls_config_selector = Some(tls_config_selector);
  }

  /// Generate random address token key.
  fn rand_address_token_key() -> Result<Vec<LessSafeKey>> {
    let mut key = [0_u8; 16];
    rand::rng().fill_bytes(&mut key);
    Ok(vec![LessSafeKey::new(
      UnboundKey::new(&aead::AES_128_GCM, &key)
        .map_err(|_| Error::CryptoFail)?,
    )])
  }

  /// Create new tls session.
  fn new_tls_session(&self, server_name: Option<&str>) -> Result<TlsSession> {
    if self.tls_config_selector.is_none() {
      debug!("tls config selector is not set");
      return Err(Error::TlsFail("tls config selector is not set".into()));
    }
    match self.tls_config_selector.as_ref().unwrap().get_default() {
      Some(tls_config) => {
        debug!("new tls session");
        tls_config.new_session(server_name)
      }
      None => Err(Error::TlsFail("get tls config failed".into())),
    }
  }
}

/// Configurations about loss recovery, congestion control, and pmtu discovery.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct RecoveryConfig {
  /// Enable Datagram Packetization Layer Path MTU Discovery.
  pub enable_dplpmtud: bool,

  /// The maximum size of outgoing UDP payloads.
  pub max_datagram_size: usize,
  has_datagram_limit: bool,

  /// The maximum amount of time the endpoint intends to delay acknowledgments
  /// for packets in the Application Data packet number space.
  max_ack_delay: Duration,

  /// The maximum number of ack-eliciting packets the endpoint receives before
  /// sending an acknowledgment.
  ack_eliciting_threshold: u64,
  configured_ack_limit: Option<u64>,

  /// The congestion control algorithm used for a path.
  pub congestion_control_algorithm: CongestionControlAlgorithm,

  /// The minimal congestion window in packets.
  /// The RECOMMENDED value is 2 * max_datagram_size.
  /// See RFC 9002 Section 7.2
  pub min_congestion_window: u64,

  /// The initial congestion window in packets.
  /// Endpoints SHOULD use an initial congestion window of ten times the
  /// maximum datagram size (max_datagram_size), while limiting the window to
  /// the larger of 14,720 bytes or twice the maximum datagram size.
  /// See RFC 9002 Section 7.2
  pub initial_congestion_window: u64,

  /// The threshold for slow start in packets.
  pub slow_start_thresh: u64,

  /// The minimum duration for BBR ProbeRTT state
  pub bbr_probe_rtt_duration: Duration,

  /// Enable using a cwnd based on bdp during ProbeRTT state.
  pub bbr_probe_rtt_based_on_bdp: bool,

  /// The cwnd gain for BBR ProbeRTT state
  pub bbr_probe_rtt_cwnd_gain: f64,

  /// The length of the RTProp min filter window
  pub bbr_rtprop_filter_len: Duration,

  /// The cwnd gain for ProbeBW state
  pub bbr_probe_bw_cwnd_gain: f64,

  /// Delta in copa slow start state.
  pub copa_slow_start_delta: f64,

  /// Delta in coap steady state.
  pub copa_steady_delta: f64,

  /// Use rtt standing instead of latest rtt to calculate queueing delay
  pub copa_use_standing_rtt: bool,

  /// The initial rtt, used before real rtt is estimated.
  pub initial_rtt: Duration,

  /// Enable pacing to smooth the flow of packets sent onto the network.
  pub enable_pacing: bool,

  /// Clock granularity used by the pacer.
  pub pacing_granularity: Duration,

  /// Linear factor for calculating the probe timeout.
  pub pto_linear_factor: u64,

  /// Upper limit of probe timeout.
  pub max_pto: Duration,
}

impl Default for RecoveryConfig {
  fn default() -> RecoveryConfig {
    RecoveryConfig {
      enable_dplpmtud: false,
      has_datagram_limit: false,
      max_datagram_size: DEFAULT_SEND_UDP_PAYLOAD_SIZE, // The upper limit is determined by DPLPMTUD
      max_ack_delay: time::Duration::from_millis(0),
      ack_eliciting_threshold: 2,
      configured_ack_limit: None,
      congestion_control_algorithm: CongestionControlAlgorithm::Bbr,
      min_congestion_window: 2_u64,
      initial_congestion_window: 10_u64,
      slow_start_thresh: u64::MAX,
      bbr_probe_rtt_duration: Duration::from_millis(200),
      bbr_probe_rtt_based_on_bdp: false,
      bbr_probe_rtt_cwnd_gain: 0.75,
      bbr_rtprop_filter_len: Duration::from_secs(10),
      bbr_probe_bw_cwnd_gain: 2.0,
      copa_slow_start_delta: congestion_control::COPA_DELTA,
      copa_steady_delta: congestion_control::COPA_DELTA,
      copa_use_standing_rtt: true,
      initial_rtt: INITIAL_RTT,
      enable_pacing: true,
      pacing_granularity: time::Duration::from_millis(1),
      pto_linear_factor: DEFAULT_PTO_LINEAR_FACTOR,
      max_pto: MAX_PTO,
    }
  }
}

/// Configurations about multipath transport.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct MultipathConfig {
  /// Multipath scheduling algorithm.
  multipath_algorithm: MultipathAlgorithm,
}

impl Default for MultipathConfig {
  fn default() -> MultipathConfig {
    MultipathConfig {
      multipath_algorithm: MultipathAlgorithm::MinRtt,
    }
  }
}

/// Events sent from a Connection to an Endpoint.
enum Event {
  /// The connection handshake is complete.
  ConnectionEstablished,
  EarlyDataReady,

  /// The client connection has received a NEW_TOKEN frame.
  NewToken(Vec<u8>),
  Datagram(bytes::Bytes),

  /// The connection need to advertise new scids via NEW_CONNECTION_ID frame.
  ScidToAdvertise(u8),

  /// The connection has received a RETIRE_CONNECTION_ID frame.
  ScidRetired(ConnectionId),

  /// The connection has received a dcid via NEW_CONNECTION_ID frame.
  DcidAdvertised(ResetToken),

  /// The connection has send a RETIRE_CONNECTION_ID frame.
  DcidRetired(ResetToken),

  /// The client connection has received a stateless reset token from transport
  /// parameters extension.
  ResetTokenAdvertised(ResetToken),

  /// The stream is created.
  StreamCreated(u64),

  /// The stream is closed.
  StreamClosed(u64),
}

#[derive(Default)]
struct EventQueue {
  events: Option<VecDeque<Event>>,
  payload_count: usize,
  payload_bytes: usize,
}

impl Event {
  fn payload_size(&self) -> Option<usize> {
    match self {
      Self::Datagram(payload) => Some(payload.len()),
      Self::NewToken(token) => Some(token.len()),
      _ => None,
    }
  }
}

impl EventQueue {
  /// Enable the event queue.
  fn enable(&mut self) {
    self.events = Some(VecDeque::new());
    self.payload_count = 0;
    self.payload_bytes = 0;
  }

  /// Add an endpoint-faceing event.
  fn add(&mut self, e: Event) -> bool {
    if let Some(events) = &mut self.events {
      if let Some(size) = e.payload_size() {
        if self.payload_count >= constants::MAX_QUEUED_PAYLOADS
          || size > constants::MAX_QUEUED_PAYLOAD_BYTES - self.payload_bytes
        {
          return false;
        }
        self.payload_count += 1;
        self.payload_bytes += size;
      }
      events.push_back(e);
      return true;
    }
    false
  }

  /// Return an endpoint-facing event.
  fn poll(&mut self) -> Option<Event> {
    let event = self.events.as_mut()?.pop_front()?;
    if let Some(size) = event.payload_size() {
      self.payload_count -= 1;
      self.payload_bytes -= size;
    }
    Some(event)
  }

  /// Check whether the event queue is empty.
  fn is_empty(&self) -> bool {
    if let Some(events) = &self.events {
      return events.is_empty();
    }
    true
  }
}

#[derive(Debug)]
struct QueueLinks {
  previous: u64,
  next: u64,
}

#[derive(Debug, Default)]
struct RoundRobin {
  next: Option<u64>,
  links: rustc_hash::FxHashMap<u64, QueueLinks>,
}

impl RoundRobin {
  fn push(&mut self, id: u64) {
    if self.links.contains_key(&id) {
      return;
    }
    let next = *self.next.get_or_insert(id);
    let previous = self.links.get(&next).map_or(id, |head| head.previous);
    self.links.insert(id, QueueLinks { previous, next });
    self.links.get_mut(&previous).unwrap().next = id;
    self.links.get_mut(&next).unwrap().previous = id;
  }

  fn advance(&mut self) -> Option<u64> {
    let id = self.next?;
    self.next = Some(self.links[&id].next);
    Some(id)
  }

  fn check_remove(&mut self, id: u64) -> bool {
    let Some(QueueLinks { previous, next }) = self.links.remove(&id) else {
      return false;
    };
    if next == id {
      self.next = None;
    } else {
      self.links.get_mut(&previous).unwrap().next = next;
      self.links.get_mut(&next).unwrap().previous = previous;
      if self.next == Some(id) {
        self.next = Some(next);
      }
    }
    true
  }
}

struct ConnectionQueues {
  /// Connections with timer or other events to process.
  tickable: FxHashSet<u64>,

  /// Connections with packets to be send.
  sendable: RoundRobin,
  released_paths: FxHashSet<(u64, FourTuple)>,
  retried_connections: FxHashSet<u64>,
  rejected_early_data: FxHashSet<u64>,
}

impl ConnectionQueues {
  fn new() -> Self {
    Self {
      tickable: FxHashSet::default(),
      sendable: RoundRobin::default(),
      released_paths: FxHashSet::default(),
      retried_connections: FxHashSet::default(),
      rejected_early_data: FxHashSet::default(),
    }
  }

  fn is_empty(&self) -> bool {
    self.tickable.is_empty() && self.sendable.next.is_none()
  }

  fn tickable_next(&self) -> Option<u64> {
    self.tickable.iter().next().copied()
  }

  fn sendable_next(&self) -> Option<u64> {
    self.sendable.next
  }
}

/// The TransportHandler lists the callbacks used by the endpoint to
/// communicate with the user application code.
pub trait TransportHandler {
  /// Called when a new connection has been created. This callback is called
  /// as soon as connection object is created inside the endpoint, but
  /// before the handshake is done. The connection has progressed enough to
  /// send early data if possible.
  fn on_conn_created(&mut self, conn: &mut Connection);

  fn on_conn_early_data_ready(&mut self, _conn: &mut Connection) {}

  /// Called when the handshake is completed.
  fn on_conn_established(&mut self, conn: &mut Connection);

  /// Called when the connection is closed. The connection is no longer
  /// accessible after this callback returns. It is a good time to clean up
  /// the connection context.
  fn on_conn_closed(&mut self, conn: &mut Connection);

  /// Called when the stream is created.
  fn on_stream_created(&mut self, conn: &mut Connection, stream_id: u64);

  /// Called when the stream is readable. This callback is called when either
  /// there are bytes to be read or an error is ready to be collected.
  fn on_stream_readable(&mut self, conn: &mut Connection, stream_id: u64);

  /// Called when the stream is writable.
  fn on_stream_writable(&mut self, conn: &mut Connection, stream_id: u64);

  /// Called when the stream is closed. The stream is no longer accessible
  /// after this callback returns. It is a good time to clean up the stream
  /// context.
  fn on_stream_closed(&mut self, conn: &mut Connection, stream_id: u64);

  /// Called when client receives a token in NEW_TOKEN frame.
  fn on_new_token(&mut self, conn: &mut Connection, token: Vec<u8>);
  fn on_datagram(
    &mut self,
    _connection: &mut Connection,
    _payload: bytes::Bytes,
  ) {
  }
}

/// The PacketSendHandler lists the callbacks used by the endpoint to
/// send packet out.
pub trait PacketSendHandler {
  /// Called when the connection is sending packets out.
  ///
  /// On success, `on_packets_send()` returns the number of messages sent. If
  /// this is less than `pkts.len()`, the connection will retry with a further
  /// `on_packets_send()` call to send the remaining messages.
  fn on_packets_send(&self, pkts: &[(Vec<u8>, PacketInfo)]) -> Result<usize>;
}

/// The stream's side to shutdown.
#[repr(C)]
#[derive(PartialEq, Eq)]
pub enum Shutdown {
  /// Stop receiving data on the stream.
  Read = 0,

  /// Stop sending data on the stream.
  Write = 1,
}

/// Important events about path
pub enum PathEvent {
  /// The path has been validated.
  Validated(usize),

  /// The path has been abandoned.
  Abandoned(usize),
}

/// Statistics about path
#[repr(C)]
#[derive(Default)]
pub struct PathStats {
  /// The number of QUIC packets received.
  pub recv_count: u64,

  /// The number of received bytes.
  pub recv_bytes: u64,

  /// The number of QUIC packets sent.
  pub sent_count: u64,

  /// The number of sent bytes.
  pub sent_bytes: u64,

  /// The number of QUIC packets lost.
  pub lost_count: u64,

  /// The number of lost bytes.
  pub lost_bytes: u64,

  /// Total number of packets acked.
  pub acked_count: u64,

  /// Total number of bytes acked.
  pub acked_bytes: u64,

  /// Initial congestion window in bytes.
  pub init_cwnd: u64,

  /// Final congestion window in bytes.
  pub final_cwnd: u64,

  /// Maximum congestion window in bytes.
  pub max_cwnd: u64,

  /// Minimum congestion window in bytes.
  pub min_cwnd: u64,

  /// Maximum inflight data in bytes.
  pub max_inflight: u64,

  /// Total loss events.
  pub loss_event_count: u64,

  /// Total congestion window limited events.
  pub cwnd_limited_count: u64,

  /// Total duration of congestion windowlimited events in microseconds.
  pub cwnd_limited_duration: u64,

  /* Note: the following fields are lazily updated from Recovery */
  /// Minimum roundtrip time in microseconds.
  pub min_rtt: u64,

  /// Maximum roundtrip time in microseconds.
  pub max_rtt: u64,

  /// Smoothed roundtrip time in microseconds.
  pub srtt: u64,

  /// Roundtrip time variation in microseconds.
  pub rttvar: u64,

  /// Whether the congestion controller is in slow start status.
  pub in_slow_start: bool,

  /// Pacing rate estimated by congestion control algorithm.
  pub pacing_rate: u64,

  /// Min pacing rate estimated by congestion control algorithm.
  pub min_pacing_rate: u64,

  /// Record the total number of times the PTO is triggered on this path
  pub pto_count: u64,
}

#[cfg(test)]
mod tests {
  use super::*;

  #[ctor::ctor]
  fn init() {
    env_logger::builder()
      .filter_level(log::LevelFilter::Trace)
      .format_timestamp_millis()
      .is_test(true)
      .init();
  }

  #[test]
  fn connection_id() {
    assert!(ConnectionId::try_new(&[0; MAX_CID_LEN + 1]).is_err());
    assert_eq!(
      ConnectionId::try_new(&[2; MAX_CID_LEN]).unwrap().len(),
      MAX_CID_LEN
    );
    let mut cid_gen = RandomConnectionIdGenerator::new(8);
    let cid = cid_gen.generate();
    assert_eq!(cid.len(), cid_gen.cid_len());

    let cid = ConnectionId {
      len: 4,
      data: [0xa8; 20],
    };
    assert_eq!(format!("{}", cid), "a8a8a8a8");
  }

  #[test]
  fn initial_rtt() -> Result<()> {
    let mut config = Config::new()?;

    config.set_initial_rtt(0);
    assert_eq!(config.recovery.initial_rtt, TIMER_GRANULARITY);

    config.set_initial_rtt(100);
    assert_eq!(config.recovery.initial_rtt, Duration::from_millis(100));

    Ok(())
  }

  #[test]
  fn an_initial_rtt_estimate_is_sent_and_bounded_for_the_handshake()
  -> Result<()> {
    let mut config = Config::new()?;

    config.set_initial_rtt_estimate(Duration::from_micros(4_500));
    assert_eq!(
      config.local_transport_params.google_initial_rtt,
      Some(4_500)
    );
    assert_eq!(config.recovery.initial_rtt, MINIMUM_UNTRUSTED_INITIAL_RTT);

    config.set_initial_rtt_estimate(Duration::from_millis(48));
    assert_eq!(
      config.local_transport_params.google_initial_rtt,
      Some(48_000)
    );
    assert_eq!(config.recovery.initial_rtt, Duration::from_millis(48));

    config.set_initial_rtt_estimate(Duration::from_secs(3));
    assert_eq!(config.recovery.initial_rtt, MAXIMUM_INITIAL_RTT);

    Ok(())
  }

  #[test]
  fn path_mtu_discovery_is_off_as_in_chrome() -> Result<()> {
    let config = Config::new()?;

    assert!(!config.recovery.enable_dplpmtud);

    Ok(())
  }

  #[test]
  fn pto_linear_factor() -> Result<()> {
    let mut config = Config::new()?;
    assert_eq!(config.recovery.pto_linear_factor, DEFAULT_PTO_LINEAR_FACTOR);

    config.set_pto_linear_factor(0);
    assert_eq!(config.recovery.pto_linear_factor, 0);

    config.set_pto_linear_factor(100);
    assert_eq!(config.recovery.pto_linear_factor, 100);

    Ok(())
  }

  #[test]
  fn max_pto() -> Result<()> {
    let mut config = Config::new()?;
    assert_eq!(config.recovery.max_pto, MAX_PTO);

    config.set_max_pto(0);
    assert_eq!(config.recovery.max_pto, TIMER_GRANULARITY);

    config.set_max_pto(300000);
    assert_eq!(config.recovery.max_pto, Duration::from_millis(300000));

    Ok(())
  }

  #[test]
  fn payload_limits_leave_room_for_connection_events() {
    let mut queue = EventQueue::default();
    queue.enable();
    for _ in 0..constants::MAX_QUEUED_PAYLOADS {
      assert!(queue.add(Event::Datagram(bytes::Bytes::new())));
    }
    assert!(!queue.add(Event::Datagram(bytes::Bytes::new())));
    assert!(queue.add(Event::ConnectionEstablished));
    while queue.poll().is_some() {}
    assert!(queue.add(Event::NewToken(
      vec![0; constants::MAX_QUEUED_PAYLOAD_BYTES]
    )));
    assert!(!queue.add(Event::NewToken(vec![0])));
    queue.poll();
    assert!(queue.add(Event::NewToken(vec![0])));
  }

  #[test]
  fn reduced_windows_cap_initial_credit() -> Result<()> {
    let mut config = Config::new()?;
    config.set_max_connection_window(9000);
    config.set_max_stream_window(3000);
    let parameters = &config.local_transport_params;
    assert_eq!(parameters.initial_max_data, 9000);
    assert_eq!(parameters.initial_max_stream_data_uni, 3000);
    assert_eq!(parameters.initial_max_stream_data_bidi_remote, 3000);
    assert_eq!(parameters.initial_max_stream_data_bidi_local, 3000);
    Ok(())
  }
  #[test]
  fn initial_max_streams_bidi() -> Result<()> {
    let mut config = Config::new()?;
    config.set_initial_max_streams_bidi(u64::MAX);
    assert_eq!(
      config.local_transport_params.initial_max_streams_bidi,
      MAX_STREAMS_PER_TYPE
    );

    Ok(())
  }
}

pub use crate::congestion_control::CongestionControlAlgorithm;
pub use crate::connection::Connection;
pub use crate::connection::path::Path;
pub use crate::endpoint::Endpoint;
pub use crate::error::Error;
pub use crate::multipath_scheduler::MultipathAlgorithm;
pub use crate::packet::PacketHeader;
pub use crate::tls::AsynchronousCertificateVerifier;
pub use crate::tls::CertCompressionAlgorithm;
pub use crate::tls::CertificateVerification;
pub use crate::tls::CertificateVerifier;
pub use crate::tls::TlsConfig;
pub use crate::tls::TlsConfigSelector;

#[path = "connection/connection.rs"]
pub mod connection;

#[path = "congestion_control/congestion_control.rs"]
mod congestion_control;

#[path = "multipath_scheduler/multipath_scheduler.rs"]
mod multipath_scheduler;

#[path = "tls/tls.rs"]
mod tls;

#[path = "h3/h3.rs"]
pub mod h3;

#[cfg(feature = "qlog")]
#[path = "qlog/qlog.rs"]
mod qlog;

#[cfg(feature = "ffi")]
mod ffi;

// Note: Workaround for the module path issue in cbindgen.
// DON'T enable this feature when building with cargo.
#[cfg(feature = "cbindgen")]
#[path = "h3/connection.rs"]
mod h3_connection;

pub mod client;
mod codec;
pub mod endpoint;
pub mod error;
mod frame;
mod packet;
mod ranges;
mod socket;
pub use socket::EcnSocket;
#[doc(hidden)]
pub mod timer_queue;
mod token;
mod trans_param;
mod window;
