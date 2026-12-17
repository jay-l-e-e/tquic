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

// Note: The API is not stable and may change in future versions.

use crate::constants::ffi::*;
use std::ffi;
use std::io::Write;
use std::mem;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;
use std::ptr;
use std::rc::Rc;
use std::slice;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic;
use std::time::Instant;

#[cfg(unix)]
use std::os::fd::FromRawFd;

use bytes::Bytes;
use libc::c_char;
use libc::c_int;
use libc::c_void;
use libc::size_t;
use libc::sockaddr;
use libc::ssize_t;

#[cfg(not(windows))]
use libc::in_addr;
#[cfg(windows)]
use winapi::shared::inaddr::IN_ADDR as in_addr;

#[cfg(not(windows))]
use libc::in6_addr;
#[cfg(windows)]
use winapi::shared::in6addr::IN6_ADDR as in6_addr;

#[cfg(not(windows))]
use libc::sa_family_t;
#[cfg(windows)]
use winapi::shared::ws2def::ADDRESS_FAMILY as sa_family_t;

#[cfg(not(windows))]
use libc::sockaddr_in;
#[cfg(windows)]
use winapi::shared::ws2def::SOCKADDR_IN as sockaddr_in;

#[cfg(not(windows))]
use libc::sockaddr_in6;
#[cfg(windows)]
use winapi::shared::ws2ipdef::SOCKADDR_IN6_LH as sockaddr_in6;

#[cfg(not(windows))]
use libc::sockaddr_storage;
#[cfg(windows)]
use winapi::shared::ws2def::SOCKADDR_STORAGE_LH as sockaddr_storage;

#[cfg(windows)]
use libc::c_int as socklen_t;
#[cfg(not(windows))]
use libc::socklen_t;

#[cfg(not(windows))]
use libc::AF_INET;
#[cfg(windows)]
use winapi::shared::ws2def::AF_INET;

#[cfg(not(windows))]
use libc::AF_INET6;
#[cfg(windows)]
use winapi::shared::ws2def::AF_INET6;

#[cfg(windows)]
use winapi::shared::in6addr::in6_addr_u;
#[cfg(windows)]
use winapi::shared::inaddr::in_addr_S_un;
#[cfg(windows)]
use winapi::shared::ws2ipdef::SOCKADDR_IN6_LH_u;

#[cfg(not(windows))]
use libc::iovec as IoVector;

/// cbindgen:ignore
#[cfg(windows)]
#[repr(C)]
pub struct IoVector {
  iov_base: *mut c_void, // starting address
  iov_len: size_t,       // number of bytes to transfer
}

use crate::Config;
use crate::Connection;
use crate::Endpoint;
use crate::Result;
use crate::Shutdown;
use crate::connection::ConnectionStats;
use crate::error::Error;
use crate::h3::Http3Config;
use crate::h3::Http3Event;
use crate::h3::Http3Headers;
use crate::h3::NameValue;
use crate::h3::connection::Http3Connection;
use crate::h3::connection::Http3Priority;
use crate::tls::SslCtx;
use crate::*;

struct TlsSettings {
  configuration: Arc<crate::tls::TlsConfig>,
  is_shared: bool,
}

pub struct TlsConfig(std::sync::Mutex<TlsSettings>);

impl TlsConfig {
  fn create(configuration: crate::tls::TlsConfig) -> *mut Self {
    let settings = TlsSettings {
      configuration: Arc::new(configuration),
      is_shared: false,
    };
    Box::into_raw(Box::new(Self(std::sync::Mutex::new(settings))))
  }

  fn share(&self) -> Option<Arc<crate::tls::TlsConfig>> {
    let mut settings = self.0.lock().ok()?;
    settings.is_shared = true;
    Some(settings.configuration.clone())
  }

  fn update(
    &self,
    change: impl FnOnce(&mut crate::tls::TlsConfig) -> Result<()>,
  ) -> c_int {
    let Ok(mut settings) = self.0.lock() else {
      return -1;
    };
    if settings.is_shared {
      return -1;
    }
    let Some(configuration) = Arc::get_mut(&mut settings.configuration) else {
      return -1;
    };
    match change(configuration) {
      Ok(()) => 0,
      Err(error) => error.to_errno() as c_int,
    }
  }
}

/// Certificate compression algorithm types for C API compatibility.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CertCompressionAlgorithm {
  /// zlib compression (RFC 1950)
  Zlib = 1,
  /// Brotli compression (RFC 7932)
  Brotli = 2,
  /// Zstandard compression (RFC 8478)
  Zstd = 3,
}

/// Check whether the protocol version is supported.
#[unsafe(no_mangle)]
pub extern "C" fn quic_version_is_supported(version: u32) -> bool {
  crate::check_version_supported(version)
}

struct LogWriter {
  cb: extern "C" fn(data: *const u8, data_len: size_t, argp: *mut c_void),
  argp: std::sync::atomic::AtomicPtr<c_void>,
}

impl Write for LogWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    (self.cb)(
      buf.as_ptr(),
      buf.len(),
      self.argp.load(atomic::Ordering::Relaxed),
    );
    Ok(buf.len())
  }

  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

impl log::Log for LogWriter {
  fn enabled(&self, _metadata: &log::Metadata) -> bool {
    true
  }

  fn log(&self, record: &log::Record) {
    let line = format!("{}: {}\n", record.target(), record.args());
    (self.cb)(
      line.as_ptr(),
      line.len(),
      self.argp.load(atomic::Ordering::Relaxed),
    );
  }

  fn flush(&self) {}
}

/// Create default configuration.
/// The caller is responsible for the memory of the Config and should properly
/// destroy it by calling `quic_config_free`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_new() -> *mut Config {
  match Config::new() {
    Ok(mut config) => {
      config.set_max_datagram_frame_size(0);
      Box::into_raw(Box::new(config))
    }
    Err(_) => ptr::null_mut(),
  }
}

/// Destroy a Config instance.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_free(config: *mut Config) {
  if !config.is_null() {
    unsafe {
      drop(Box::from_raw(config));
    }
  }
}

/// Set the `max_idle_timeout` transport parameter in milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_idle_timeout(
  config: &mut Config,
  v: u64,
) {
  config.set_max_idle_timeout(v);
}

/// Set handshake timeout in milliseconds. Zero turns the timeout off.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_handshake_timeout(
  config: &mut Config,
  v: u64,
) {
  config.set_max_handshake_timeout(v);
}

/// Set the `max_udp_payload_size` transport parameter in bytes. It limits
/// the size of UDP payloads that the endpoint is willing to receive.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_recv_udp_payload_size(
  config: &mut Config,
  v: u16,
) {
  config.set_recv_udp_payload_size(v);
}

/// Enable the Datagram Packetization Layer Path MTU Discovery
/// default value is false.
#[unsafe(no_mangle)]
pub extern "C" fn enable_dplpmtud(config: &mut Config, v: bool) {
  config.enable_dplpmtud(v);
}

/// Set the maximum outgoing UDP payload size in bytes.
/// It corresponds to the maximum datagram size that DPLPMTUD tries to discovery.
/// The default value is `1250` bytes.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_send_udp_payload_size(
  config: &mut Config,
  v: usize,
) {
  config.set_send_udp_payload_size(v);
}

/// Set the `initial_max_data` transport parameter. It means the initial
/// value for the maximum amount of data that can be sent on the connection.
/// The value is capped by the setting `max_connection_window`.
/// The default value is `15728640`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_data(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_data(v);
}

/// Set the `initial_max_stream_data_bidi_local` transport parameter.
/// The value is capped by the setting `max_stream_window`.
/// The default value is `6291456`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_stream_data_bidi_local(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_stream_data_bidi_local(v);
}

/// Set the `initial_max_stream_data_bidi_remote` transport parameter.
/// The value is capped by the setting `max_stream_window`.
/// The default value is `6291456`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_stream_data_bidi_remote(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_stream_data_bidi_remote(v);
}

/// Set the `initial_max_stream_data_uni` transport parameter.
/// The value is capped by the setting `max_stream_window`.
/// The default value is `6291456`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_stream_data_uni(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_stream_data_uni(v);
}

/// Set the `initial_max_streams_bidi` transport parameter.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_streams_bidi(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_streams_bidi(v);
}

/// Set the `initial_max_streams_uni` transport parameter.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_max_streams_uni(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_max_streams_uni(v);
}

/// Set the `ack_delay_exponent` transport parameter.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_ack_delay_exponent(
  config: &mut Config,
  v: u64,
) {
  config.set_ack_delay_exponent(v);
}

/// Set the `max_ack_delay` transport parameter.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_ack_delay(config: &mut Config, v: u64) {
  config.set_max_ack_delay(v);
}

/// Set congestion control algorithm that the connection would use.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_congestion_control_algorithm(
  config: &mut Config,
  value: c_int,
) {
  let algorithm = match value {
    0 => CongestionControlAlgorithm::Cubic,
    1 => CongestionControlAlgorithm::Bbr,
    2 => CongestionControlAlgorithm::Bbr3,
    3 => CongestionControlAlgorithm::Copa,
    4 => CongestionControlAlgorithm::Dummy,
    _ => return,
  };
  config.set_congestion_control_algorithm(algorithm);
}

/// Set the initial congestion window in packets.
/// The default value is 10.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_congestion_window(
  config: &mut Config,
  v: u64,
) {
  config.set_initial_congestion_window(v);
}

/// Set the minimal congestion window in packets.
/// The default value is 2.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_min_congestion_window(
  config: &mut Config,
  v: u64,
) {
  config.set_min_congestion_window(v);
}

/// Set the threshold for slow start in packets.
/// The default value is the maximum value of u64.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_slow_start_thresh(
  config: &mut Config,
  v: u64,
) {
  config.set_slow_start_thresh(v);
}

/// Set the minimum duration for BBR ProbeRTT state in milliseconds.
/// The default value is 200 milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_bbr_probe_rtt_duration(
  config: &mut Config,
  v: u64,
) {
  config.set_bbr_probe_rtt_duration(v);
}

/// Enable using a cwnd based on bdp during ProbeRTT state.
/// The default value is false.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_bbr_probe_rtt_based_on_bdp(
  config: &mut Config,
  v: bool,
) {
  config.enable_bbr_probe_rtt_based_on_bdp(v);
}

/// Set the cwnd gain for BBR ProbeRTT state.
/// The default value is 0.75
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_bbr_probe_rtt_cwnd_gain(
  config: &mut Config,
  v: f64,
) {
  config.set_bbr_probe_rtt_cwnd_gain(v);
}

/// Set the length of the BBR RTProp min filter window in milliseconds.
/// The default value is 10000 milliseconds.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_bbr_rtprop_filter_len(
  config: &mut Config,
  v: u64,
) {
  config.set_bbr_rtprop_filter_len(v);
}

/// Set the cwnd gain for BBR ProbeBW state.
/// The default value is 2.0
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_bbr_probe_bw_cwnd_gain(
  config: &mut Config,
  v: f64,
) {
  config.set_bbr_probe_bw_cwnd_gain(v);
}

/// Set the delta in copa slow start state.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_copa_slow_start_delta(
  config: &mut Config,
  v: f64,
) {
  config.set_copa_slow_start_delta(v);
}

/// Set the delta in coap steady state.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_copa_steady_delta(
  config: &mut Config,
  v: f64,
) {
  config.set_copa_steady_delta(v);
}

/// Enable Using the rtt standing instead of the latest rtt to calculate queueing delay.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_copa_use_standing_rtt(
  config: &mut Config,
  v: bool,
) {
  config.enable_copa_use_standing_rtt(v);
}

/// Set the initial RTT in milliseconds. The default value is 333ms.
/// The configuration should be changed with caution. Setting a value less than the default
/// will cause retransmission of handshake packets to be more aggressive.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_initial_rtt(config: &mut Config, v: u64) {
  config.set_initial_rtt(v);
}

/// Enable pacing to smooth the flow of packets sent onto the network.
/// The default value is true.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_pacing(config: &mut Config, v: bool) {
  config.enable_pacing(v);
}

/// Set clock granularity used by the pacer.
/// The default value is 1 millisecond.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_pacing_granularity(
  config: &mut Config,
  v: u64,
) {
  config.set_pacing_granularity(v);
}

/// Set the linear factor for calculating the probe timeout.
/// The endpoint do not backoff the first `v` consecutive probe timeouts.
/// The default value is `0`.
/// The configuration should be changed with caution. Setting a value greater than the default
/// will cause retransmission to be more aggressive.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_pto_linear_factor(
  config: &mut Config,
  v: u64,
) {
  config.set_pto_linear_factor(v);
}

/// Set the upper limit of probe timeout in milliseconds.
/// A Probe Timeout (PTO) triggers the sending of one or two probe datagrams and enables a
/// connection to recover from loss of tail packets or acknowledgments.
/// See RFC 9002 Section 6.2.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_pto(config: &mut Config, v: u64) {
  config.set_max_pto(v);
}

/// Set the `active_connection_id_limit` transport parameter.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_active_connection_id_limit(
  config: &mut Config,
  v: u64,
) {
  config.set_active_connection_id_limit(v);
}

/// Set the `enable_multipath` transport parameter.
/// The default value is false. (Experimental)
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_multipath(
  config: &mut Config,
  enabled: bool,
) {
  config.enable_multipath(enabled);
}

/// Set the multipath scheduling algorithm
/// The default value is MultipathAlgorithm::MinRtt
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_multipath_algorithm(
  config: &mut Config,
  value: c_int,
) {
  let algorithm = match value {
    0 => MultipathAlgorithm::MinRtt,
    1 => MultipathAlgorithm::Redundant,
    2 => MultipathAlgorithm::RoundRobin,
    _ => return,
  };
  config.set_multipath_algorithm(algorithm);
}

/// Set the maximum size of the connection flow control window.
/// The default value is MAX_CONNECTION_WINDOW (15 MB).
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_connection_window(
  config: &mut Config,
  v: u64,
) {
  config.set_max_connection_window(v);
}

/// Set the maximum size of the stream flow control window.
/// The value should not be greater than the setting `max_connection_window`.
/// The default value is MAX_STREAM_WINDOW (6 MB).
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_stream_window(
  config: &mut Config,
  v: u64,
) {
  config.set_max_stream_window(v);
}

/// Set the Maximum number of concurrent connections.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_concurrent_conns(
  config: &mut Config,
  v: u32,
) {
  config.set_max_concurrent_conns(v);
}

/// Set the key for reset token generation. The token_key_len should be not less
/// than 64.
/// Applicable to Server only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_reset_token_key(
  config: &mut Config,
  token_key: *const u8,
  token_key_len: size_t,
) -> c_int {
  if token_key.is_null() || token_key_len < RESET_TOKEN_KEY_LENGTH {
    let e = Error::InvalidConfig("reset token key".into());
    return e.to_errno() as c_int;
  };

  let token_key =
    unsafe { slice::from_raw_parts(token_key, RESET_TOKEN_KEY_LENGTH) };
  let mut key = [0; RESET_TOKEN_KEY_LENGTH];
  key.copy_from_slice(token_key);
  config.set_reset_token_key(key);
  0
}

/// Set the lifetime of address token.
/// Applicable to Server only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_address_token_lifetime(
  config: &mut Config,
  seconds: u64,
) {
  config.set_address_token_lifetime(seconds);
}

/// Set the key for address token generation. It also enables retry.
/// The token_key_len should be a multiple of 16.
/// Applicable to Server only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_address_token_key(
  config: &mut Config,
  token_keys: *const u8,
  token_keys_len: size_t,
) -> c_int {
  if token_keys.is_null()
    || token_keys_len > isize::MAX as usize
    || token_keys_len < ADDRESS_TOKEN_KEY_LENGTH
    || !token_keys_len.is_multiple_of(ADDRESS_TOKEN_KEY_LENGTH)
  {
    let e = Error::InvalidConfig("address token key".into());
    return e.to_errno() as c_int;
  }

  let mut token_keys =
    unsafe { slice::from_raw_parts(token_keys, token_keys_len) };
  let mut keys = Vec::new();
  while !token_keys.is_empty() {
    let mut key = [0u8; ADDRESS_TOKEN_KEY_LENGTH];
    key.copy_from_slice(&token_keys[..ADDRESS_TOKEN_KEY_LENGTH]);
    keys.push(key);
    token_keys = &token_keys[ADDRESS_TOKEN_KEY_LENGTH..];
  }

  match config.set_address_token_key(keys) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Set whether stateless retry is allowed. Default is not allowed.
/// Applicable to Server only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_retry(config: &mut Config, enabled: bool) {
  config.enable_retry(enabled);
}

/// Set whether stateless reset is allowed.
/// Applicable to Endpoint only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_stateless_reset(
  config: &mut Config,
  enabled: bool,
) {
  config.enable_stateless_reset(enabled);
}

/// Set the length of source cid. The length should not be greater than 20.
/// Applicable to Endpoint only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_cid_len(config: &mut Config, v: u8) {
  config.set_cid_len(usize::from(v));
  config.set_omit_client_initial_scid(v == 0);
}

#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_omit_client_initial_scid(
  config: &mut Config,
  should_omit: bool,
) {
  config.set_omit_client_initial_scid(should_omit);
}

/// Set the anti-amplification factor.
///
/// The server limits the data sent to an unvalidated address to
/// `anti_amplification_factor` times the received data.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_anti_amplification_factor(
  config: &mut Config,
  v: u8,
) {
  config.set_anti_amplification_factor(v as usize);
}

/// Set the batch size for sending packets.
/// Applicable to Endpoint only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_send_batch_size(config: &mut Config, v: u16) {
  config.set_send_batch_size(v as usize);
}

/// Set the buffer size for disordered zerortt packets on the server.
/// The default value is `1000`. A value of 0 will be treated as default value.
/// Applicable to Server only.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_zerortt_buffer_size(
  config: &mut Config,
  v: u16,
) {
  config.set_zerortt_buffer_size(v as usize);
}

/// Set the maximum number of undecryptable packets that can be stored by one connection.
/// The default value is `10`. A value of 0 will be treated as default value.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_max_undecryptable_packets(
  config: &mut Config,
  v: u16,
) {
  config.set_max_undecryptable_packets(v as usize);
}

/// Enable or disable encryption on 1-RTT packets. (Experimental)
/// The default value is true.
/// WARN: The The disable_1rtt_encryption extension is not meant to be used
/// for any practical application protocol on the open internet.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_enable_encryption(config: &mut Config, v: bool) {
  config.enable_encryption(v);
}

/// Create a new TlsConfig.
/// The caller is responsible for the memory of the TlsConfig and should properly
/// destroy it by calling `quic_tls_config_free`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_new() -> *mut TlsConfig {
  match crate::tls::TlsConfig::new() {
    Ok(tls_config) => TlsConfig::create(tls_config),
    Err(_) => ptr::null_mut(),
  }
}

/// Create a new TlsConfig with SSL_CTX.
/// When using raw SSL_CTX, TlsSession::session() and TlsSession::set_keylog() won't take effect.
/// The caller is responsible for the memory of TlsConfig and SSL_CTX when use this function.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_new_with_ssl_ctx(
  ssl_ctx: *mut SslCtx,
) -> *mut TlsConfig {
  if ssl_ctx.is_null() {
    return ptr::null_mut();
  }
  TlsConfig::create(unsafe { crate::tls::TlsConfig::new_with_ssl_ctx(ssl_ctx) })
}

unsafe fn read_slice<'a, T>(
  pointer: *const T,
  length: usize,
) -> Option<&'a [T]> {
  if length == 0 {
    return Some(&[]);
  }
  if pointer.is_null()
    || !pointer.is_aligned()
    || length.checked_mul(std::mem::size_of::<T>())? > isize::MAX as usize
  {
    return None;
  }
  Some(unsafe { slice::from_raw_parts(pointer, length) })
}

unsafe fn read_output(
  destination: *mut u8,
  capacity: usize,
  invalid: ssize_t,
  read: impl FnOnce(&mut [u8]) -> std::result::Result<usize, ssize_t>,
) -> ssize_t {
  if (capacity > 0 && destination.is_null()) || capacity > isize::MAX as usize {
    return invalid;
  }
  thread_local! {
    static BUFFER: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
  }
  let mut bytes = BUFFER.take();
  let limit = capacity.min(64 * 1024);
  if bytes.len() < limit {
    bytes.resize(limit, 0);
  }
  let result = match read(&mut bytes[..limit]) {
    Ok(length) if length <= limit => {
      if length > 0 {
        unsafe {
          ptr::copy_nonoverlapping(bytes.as_ptr(), destination, length);
        }
      }
      length as ssize_t
    }
    Ok(_) => invalid,
    Err(error) => error,
  };
  BUFFER.set(bytes);
  result
}

unsafe fn read_datagram<'a>(
  pointer: *mut u8,
  length: usize,
) -> Option<&'a mut [u8]> {
  if length == 0 {
    return Some(&mut []);
  }
  if pointer.is_null() || length > isize::MAX as usize {
    return None;
  }
  Some(unsafe { slice::from_raw_parts_mut(pointer, length) })
}

unsafe fn read_text(pointer: *const c_char) -> String {
  if pointer.is_null() {
    return String::new();
  }
  unsafe { ffi::CStr::from_ptr(pointer) }
    .to_string_lossy()
    .into_owned()
}

unsafe fn convert_application_protos(
  protos: *const *const c_char,
  proto_num: isize,
) -> Option<Vec<Vec<u8>>> {
  let count = usize::try_from(proto_num).ok()?;
  if count == 0 || count > usize::from(u16::MAX) / 2 {
    return None;
  }
  let protocols = unsafe { read_slice(protos, count) }?;
  let mut total = 0;
  let mut values = Vec::with_capacity(count);
  for &protocol in protocols {
    if protocol.is_null() {
      return None;
    }
    let value = unsafe { ffi::CStr::from_ptr(protocol) }.to_bytes();
    total += 1 + value.len();
    if value.is_empty()
      || value.len() > usize::from(u8::MAX)
      || total > usize::from(u16::MAX)
    {
      return None;
    }
    values.push(value.to_vec());
  }
  Some(values)
}

/// Create a new client side TlsConfig.
/// The caller is responsible for the memory of the TlsConfig and should properly
/// destroy it by calling `quic_tls_config_free`.
/// For more information about `protos`, please see `quic_tls_config_set_application_protos`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_new_client_config(
  protos: *const *const c_char,
  proto_num: isize,
  enable_early_data: bool,
) -> *mut TlsConfig {
  if protos.is_null() {
    return ptr::null_mut();
  }

  let Some(application_protos) =
    (unsafe { convert_application_protos(protos, proto_num) })
  else {
    return ptr::null_mut();
  };
  match crate::tls::TlsConfig::new_client_config(
    application_protos,
    enable_early_data,
  ) {
    Ok(tls_config) => TlsConfig::create(tls_config),
    Err(_) => ptr::null_mut(),
  }
}

/// Create a new server side TlsConfig.
/// The caller is responsible for the memory of the TlsConfig and should properly
/// destroy it by calling `quic_tls_config_free`.
/// For more information about `protos`, please see `quic_tls_config_set_application_protos`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_new_server_config(
  cert_file: *const c_char,
  key_file: *const c_char,
  protos: *const *const c_char,
  proto_num: isize,
  enable_early_data: bool,
) -> *mut TlsConfig {
  if cert_file.is_null() || key_file.is_null() || protos.is_null() {
    return ptr::null_mut();
  }

  let Some(application_protos) =
    (unsafe { convert_application_protos(protos, proto_num) })
  else {
    return ptr::null_mut();
  };
  let cert_file = unsafe {
    match ffi::CStr::from_ptr(cert_file).to_str() {
      Ok(cert_file) => cert_file,
      Err(_) => return ptr::null_mut(),
    }
  };
  let key_file = unsafe {
    match ffi::CStr::from_ptr(key_file).to_str() {
      Ok(key_file) => key_file,
      Err(_) => return ptr::null_mut(),
    }
  };
  match crate::tls::TlsConfig::new_server_config(
    cert_file,
    key_file,
    application_protos,
    enable_early_data,
  ) {
    Ok(tls_config) => TlsConfig::create(tls_config),
    Err(_) => ptr::null_mut(),
  }
}

/// Destroy a TlsConfig instance.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_free(tls_config: *mut TlsConfig) {
  if !tls_config.is_null() {
    unsafe {
      drop(Box::from_raw(tls_config));
    }
  }
}

/// Set whether early data is allowed.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_early_data_enabled(
  tls_config: &TlsConfig,
  enable: bool,
) {
  tls_config.update(|config| {
    config.set_early_data_enabled(enable);
    Ok(())
  });
}

/// Set the session lifetime in seconds
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_session_timeout(
  tls_config: &TlsConfig,
  timeout: u32,
) {
  tls_config.update(|config| {
    config.set_session_timeout(timeout);
    Ok(())
  });
}

/// Set the list of supported application protocols.
/// The `protos` is a pointer that points to an array, where each element of the array is a string
/// pointer representing an application protocol identifier. For example, you can define it as
/// follows: const char* const protos[2] = {"h3", "http/0.9"}.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_application_protos(
  tls_config: &TlsConfig,
  protos: *const *const c_char,
  proto_num: isize,
) -> c_int {
  if protos.is_null() {
    return -1;
  }

  let Some(application_protos) =
    (unsafe { convert_application_protos(protos, proto_num) })
  else {
    return -1;
  };
  tls_config.update(|config| config.set_application_protos(application_protos))
}

/// Set session ticket key for server.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_ticket_key(
  tls_config: &TlsConfig,
  ticket_key: *const u8,
  ticket_key_len: size_t,
) -> c_int {
  let Some(ticket_key) = (unsafe { read_slice(ticket_key, ticket_key_len) })
  else {
    return -1;
  };
  tls_config.update(|config| config.set_ticket_key(ticket_key))
}

/// Set the certificate verification behavior.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_verify(
  tls_config: &TlsConfig,
  verify: bool,
) {
  tls_config.update(|config| {
    config.set_verify(verify);
    Ok(())
  });
}

/// Set the PEM-encoded certificate file.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_certificate_file(
  tls_config: &TlsConfig,
  cert_file: *const c_char,
) -> c_int {
  if cert_file.is_null() {
    return -1;
  }

  let cert_file = unsafe {
    match ffi::CStr::from_ptr(cert_file).to_str() {
      Ok(cert_file) => cert_file,
      Err(_) => return -1,
    }
  };
  tls_config.update(|config| config.set_certificate_file(cert_file))
}

/// Set the PEM-encoded private key file.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_private_key_file(
  tls_config: &TlsConfig,
  key_file: *const c_char,
) -> c_int {
  if key_file.is_null() {
    return -1;
  }

  let key_file = unsafe {
    match ffi::CStr::from_ptr(key_file).to_str() {
      Ok(key_file) => key_file,
      Err(_) => return -1,
    }
  };
  tls_config.update(|config| config.set_private_key_file(key_file))
}

/// Set CA certificates.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_set_ca_certs(
  tls_config: &TlsConfig,
  ca_path: *const c_char,
) -> c_int {
  if ca_path.is_null() {
    return -1;
  }

  let ca_path = unsafe {
    match ffi::CStr::from_ptr(ca_path).to_str() {
      Ok(ca_path) => ca_path,
      Err(_) => return -1,
    }
  };
  tls_config.update(|config| config.set_ca_certs(ca_path))
}

/// Enable certificate compression for one or more algorithms.
/// Supported algorithms: Zlib(1), Brotli(2).
/// The algorithms parameter is an array of algorithm values, and algorithms_len is the array length.
#[unsafe(no_mangle)]
pub extern "C" fn quic_tls_config_enable_certificate_compression(
  tls_config: &TlsConfig,
  algorithms: *const CertCompressionAlgorithm,
  algorithms_len: size_t,
) -> c_int {
  if algorithms.is_null() || algorithms_len == 0 {
    return -1;
  }

  let Some(algorithms_slice) =
    (unsafe { read_slice(algorithms.cast::<c_int>(), algorithms_len) })
  else {
    return -1;
  };
  let mut compression_algorithms = Vec::new();

  for &alg in algorithms_slice {
    let internal_alg = match alg {
      value if value == CertCompressionAlgorithm::Zlib as c_int => {
        crate::tls::CertCompressionAlgorithm::Zlib
      }
      value if value == CertCompressionAlgorithm::Brotli as c_int => {
        crate::tls::CertCompressionAlgorithm::Brotli
      }
      value if value == CertCompressionAlgorithm::Zstd as c_int => {
        crate::tls::CertCompressionAlgorithm::Zstd
      }
      _ => return -1,
    };
    compression_algorithms.push(internal_alg);
  }

  tls_config.update(|config| {
    config.enable_certificate_compression(compression_algorithms)
  })
}

/// Set TLS config selector.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_tls_selector(
  config: &mut Config,
  methods: *const TlsConfigSelectMethods,
  context: TlsConfigSelectorContext,
) {
  let Some(&methods) = (unsafe { methods.as_ref() }) else {
    return;
  };
  let selector = TlsConfigSelector { methods, context };
  config.set_tls_config_selector(Arc::new(selector));
}

/// Set TLS config.
///
/// Note: Config doesn't own the TlsConfig when using this function.
/// It is the responsibility of the caller to release it.
#[unsafe(no_mangle)]
pub extern "C" fn quic_config_set_tls_config(
  config: &mut Config,
  tls_config: *mut TlsConfig,
) {
  if let Some(tls_config) =
    unsafe { tls_config.as_ref() }.and_then(TlsConfig::share)
  {
    config.set_tls_config_selector(Arc::new(
      crate::tls::DefaultTlsConfigSelector { tls_config },
    ));
  }
}

/// Create a QUIC endpoint.
///
/// The caller is responsible for the memory of the Endpoint and properly
/// destroy it by calling `quic_endpoint_free`.
///
/// Note: The endpoint doesn't own the underlying resources provided by the C
/// caller. It is the responsibility of the caller to ensure that these
/// resources outlive the endpoint and release them correctly.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_new(
  config: *mut Config,
  handler_methods: *const TransportMethods,
  handler_ctx: TransportContext,
  sender_methods: *const PacketSendMethods,
  sender_ctx: PacketSendContext,
) -> *mut Endpoint {
  let Some(&handler_methods) = (unsafe { handler_methods.as_ref() }) else {
    return ptr::null_mut();
  };
  let Some(&sender_methods) = (unsafe { sender_methods.as_ref() }) else {
    return ptr::null_mut();
  };
  if sender_methods.on_packets_send.is_none() {
    return ptr::null_mut();
  }
  let Some(config) = (unsafe { config.as_ref() }) else {
    return ptr::null_mut();
  };
  let handler = Box::new(TransportHandler {
    methods: handler_methods,
    context: handler_ctx,
  });
  let sender = Rc::new(PacketSendHandler {
    methods: sender_methods,
    context: sender_ctx,
  });
  let e = Endpoint::new(Box::new(config.clone()), handler, sender);
  Box::into_raw(Box::new(e))
}

/// Destroy a QUIC endpoint.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_free(endpoint: *mut Endpoint) {
  if !endpoint.is_null() {
    unsafe {
      drop(Box::from_raw(endpoint));
    }
  }
}

/// Set the connection id generator for the endpoint.
/// By default, the random connection id generator is used.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_set_cid_generator(
  endpoint: &mut Endpoint,
  cid_gen_methods: *const ConnectionIdGeneratorMethods,
  cid_gen_ctx: ConnectionIdGeneratorContext,
) {
  let Some(&methods) = (unsafe { cid_gen_methods.as_ref() }) else {
    return;
  };
  let (Some(generate), Some(length)) = (methods.generate, methods.cid_len)
  else {
    return;
  };
  let length = usize::from(length(cid_gen_ctx.0));
  if length > MAX_CID_LEN {
    return;
  }
  let cid_generator = Box::new(ConnectionIdGenerator {
    generate,
    length,
    context: cid_gen_ctx,
  });
  endpoint.set_cid_generator(cid_generator);
}

/// Create a client connection.
/// If success, the output parameter `index` carrys the index of the connection.
/// Note: The `config` specific to the endpoint or server is irrelevant and will be disregarded.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_connect(
  endpoint: &mut Endpoint,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
  server_name: *const c_char,
  session: *const u8,
  session_len: size_t,
  token: *const u8,
  token_len: size_t,
  config: *const Config,
  index: *mut u64,
) -> c_int {
  let Some(local) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };

  let server_name = if !server_name.is_null() {
    let Ok(name) = unsafe { ffi::CStr::from_ptr(server_name) }.to_str() else {
      return Error::InvalidConfig("invalid server name".into()).to_errno()
        as c_int;
    };
    Some(name)
  } else {
    None
  };

  let session = if session_len > 0 {
    match unsafe { read_slice(session, session_len) } {
      Some(bytes) => Some(bytes),
      None => return -1,
    }
  } else {
    None
  };
  let token = if token_len > 0 {
    match unsafe { read_slice(token, token_len) } {
      Some(bytes) => Some(bytes),
      None => return -1,
    }
  } else {
    None
  };
  let config = if !config.is_null() {
    Some(unsafe { &(*config) })
  } else {
    None
  };

  match endpoint.connect(local, remote, server_name, session, token, config) {
    Ok(idx) => {
      if !index.is_null() {
        unsafe {
          *index = idx;
        }
      }
      0
    }
    Err(e) => e.to_errno() as i32,
  }
}

/// Process an incoming UDP datagram.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_recv(
  endpoint: &mut Endpoint,
  buf: *mut u8,
  buf_len: size_t,
  info: *const PacketInfo,
) -> c_int {
  quic_endpoint_recv_with_traffic_class(endpoint, buf, buf_len, info, 0)
}

#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_recv_with_traffic_class(
  endpoint: &mut Endpoint,
  buf: *mut u8,
  buf_len: size_t,
  info: *const PacketInfo,
  traffic_class: u8,
) -> c_int {
  let Some(info) = (unsafe { info.as_ref() }) else {
    return Error::InvalidPacket.to_errno() as c_int;
  };
  let Some(buf) = (unsafe { read_datagram(buf, buf_len) }) else {
    return -1;
  };

  let Ok(mut info) = crate::PacketInfo::try_from(info) else {
    return -1;
  };
  info.ecn_codepoint = traffic_class.into();
  match endpoint.recv(buf, &info) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as i32,
  }
}

/// Return the amount of time until the next timeout event.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_timeout(endpoint: &Endpoint) -> u64 {
  match endpoint.timeout() {
    Some(v) => {
      u64::try_from(v.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX)
    }
    None => u64::MAX,
  }
}

/// Process timeout events on the endpoint.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_on_timeout(endpoint: &mut Endpoint) {
  let now = Instant::now();
  endpoint.on_timeout(now);
}

/// Process internal events of all tickable connections.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_process_connections(
  endpoint: &mut Endpoint,
) -> c_int {
  match endpoint.process_connections() {
    Ok(_) => 0,
    Err(e) => e.to_errno() as i32,
  }
}

/// Check whether the given connection exists.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_exist_connection(
  endpoint: &mut Endpoint,
  cid: *const u8,
  cid_len: size_t,
) -> bool {
  if cid_len > crate::MAX_CID_LEN {
    return false;
  }
  let Some(cid) = (unsafe { read_slice(cid, cid_len) }) else {
    return false;
  };
  endpoint.check_connection_exists(ConnectionId::new(cid))
}

#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_check_connection_index(
  endpoint: &mut Endpoint,
  index: u64,
) -> bool {
  endpoint.conn_get_mut(index).is_some()
}

/// Get the connection by index
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_get_connection(
  endpoint: &mut Endpoint,
  index: u64,
) -> *mut Connection {
  match endpoint.conn_get_mut(index) {
    Some(v) => v,
    None => ptr::null_mut(),
  }
}

/// Gracefully or forcibly shutdown the endpoint.
/// If `force` is false, cease creating new connections and wait for all
/// active connections to close. Otherwise, forcibly close all the active
/// connections.
#[unsafe(no_mangle)]
pub extern "C" fn quic_endpoint_close(endpoint: &mut Endpoint, force: bool) {
  endpoint.close(force)
}

/// Get index of the connection
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_index(conn: &mut Connection) -> u64 {
  conn.index().unwrap_or(u64::MAX)
}

/// Check whether the connection handshake is complete.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_established(conn: &mut Connection) -> bool {
  conn.is_established()
}

/// Check whether the connection is created by a resumed handshake.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_resumed(conn: &mut Connection) -> bool {
  conn.is_resumed()
}

/// Check whether the connection has a pending handshake that has progressed
/// enough to send or receive early data.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_in_early_data(conn: &mut Connection) -> bool {
  conn.is_in_early_data()
}

/// Check whether the established connection works in multipath mode.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_multipath(conn: &mut Connection) -> bool {
  conn.is_multipath()
}

fn write_bytes(
  output: *mut *const u8,
  length: *mut size_t,
  value: Option<&[u8]>,
) {
  if output.is_null() || length.is_null() {
    return;
  }
  let (pointer, count) =
    value.map_or((ptr::null(), 0), |bytes| (bytes.as_ptr(), bytes.len()));
  unsafe {
    output.write_unaligned(pointer);
    length.write_unaligned(count);
  }
}

/// Return the negotiated application level protocol.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_application_proto(
  conn: &mut Connection,
  out: *mut *const u8,
  out_len: *mut size_t,
) {
  write_bytes(out, out_len, Some(conn.application_proto()));
}

/// Return the server name in the TLS SNI extension.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_server_name(
  conn: &mut Connection,
  out: *mut *const u8,
  out_len: *mut size_t,
) {
  write_bytes(out, out_len, conn.server_name().map(str::as_bytes));
}

/// Return the session data used by resumption.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_session(
  conn: &mut Connection,
  out: *mut *const u8,
  out_len: *mut size_t,
) {
  write_bytes(out, out_len, conn.session());
}

/// Return details why 0-RTT was accepted or rejected.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_early_data_reason(conn: &mut Connection) -> c_int {
  c_int::try_from(i64::from(conn.early_data_reason().0)).unwrap_or_default()
}

/// Return a string representation for reason why 0-RTT was accepted or rejected.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_early_data_reason_string(
  conn: &mut Connection,
  out: *mut *const u8,
  out_len: *mut size_t,
) -> c_int {
  let result = conn.early_data_reason_string();
  write_bytes(
    out,
    out_len,
    result.as_ref().ok().copied().flatten().map(str::as_bytes),
  );
  result.map_or_else(|error| error.to_errno() as c_int, |_| 0)
}

/// Send a Ping frame on the active path(s) for keep-alive.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_ping(conn: &mut Connection) -> c_int {
  match conn.ping(None) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Send a Ping frame on the specified path for keep-alive.
/// The API is only applicable to multipath quic connections.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_ping_path(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
) -> c_int {
  let Some(local) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };
  let addr = FourTuple { local, remote };
  match conn.ping(Some(addr)) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Add a new path on the client connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_add_path(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
  index: *mut u64,
) -> c_int {
  let Some(local) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };

  match conn.add_path(local, remote) {
    Ok(idx) => {
      if !index.is_null() {
        unsafe {
          *index = idx;
        }
      }
      0
    }
    Err(e) => e.to_errno() as i32,
  }
}

/// Remove a path on the client connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_abandon_path(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
) -> c_int {
  let Some(local) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };

  match conn.abandon_path(local, remote) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as i32,
  }
}

/// Migrate the client connection to the specified path.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_migrate_path(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
) -> c_int {
  let Some(local) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };

  match conn.migrate_path(local, remote) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as i32,
  }
}

#[repr(C)]
pub struct PathAddress {
  local_addr: sockaddr_storage,
  local_addr_len: socklen_t,
  remote_addr: sockaddr_storage,
  remote_addr_len: socklen_t,
}

/// Return an iterator over path addresses.
/// The caller should properly destroy it by calling `quic_conn_path_iter_free`.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_paths(conn: &mut Connection) -> *mut FourTupleIter {
  let iter = Box::new(conn.paths_iter());
  Box::into_raw(iter)
}

/// Destroy the FourTupleIter
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_path_iter_free(iter: *mut FourTupleIter) {
  if !iter.is_null() {
    unsafe {
      drop(Box::from_raw(iter));
    }
  }
}

/// Return the address of the next path.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_path_iter_next(
  iter: &mut FourTupleIter,
  output: *mut PathAddress,
) -> bool {
  if output.is_null() {
    return false;
  }
  let mut a: PathAddress = unsafe { mem::zeroed() };
  if let Some(v) = iter.next() {
    a.local_addr_len = sock_addr_to_c(&v.local, &mut a.local_addr);
    a.remote_addr_len = sock_addr_to_c(&v.remote, &mut a.remote_addr);
    unsafe { output.write_unaligned(a) };
    return true;
  }
  false
}

/// Return the address of the active path
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_active_path(
  conn: &Connection,
  output: *mut PathAddress,
) -> bool {
  if output.is_null() {
    return false;
  }
  let mut a: PathAddress = unsafe { mem::zeroed() };
  if let Ok(v) = conn.get_active_path() {
    a.local_addr_len = sock_addr_to_c(&v.local_addr(), &mut a.local_addr);
    a.remote_addr_len = sock_addr_to_c(&v.remote_addr(), &mut a.remote_addr);
    unsafe { output.write_unaligned(a) };
    return true;
  }
  false
}

/// Return the latest statistics about the specified path.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_path_stats(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
) -> Option<&PathStats> {
  let local_addr = sock_addr_from_c(local, local_len)?;
  let remote_addr = sock_addr_from_c(remote, remote_len)?;
  conn.get_path_stats(local_addr, remote_addr).ok()
}

/// Return statistics about the connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_stats(conn: &mut Connection) -> &ConnectionStats {
  conn.stats()
}

/// Return the trace id of the connection
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_trace_id(
  conn: &mut Connection,
  out: *mut *const u8,
  out_len: *mut size_t,
) {
  write_bytes(out, out_len, Some(conn.trace_id().as_bytes()));
}

/// Check whether the connection is draining.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_draining(conn: &mut Connection) -> bool {
  conn.is_draining()
}

/// Check whether the connection is closing.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_closing(conn: &mut Connection) -> bool {
  conn.is_closing()
}

/// Check whether the connection is closed.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_closed(conn: &mut Connection) -> bool {
  conn.is_closed()
}

/// Check whether the connection was closed due to handshake timeout.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_handshake_timeout(
  conn: &mut Connection,
) -> bool {
  conn.is_handshake_timeout()
}

/// Check whether the connection was closed due to idle timeout.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_idle_timeout(conn: &mut Connection) -> bool {
  conn.is_idle_timeout()
}

/// Check whether the connection was closed due to stateless reset.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_is_reset(conn: &mut Connection) -> bool {
  conn.is_reset()
}

fn check_connection_error(
  error: Option<&crate::error::ConnectionError>,
  is_app: *mut bool,
  error_code: *mut u64,
  reason: *mut *const u8,
  reason_len: *mut size_t,
) -> bool {
  if is_app.is_null()
    || error_code.is_null()
    || reason.is_null()
    || reason_len.is_null()
  {
    return false;
  }
  write_bytes(
    reason,
    reason_len,
    error.map(|error| error.reason.as_slice()),
  );
  unsafe {
    is_app.write_unaligned(error.is_some_and(|error| error.is_app));
    error_code.write_unaligned(error.map_or(0, |error| error.error_code));
  }
  error.is_some()
}

/// Returns the error from the peer, if any.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_peer_error(
  conn: &mut Connection,
  is_app: *mut bool,
  error_code: *mut u64,
  reason: *mut *const u8,
  reason_len: *mut size_t,
) -> bool {
  check_connection_error(
    conn.peer_error(),
    is_app,
    error_code,
    reason,
    reason_len,
  )
}

/// Returns the local error, if any.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_local_error(
  conn: &mut Connection,
  is_app: *mut bool,
  error_code: *mut u64,
  reason: *mut *const u8,
  reason_len: *mut size_t,
) -> bool {
  check_connection_error(
    conn.local_error(),
    is_app,
    error_code,
    reason,
    reason_len,
  )
}

/// Set user context for the connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_set_context(
  conn: &mut Connection,
  data: *mut c_void,
) {
  conn.set_context(Context(data))
}

/// Get user context for the connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_context(conn: &mut Connection) -> *mut c_void {
  match conn.context() {
    Some(v) => v
      .downcast_mut::<Context>()
      .map_or(ptr::null_mut(), |context| context.0),
    None => ptr::null_mut(),
  }
}

/// Set the callback of keylog output.
/// `cb` is a callback function that will be called for each keylog.
/// `data` is a keylog message and `argp` is user-defined data that will be passed to the callback.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_set_keylog(
  conn: &mut Connection,
  cb: Option<
    extern "C" fn(data: *const u8, data_len: size_t, argp: *mut c_void),
  >,
  argp: *mut c_void,
) {
  let Some(cb) = cb else {
    return;
  };
  let argp = atomic::AtomicPtr::new(argp);
  let writer = Box::new(LogWriter { cb, argp });
  conn.set_keylog(writer);
}

#[cfg(unix)]
fn duplicate_log_file(
  descriptor: c_int,
) -> Option<std::io::BufWriter<std::fs::File>> {
  let duplicate = unsafe { libc::fcntl(descriptor, libc::F_DUPFD_CLOEXEC, 0) };
  if duplicate < 0 {
    return None;
  }
  Some(std::io::BufWriter::new(unsafe {
    std::fs::File::from_raw_fd(duplicate)
  }))
}

/// Set keylog file.
/// Note: The API is not applicable for Windows.
#[unsafe(no_mangle)]
#[cfg(unix)]
pub extern "C" fn quic_conn_set_keylog_fd(
  conn: &mut Connection,
  fd: c_int,
) -> c_int {
  let Some(writer) = duplicate_log_file(fd) else {
    return -1;
  };
  conn.set_keylog(Box::new(writer));
  0
}

/// Set the callback of qlog output.
/// `cb` is a callback function that will be called for each qlog.
/// `data` is a qlog message and `argp` is user-defined data that will be passed to the callback.
/// `title` and `desc` respectively refer to the "title" and "description" sections of qlog.
#[unsafe(no_mangle)]
#[cfg(feature = "qlog")]
pub extern "C" fn quic_conn_set_qlog(
  conn: &mut Connection,
  cb: Option<
    extern "C" fn(data: *const u8, data_len: size_t, argp: *mut c_void),
  >,
  argp: *mut c_void,
  title: *const c_char,
  desc: *const c_char,
) {
  let Some(cb) = cb else {
    return;
  };
  let argp = atomic::AtomicPtr::new(argp);
  let writer = Box::new(LogWriter { cb, argp });
  let title = unsafe { read_text(title) };
  let description = unsafe { read_text(desc) };

  if let Err(error) = conn.set_qlog(
    writer,
    title,
    format!("{} id={}", description, conn.trace_id()),
  ) {
    log::warn!("qlog initialization failed: {error}");
  }
}

/// Set qlog file.
/// Note: The API is not applicable for Windows.
#[unsafe(no_mangle)]
#[cfg(feature = "qlog")]
#[cfg(unix)]
pub extern "C" fn quic_conn_set_qlog_fd(
  conn: &mut Connection,
  fd: c_int,
  title: *const c_char,
  desc: *const c_char,
) -> c_int {
  let Some(writer) = duplicate_log_file(fd) else {
    return -1;
  };
  let title = unsafe { read_text(title) };
  let description = unsafe { read_text(desc) };

  if let Err(error) = conn.set_qlog(
    Box::new(writer),
    title,
    format!("{} id={}", description, conn.trace_id()),
  ) {
    log::warn!("qlog initialization failed: {error}");
    return error.to_errno() as c_int;
  }
  0
}

/// Close the connection.
#[unsafe(no_mangle)]
pub extern "C" fn quic_conn_close(
  conn: &mut Connection,
  app: bool,
  err: u64,
  reason: *const u8,
  reason_len: size_t,
) -> c_int {
  let Some(reason) = (unsafe { read_slice(reason, reason_len) }) else {
    return -1;
  };
  match conn.close(app, err, reason) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Set want write flag for a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_wantwrite(
  conn: &mut Connection,
  stream_id: u64,
  want: bool,
) -> c_int {
  match conn.stream_want_write(stream_id, want) {
    Ok(_) | Err(Error::Done) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Set want read flag for a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_wantread(
  conn: &mut Connection,
  stream_id: u64,
  want: bool,
) -> c_int {
  match conn.stream_want_read(stream_id, want) {
    Ok(_) | Err(Error::Done) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Read data from a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_read(
  conn: &mut Connection,
  stream_id: u64,
  out: *mut u8,
  out_len: size_t,
  fin: *mut bool,
) -> ssize_t {
  if fin.is_null() {
    return Error::InvalidPacket.to_errno() as ssize_t;
  }
  unsafe {
    read_output(
      out,
      out_len,
      Error::InvalidPacket.to_errno() as ssize_t,
      |bytes| {
        let (length, is_finished) = conn
          .stream_read(stream_id, bytes)
          .map_err(|error| error.to_errno() as ssize_t)?;
        fin.write_unaligned(is_finished);
        Ok(length)
      },
    )
  }
}

/// Write data to a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_write(
  conn: &mut Connection,
  stream_id: u64,
  buf: *const u8,
  buf_len: size_t,
  fin: bool,
) -> ssize_t {
  let Some(buf) = (unsafe { read_slice(buf, buf_len) }) else {
    return -1;
  };
  let buf = Bytes::copy_from_slice(buf);
  match conn.stream_write(stream_id, buf, fin) {
    Ok(v) => v as ssize_t,
    Err(e) => e.to_errno() as ssize_t,
  }
}

/// Create a new quic stream with the given id and priority.
/// This is a low-level API for stream creation. It is recommended to use
/// `quic_stream_bidi_new` for bidirectional streams or `quic_stream_uni_new`
/// for undirectional streams.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_new(
  conn: &mut Connection,
  stream_id: u64,
  urgency: u8,
  incremental: bool,
) -> c_int {
  match conn.stream_new(stream_id, urgency, incremental) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Create a new quic bidiectional stream with the given priority.
/// If success, the output parameter `stream_id` carrys the id of the created stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_bidi_new(
  conn: &mut Connection,
  urgency: u8,
  incremental: bool,
  stream_id: *mut u64,
) -> c_int {
  if stream_id.is_null() {
    return Error::InvalidPacket.to_errno() as c_int;
  }
  match conn.stream_bidi_new(urgency, incremental) {
    Ok(id) => {
      unsafe { stream_id.write_unaligned(id) };
      0
    }
    Err(e) => e.to_errno() as c_int,
  }
}

/// Create a new quic uniectional stream with the given priority.
/// If success, the output parameter `stream_id` carrys the id of the created stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_uni_new(
  conn: &mut Connection,
  urgency: u8,
  incremental: bool,
  stream_id: *mut u64,
) -> c_int {
  if stream_id.is_null() {
    return Error::InvalidPacket.to_errno() as c_int;
  }
  match conn.stream_uni_new(urgency, incremental) {
    Ok(id) => {
      unsafe { stream_id.write_unaligned(id) };
      0
    }
    Err(e) => e.to_errno() as c_int,
  }
}

/// Shutdown stream reading or writing.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_shutdown(
  conn: &mut Connection,
  stream_id: u64,
  direction: c_int,
  err: u64,
) -> c_int {
  let direction = match direction {
    0 => Shutdown::Read,
    1 => Shutdown::Write,
    _ => {
      return Error::InvalidOperation("invalid shutdown direction".into())
        .to_errno() as c_int;
    }
  };
  match conn.stream_shutdown(stream_id, direction, err) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Set the priority for a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_set_priority(
  conn: &mut Connection,
  stream_id: u64,
  urgency: u8,
  incremental: bool,
) -> c_int {
  match conn.stream_set_priority(stream_id, urgency, incremental) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Return the stream's send capacity in bytes.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_capacity(
  conn: &mut Connection,
  stream_id: u64,
) -> ssize_t {
  match conn.stream_capacity(stream_id) {
    Ok(capacity) => capacity.min(ssize_t::MAX as usize) as ssize_t,
    Err(e) => e.to_errno() as ssize_t,
  }
}

/// Return true if all the data has been read from the stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_finished(
  conn: &mut Connection,
  stream_id: u64,
) -> bool {
  conn.stream_finished(stream_id)
}

#[repr(transparent)]
struct Context(*mut c_void);

unsafe impl Send for Context {}
unsafe impl Sync for Context {}

/// Set user context for a stream.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_set_context(
  conn: &mut Connection,
  stream_id: u64,
  data: *mut c_void,
) -> c_int {
  match conn.stream_set_context(stream_id, Context(data)) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Return the stream's user context.
#[unsafe(no_mangle)]
pub extern "C" fn quic_stream_context(
  conn: &mut Connection,
  stream_id: u64,
) -> *mut c_void {
  match conn.stream_context(stream_id) {
    Some(v) => v
      .downcast_mut::<Context>()
      .map_or(ptr::null_mut(), |context| context.0),
    None => ptr::null_mut(),
  }
}

#[repr(transparent)]
pub struct TlsConfigSelectorContext(*mut c_void);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlsConfigSelectMethods {
  pub get_default: Option<extern "C" fn(ctx: *mut c_void) -> *mut TlsConfig>,
  pub select: Option<
    extern "C" fn(
      ctx: *mut c_void,
      server_name: *const u8,
      server_name_len: size_t,
    ) -> *mut TlsConfig,
  >,
}

#[repr(C)]
pub struct TlsConfigSelector {
  methods: TlsConfigSelectMethods,
  pub context: TlsConfigSelectorContext,
}

unsafe impl Send for TlsConfigSelector {}
unsafe impl Sync for TlsConfigSelector {}

impl crate::tls::TlsConfigSelector for TlsConfigSelector {
  fn get_default(&self) -> Option<Arc<crate::tls::TlsConfig>> {
    let config = self.methods.get_default?(self.context.0);
    unsafe { config.as_ref() }.and_then(TlsConfig::share)
  }

  fn select(&self, server_name: &str) -> Option<Arc<crate::tls::TlsConfig>> {
    let config = self.methods.select?(
      self.context.0,
      server_name.as_ptr(),
      server_name.len(),
    );
    unsafe { config.as_ref() }.and_then(TlsConfig::share)
  }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TransportMethods {
  /// Called when a new connection has been created. This callback is called
  /// as soon as connection object is created inside the endpoint, but
  /// before the handshake is done. This callback is optional.
  pub on_conn_created:
    Option<extern "C" fn(tctx: *mut c_void, conn: &mut Connection)>,

  /// Called when the handshake is completed. This callback is optional.
  pub on_conn_established:
    Option<extern "C" fn(tctx: *mut c_void, conn: &mut Connection)>,

  /// Called when the connection is closed. The connection is no longer
  /// accessible after this callback returns. It is a good time to clean up
  /// the connection context. This callback is optional.
  pub on_conn_closed:
    Option<extern "C" fn(tctx: *mut c_void, conn: &mut Connection)>,

  /// Called when the stream is created. This callback is optional.
  pub on_stream_created: Option<
    extern "C" fn(tctx: *mut c_void, conn: &mut Connection, stream_id: u64),
  >,

  /// Called when the stream is readable. This callback is called when either
  /// there are bytes to be read or an error is ready to be collected. This
  /// callback is optional.
  pub on_stream_readable: Option<
    extern "C" fn(tctx: *mut c_void, conn: &mut Connection, stream_id: u64),
  >,

  /// Called when the stream is writable. This callback is optional.
  pub on_stream_writable: Option<
    extern "C" fn(tctx: *mut c_void, conn: &mut Connection, stream_id: u64),
  >,

  /// Called when the stream is closed. The stream is no longer accessible
  /// after this callback returns. It is a good time to clean up the stream
  /// context. This callback is optional.
  pub on_stream_closed: Option<
    extern "C" fn(tctx: *mut c_void, conn: &mut Connection, stream_id: u64),
  >,

  /// Called when client receives a token in NEW_TOKEN frame. This callback
  /// is optional.
  pub on_new_token: Option<
    extern "C" fn(
      tctx: *mut c_void,
      conn: &mut Connection,
      token: *const u8,
      token_len: size_t,
    ),
  >,
}

#[repr(transparent)]
pub struct TransportContext(*mut c_void);

/// cbindgen:no-export
#[repr(C)]
pub struct TransportHandler {
  methods: TransportMethods,
  pub context: TransportContext,
}

impl crate::TransportHandler for TransportHandler {
  fn on_conn_created(&mut self, conn: &mut Connection) {
    if let Some(f) = self.methods.on_conn_created {
      f(self.context.0, conn);
    }
  }

  fn on_conn_established(&mut self, conn: &mut Connection) {
    if let Some(f) = self.methods.on_conn_established {
      f(self.context.0, conn);
    }
  }

  fn on_conn_closed(&mut self, conn: &mut Connection) {
    if let Some(f) = self.methods.on_conn_closed {
      f(self.context.0, conn);
    }
  }

  fn on_stream_created(&mut self, conn: &mut Connection, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_created {
      f(self.context.0, conn, stream_id);
    }
  }

  fn on_stream_readable(&mut self, conn: &mut Connection, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_readable {
      f(self.context.0, conn, stream_id);
    }
  }

  fn on_stream_writable(&mut self, conn: &mut Connection, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_writable {
      f(self.context.0, conn, stream_id);
    }
  }

  fn on_stream_closed(&mut self, conn: &mut Connection, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_closed {
      f(self.context.0, conn, stream_id);
    }
  }

  fn on_new_token(&mut self, conn: &mut Connection, token: Vec<u8>) {
    let token_len = token.len() as size_t;
    let token = token.as_ptr();
    if let Some(f) = self.methods.on_new_token {
      f(self.context.0, conn, token, token_len);
    }
  }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketSendMethods {
  /// Called when the connection is sending packets out.
  /// On success, `on_packets_send()` returns the number of messages sent. If
  /// this is less than count, the connection will retry with a further
  /// `on_packets_send()` call to send the remaining messages. This callback
  /// is mandatory.
  pub on_packets_send: Option<
    extern "C" fn(
      psctx: *mut c_void,
      pkts: *mut PacketOutSpec,
      count: libc::c_uint,
    ) -> libc::c_int,
  >,
}

#[repr(transparent)]
pub struct PacketSendContext(*mut c_void);

/// cbindgen:no-export
#[repr(C)]
pub struct PacketSendHandler {
  methods: PacketSendMethods,
  pub context: PacketSendContext,
}

impl crate::PacketSendHandler for PacketSendHandler {
  fn on_packets_send(
    &self,
    pkts: &[(Vec<u8>, crate::PacketInfo)],
  ) -> Result<usize> {
    let mut pkt_specs: Vec<PacketOutSpec> = Vec::with_capacity(pkts.len());
    let mut iovecs: Vec<IoVector> = Vec::with_capacity(pkts.len());
    let mut src_addrs: Vec<sockaddr_storage> = Vec::with_capacity(pkts.len());
    let mut dst_addrs: Vec<sockaddr_storage> = Vec::with_capacity(pkts.len());

    // Prepare packets to be send
    for (i, (pkt, info)) in pkts.iter().enumerate() {
      let iov = IoVector {
        iov_base: pkt.as_ptr() as *mut c_void,
        iov_len: pkt.len(),
      };
      let mut src_addr: sockaddr_storage = unsafe { mem::zeroed() };
      let src_addr_len = sock_addr_to_c(&info.src, &mut src_addr);
      let mut dst_addr: sockaddr_storage = unsafe { mem::zeroed() };
      let dst_addr_len = sock_addr_to_c(&info.dst, &mut dst_addr);

      iovecs.push(iov);
      src_addrs.push(src_addr);
      dst_addrs.push(dst_addr);

      let pkt_spec = PacketOutSpec {
        iov: &iovecs[i] as *const _ as *mut _,
        iovlen: 1,
        src_addr: &src_addrs[i] as *const _ as *const c_void,
        src_addr_len,
        dst_addr: &dst_addrs[i] as *const _ as *const c_void,
        dst_addr_len,
      };

      pkt_specs.push(pkt_spec);
    }

    // Send packets out
    let send = self.methods.on_packets_send.ok_or(Error::InternalError)?;
    let count = send(
      self.context.0,
      pkt_specs.as_mut_ptr(),
      pkts.len() as libc::c_uint,
    );
    if count >= 0 && count as usize <= pkts.len() {
      Ok(count as usize)
    } else {
      Err(Error::InternalError)
    }
  }
}

fn sock_addr_from_c(
  addr: *const sockaddr,
  addr_len: socklen_t,
) -> Option<SocketAddr> {
  if addr.is_null()
    || usize::try_from(addr_len).ok()? < mem::size_of::<sockaddr>()
  {
    return None;
  }
  let family = unsafe { (&raw const (*addr).sa_family).read_unaligned() };
  match i32::from(family) {
    AF_INET => {
      if addr_len as usize != std::mem::size_of::<sockaddr_in>() {
        return None;
      }
      let in4 = unsafe { addr.cast::<sockaddr_in>().read_unaligned() };

      #[cfg(not(windows))]
      let addr = Ipv4Addr::from(u32::from_be(in4.sin_addr.s_addr));
      #[cfg(windows)]
      let addr = {
        let ip = unsafe { in4.sin_addr.S_un.S_un_b() };
        Ipv4Addr::from([ip.s_b1, ip.s_b2, ip.s_b3, ip.s_b4])
      };

      let port = u16::from_be(in4.sin_port);
      Some(SocketAddrV4::new(addr, port).into())
    }
    AF_INET6 => {
      if addr_len as usize != std::mem::size_of::<sockaddr_in6>() {
        return None;
      }
      let in6 = unsafe { addr.cast::<sockaddr_in6>().read_unaligned() };

      #[cfg(not(windows))]
      let addr = Ipv6Addr::from(in6.sin6_addr.s6_addr);
      #[cfg(windows)]
      let addr = Ipv6Addr::from(*unsafe { in6.sin6_addr.u.Byte() });

      let port = u16::from_be(in6.sin6_port);

      #[cfg(not(windows))]
      let scope_id = in6.sin6_scope_id;
      #[cfg(windows)]
      let scope_id = unsafe { *in6.u.sin6_scope_id() };

      Some(
        SocketAddrV6::new(
          addr,
          port,
          u32::from_be(in6.sin6_flowinfo),
          scope_id,
        )
        .into(),
      )
    }
    _ => None,
  }
}

fn sock_addr_to_c(addr: &SocketAddr, out: &mut sockaddr_storage) -> socklen_t {
  let sin_port = addr.port().to_be();

  match addr {
    SocketAddr::V4(addr) => unsafe {
      let sa_len = std::mem::size_of::<sockaddr_in>();
      let out_in = out as *mut _ as *mut sockaddr_in;
      let s_addr = u32::from_ne_bytes(addr.ip().octets());

      #[cfg(not(windows))]
      let sin_addr = in_addr { s_addr };
      #[cfg(windows)]
      let sin_addr = {
        let mut s_un = std::mem::zeroed::<in_addr_S_un>();
        *s_un.S_addr_mut() = s_addr;
        in_addr { S_un: s_un }
      };

      *out_in = sockaddr_in {
        sin_family: AF_INET as sa_family_t,
        sin_addr,
        #[cfg(any(
          target_os = "macos",
          target_os = "ios",
          target_os = "freebsd"
        ))]
        sin_len: sa_len as u8,
        sin_port,
        sin_zero: std::mem::zeroed(),
      };
      sa_len as socklen_t
    },

    SocketAddr::V6(addr) => unsafe {
      let sa_len = std::mem::size_of::<sockaddr_in6>();
      let out_in6 = out as *mut _ as *mut sockaddr_in6;

      #[cfg(not(windows))]
      let sin6_addr = in6_addr {
        s6_addr: addr.ip().octets(),
      };
      #[cfg(windows)]
      let sin6_addr = {
        let mut u = std::mem::zeroed::<in6_addr_u>();
        *u.Byte_mut() = addr.ip().octets();
        in6_addr { u }
      };

      #[cfg(windows)]
      let u = {
        let mut u = std::mem::zeroed::<SOCKADDR_IN6_LH_u>();
        *u.sin6_scope_id_mut() = addr.scope_id();
        u
      };

      *out_in6 = sockaddr_in6 {
        sin6_family: AF_INET6 as sa_family_t,
        sin6_addr,
        #[cfg(any(
          target_os = "macos",
          target_os = "ios",
          target_os = "freebsd"
        ))]
        sin6_len: sa_len as u8,
        sin6_port: sin_port,
        sin6_flowinfo: addr.flowinfo().to_be(),

        #[cfg(not(windows))]
        sin6_scope_id: addr.scope_id(),
        #[cfg(windows)]
        u,
      };
      sa_len as socklen_t
    },
  }
}

/// Meta information of an incoming packet.
#[repr(C)]
pub struct PacketInfo {
  src: *const sockaddr,
  src_len: socklen_t,
  dst: *const sockaddr,
  dst_len: socklen_t,
}

impl TryFrom<&PacketInfo> for crate::PacketInfo {
  type Error = ();
  fn try_from(info: &PacketInfo) -> std::result::Result<Self, ()> {
    Ok(crate::PacketInfo {
      src: sock_addr_from_c(info.src, info.src_len).ok_or(())?,
      dst: sock_addr_from_c(info.dst, info.dst_len).ok_or(())?,
      time: Instant::now(),
      ecn_codepoint: crate::EcnCodepoint::NotEct,
    })
  }
}

/// Data and meta information of an outgoing packet.
#[repr(C)]
pub struct PacketOutSpec {
  iov: *const IoVector,
  iovlen: size_t,
  src_addr: *const c_void,
  src_addr_len: socklen_t,
  dst_addr: *const c_void,
  dst_addr_len: socklen_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectionIdGeneratorMethods {
  /// Generate a new CID
  pub generate: Option<extern "C" fn(gctx: *mut c_void) -> ConnectionId>,

  /// Return the length of a CID
  pub cid_len: Option<extern "C" fn(gctx: *mut c_void) -> u8>,
}

#[repr(transparent)]
pub struct ConnectionIdGeneratorContext(*mut c_void);

/// cbindgen:no-export
#[repr(C)]
pub struct ConnectionIdGenerator {
  generate: extern "C" fn(*mut c_void) -> ConnectionId,
  length: usize,
  pub context: ConnectionIdGeneratorContext,
}

impl crate::ConnectionIdGenerator for ConnectionIdGenerator {
  /// Generate a new CID
  fn generate(&mut self) -> ConnectionId {
    let id = (self.generate)(self.context.0);
    if self.length > id.data.len() || usize::from(id.len) != self.length {
      return ConnectionId::default();
    }
    ConnectionId::new(&id.data[..self.length])
  }

  /// Return the length of a CID
  fn cid_len(&self) -> usize {
    self.length
  }
}

/// Extract the header form, version and destination connection id from the
/// QUIC packet.
#[unsafe(no_mangle)]
pub extern "C" fn quic_packet_header_info(
  buf: *mut u8,
  buf_len: size_t,
  dcid_len: u8,
  long_header: *mut bool,
  version: *mut u32,
  dcid: *mut ConnectionId,
) -> c_int {
  if long_header.is_null() || version.is_null() || dcid.is_null() {
    return Error::InvalidPacket.to_errno() as c_int;
  }
  let Some(buf) = (unsafe { read_slice(buf, buf_len) }) else {
    return -1;
  };

  match crate::PacketHeader::header_info(buf, dcid_len as usize) {
    Ok((long, ver, cid)) => {
      unsafe {
        long_header.write_unaligned(long);
        version.write_unaligned(ver);
        dcid.write_unaligned(cid);
      }
      0
    }
    Err(e) => e.to_errno() as i32,
  }
}

/// Create default config for HTTP3.
#[unsafe(no_mangle)]
pub extern "C" fn http3_config_new() -> *mut Http3Config {
  match Http3Config::new() {
    Ok(c) => Box::into_raw(Box::new(c)),
    Err(_) => ptr::null_mut(),
  }
}

/// Destroy the HTTP3 config.
#[unsafe(no_mangle)]
pub extern "C" fn http3_config_free(config: *mut Http3Config) {
  if !config.is_null() {
    unsafe {
      drop(Box::from_raw(config));
    }
  }
}

/// Set the `SETTINGS_MAX_FIELD_SECTION_SIZE` setting.
/// By default no limit is enforced.
#[unsafe(no_mangle)]
pub extern "C" fn http3_config_set_max_field_section_size(
  config: &mut Http3Config,
  v: u64,
) {
  config.set_max_field_section_size(v);
}

/// Set the `SETTINGS_QPACK_MAX_TABLE_CAPACITY` setting.
/// The default value is `0`.
#[unsafe(no_mangle)]
pub extern "C" fn http3_config_set_qpack_max_table_capacity(
  config: &mut Http3Config,
  v: u64,
) {
  config.set_qpack_max_table_capacity(v);
}

/// Set the `SETTINGS_QPACK_BLOCKED_STREAMS` setting.
/// The default value is `0`.
#[unsafe(no_mangle)]
pub extern "C" fn http3_config_set_qpack_blocked_streams(
  config: &mut Http3Config,
  v: u64,
) {
  config.set_qpack_blocked_streams(v);
}

/// Create an HTTP/3 connection using the given QUIC connection. It also
/// initiate the HTTP/3 handshake by opening all control streams and sending
/// the local settings.
#[unsafe(no_mangle)]
pub extern "C" fn http3_conn_new(
  quic_conn: &mut Connection,
  config: &mut Http3Config,
) -> *mut Http3Connection {
  match Http3Connection::new_with_quic_conn(quic_conn, config) {
    Ok(c) => Box::into_raw(Box::new(c)),
    Err(_) => ptr::null_mut(),
  }
}

/// Destroy the HTTP/3 connection.
#[unsafe(no_mangle)]
pub extern "C" fn http3_conn_free(conn: *mut Http3Connection) {
  if !conn.is_null() {
    unsafe {
      drop(Box::from_raw(conn));
    }
  }
}

/// Send goaway with the given id.
#[unsafe(no_mangle)]
pub extern "C" fn http3_send_goaway(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  id: u64,
) -> i64 {
  match conn.send_goaway(quic_conn, id) {
    Ok(()) => 0,
    Err(e) => e.to_errno() as i64,
  }
}

/// Set HTTP/3 connection events handler.
#[unsafe(no_mangle)]
pub extern "C" fn http3_conn_set_events_handler(
  conn: &mut Http3Connection,
  methods: *const Http3Methods,
  context: Http3Context,
) {
  let Some(&methods) = (unsafe { methods.as_ref() }) else {
    return;
  };
  let handler = Http3Handler { methods, context };
  conn.set_events_handler(Arc::new(handler));
}

/// Process HTTP/3 settings.
#[unsafe(no_mangle)]
pub extern "C" fn http3_for_each_setting(
  conn: &Http3Connection,
  cb: Option<
    extern "C" fn(identifier: u64, value: u64, argp: *mut c_void) -> c_int,
  >,
  argp: *mut c_void,
) -> c_int {
  let Some(cb) = cb else {
    return -1;
  };
  match conn.peer_raw_settings() {
    Some(raw) => {
      for setting in raw {
        let rc = cb(setting.0, setting.1, argp);

        if rc != 0 {
          return rc;
        }
      }
      0
    }

    None => -1,
  }
}

/// Process internal events of all streams of the specified HTTP/3 connection.
#[unsafe(no_mangle)]
pub extern "C" fn http3_conn_process_streams(
  conn: *mut Http3Connection,
  quic_conn: *mut Connection,
) -> c_int {
  if conn.is_null() || quic_conn.is_null() {
    return -1;
  }
  loop {
    let next = unsafe { (*conn).next_notification(&mut *quic_conn) };
    match next {
      Ok(Some(notify)) => notify(),
      Ok(None) => return 0,
      Err(error) => return error.to_errno() as c_int,
    }
  }
}

/// Process HTTP/3 headers.
#[unsafe(no_mangle)]
pub extern "C" fn http3_for_each_header(
  headers: &Http3Headers,
  cb: Option<
    extern "C" fn(
      name: *const u8,
      name_len: size_t,
      value: *const u8,
      value_len: size_t,
      argp: *mut c_void,
    ) -> c_int,
  >,
  argp: *mut c_void,
) -> c_int {
  let Some(cb) = cb else {
    return -1;
  };
  for h in headers.as_ref() {
    let rc = cb(
      h.name().as_ptr(),
      h.name().len(),
      h.value().as_ptr(),
      h.value().len(),
      argp,
    );
    if rc != 0 {
      return rc;
    }
  }

  0
}

/// Return true if all the data has been read from the stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_stream_read_finished(
  conn: &mut Connection,
  stream_id: u64,
) -> bool {
  conn.stream_finished(stream_id)
}

/// Create a new HTTP/3 request stream.
/// On success the stream ID is returned.
#[unsafe(no_mangle)]
pub extern "C" fn http3_stream_new(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
) -> i64 {
  match conn.stream_new_with_priority(quic_conn, &Http3Priority::default()) {
    Ok(v) => v as i64,
    Err(e) => e.to_errno() as i64,
  }
}

/// Create a new HTTP/3 request stream with the given priority.
/// On success the stream ID is returned.
#[unsafe(no_mangle)]
pub extern "C" fn http3_stream_new_with_priority(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  priority: &Http3Priority,
) -> i64 {
  match conn.stream_new_with_priority(quic_conn, priority) {
    Ok(v) => v as i64,
    Err(e) => e.to_errno() as i64,
  }
}

/// Close the given HTTP/3 stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_stream_close(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
) -> c_int {
  match conn.stream_close(quic_conn, stream_id) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Set priority for an HTTP/3 stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_stream_set_priority(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
  priority: &Http3Priority,
) -> c_int {
  match conn.stream_set_priority(quic_conn, stream_id, priority) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

#[repr(C)]
pub struct Header {
  name: *mut u8,
  name_len: usize,
  value: *mut u8,
  value_len: usize,
}

/// Send HTTP/3 request or response headers on the given stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_send_headers(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
  headers: *const Header,
  headers_len: size_t,
  fin: bool,
) -> c_int {
  let Some(h3_headers) = (unsafe { headers_from_ptr(headers, headers_len) })
  else {
    return h3::Http3Error::MessageError.to_errno() as c_int;
  };

  match conn.send_headers(quic_conn, stream_id, &h3_headers, fin) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Send HTTP/3 request or response body on the given stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_send_body(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
  body: *const u8,
  body_len: size_t,
  fin: bool,
) -> ssize_t {
  let Some(body) = (unsafe { read_slice(body, body_len) }) else {
    return h3::Http3Error::MessageError.to_errno();
  };
  match conn.send_body(quic_conn, stream_id, Bytes::copy_from_slice(body), fin)
  {
    Ok(v) => v as ssize_t,
    Err(e) => e.to_errno(),
  }
}

/// Read request/response body from the given stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_recv_body(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
  out: *mut u8,
  out_len: size_t,
) -> ssize_t {
  unsafe {
    read_output(
      out,
      out_len,
      h3::Http3Error::MessageError.to_errno(),
      |bytes| {
        conn
          .recv_body(quic_conn, stream_id, bytes)
          .map_err(|error| error.to_errno())
      },
    )
  }
}

/// Parse HTTP/3 priority data.
#[unsafe(no_mangle)]
pub extern "C" fn http3_parse_extensible_priority(
  priority: *const u8,
  priority_len: size_t,
  parsed: *mut Http3Priority,
) -> c_int {
  let Some(priority) = (unsafe { read_slice(priority, priority_len) }) else {
    return h3::Http3Error::MessageError.to_errno() as c_int;
  };

  match Http3Priority::try_from(priority) {
    Ok(v) => {
      if parsed.is_null() {
        return h3::Http3Error::MessageError.to_errno() as c_int;
      }
      unsafe { parsed.write_unaligned(v) };
      0
    }
    Err(e) => e.to_errno() as c_int,
  }
}

/// Send a PRIORITY_UPDATE frame on the control stream with specified
/// request stream ID and priority.
#[unsafe(no_mangle)]
pub extern "C" fn http3_send_priority_update_for_request(
  conn: &mut Http3Connection,
  quic_conn: &mut Connection,
  stream_id: u64,
  priority: &Http3Priority,
) -> c_int {
  match conn.send_priority_update_for_request(quic_conn, stream_id, priority) {
    Ok(()) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Take the last PRIORITY_UPDATE for the given stream.
#[unsafe(no_mangle)]
pub extern "C" fn http3_take_priority_update(
  conn: &mut Http3Connection,
  prioritized_element_id: u64,
  cb: Option<
    extern "C" fn(
      priority_field_value: *const u8,
      priority_field_value_len: size_t,
      argp: *mut c_void,
    ) -> c_int,
  >,
  argp: *mut c_void,
) -> c_int {
  let Some(cb) = cb else {
    return -1;
  };
  match conn.take_priority_update(prioritized_element_id) {
    Ok(priority) => {
      let rc = cb(priority.as_ptr(), priority.len(), argp);
      if rc != 0 {
        return rc;
      }
      0
    }

    Err(e) => e.to_errno() as c_int,
  }
}

/// Convert HTTP/3 header.
unsafe fn headers_from_ptr<'a>(
  ptr: *const Header,
  len: size_t,
) -> Option<Vec<h3::HeaderRef<'a>>> {
  let headers = unsafe { read_slice(ptr, len) }?;
  headers
    .iter()
    .map(|header| {
      let name = unsafe { read_slice(header.name, header.name_len) }?;
      let value = unsafe { read_slice(header.value, header.value_len) }?;
      Some(h3::HeaderRef::new(name, value))
    })
    .collect()
}

/// Set logger.
/// `cb` is a callback function that will be called for each log message.
/// `data` is a '\n' terminated log message and `argp` is user-defined data that
/// will be passed to the callback.
/// `level` is a case-insensitive string used for specifying the log level. Valid
/// values are "OFF", "ERROR", "WARN", "INFO", "DEBUG", and "TRACE". If its value
/// is NULL or invalid, the default log level is "OFF".
#[unsafe(no_mangle)]
pub extern "C" fn quic_set_logger(
  cb: Option<
    extern "C" fn(data: *const u8, data_len: size_t, argp: *mut c_void),
  >,
  argp: *mut c_void,
  level: *const c_char,
) {
  let Some(cb) = cb else {
    return;
  };
  let argp = atomic::AtomicPtr::new(argp);
  let logger = Box::new(LogWriter { cb, argp });
  if log::set_boxed_logger(logger).is_err() {
    return;
  }

  let level = unsafe { read_text(level) };
  log::set_max_level(
    log::LevelFilter::from_str(&level).unwrap_or(log::LevelFilter::Off),
  );
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Http3Methods {
  /// Called when the stream got headers.
  pub on_stream_headers: Option<
    extern "C" fn(
      ctx: *mut c_void,
      stream_id: u64,
      headers: &Http3Headers,
      fin: bool,
    ),
  >,

  /// Called when the stream has buffered data to read.
  pub on_stream_data: Option<extern "C" fn(ctx: *mut c_void, stream_id: u64)>,

  /// Called when the stream is finished.
  pub on_stream_finished:
    Option<extern "C" fn(ctx: *mut c_void, stream_id: u64)>,

  /// Called when a stream is reset locally or by its peer.
  pub on_stream_reset:
    Option<extern "C" fn(ctx: *mut c_void, stream_id: u64, error_code: u64)>,

  /// Called when the stream priority is updated.
  pub on_stream_priority_update:
    Option<extern "C" fn(ctx: *mut c_void, stream_id: u64)>,

  /// Called when the connection receives a GOAWAY frame from the peer.
  pub on_conn_goaway: Option<extern "C" fn(ctx: *mut c_void, stream_id: u64)>,
}

#[repr(transparent)]
pub struct Http3Context(pub(crate) *mut c_void);

#[repr(C)]
pub struct Http3Handler {
  methods: Http3Methods,
  pub context: Http3Context,
}

unsafe impl Send for Http3Handler {}

unsafe impl Sync for Http3Handler {}

impl crate::h3::Http3Handler for Http3Handler {
  fn on_stream_headers(&self, stream_id: u64, ev: &mut Http3Event) {
    if let Some(f) = self.methods.on_stream_headers {
      let (headers, fin) = match ev {
        Http3Event::Headers { headers, fin } => {
          (Http3Headers { headers }, *fin)
        }
        _ => unreachable!(),
      };

      f(self.context.0, stream_id, &headers, fin);
    }
  }

  fn on_stream_data(&self, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_data {
      f(self.context.0, stream_id);
    }
  }

  fn on_stream_finished(&self, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_finished {
      f(self.context.0, stream_id);
    }
  }

  fn on_stream_reset(&self, stream_id: u64, error_code: u64) {
    if let Some(f) = self.methods.on_stream_reset {
      f(self.context.0, stream_id, error_code);
    }
  }

  fn on_stream_priority_update(&self, stream_id: u64) {
    if let Some(f) = self.methods.on_stream_priority_update {
      f(self.context.0, stream_id);
    }
  }

  fn on_conn_goaway(&self, stream_id: u64) {
    if let Some(f) = self.methods.on_conn_goaway {
      f(self.context.0, stream_id);
    }
  }
}

/// Set peer context for the specified path.
#[unsafe(no_mangle)]
pub extern "C" fn quic_path_set_peer_context(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
  data: *mut c_void,
) -> c_int {
  let Some(local_addr) = sock_addr_from_c(local, local_len) else {
    return -1;
  };
  let Some(remote_addr) = sock_addr_from_c(remote, remote_len) else {
    return -1;
  };
  match conn.set_path_peer_context(local_addr, remote_addr, Context(data)) {
    Ok(_) => 0,
    Err(e) => e.to_errno() as c_int,
  }
}

/// Get peer context for the specified path.
#[unsafe(no_mangle)]
pub extern "C" fn quic_path_peer_context(
  conn: &mut Connection,
  local: *const sockaddr,
  local_len: socklen_t,
  remote: *const sockaddr,
  remote_len: socklen_t,
) -> *mut c_void {
  let Some(local_addr) = sock_addr_from_c(local, local_len) else {
    return ptr::null_mut();
  };
  let Some(remote_addr) = sock_addr_from_c(remote, remote_len) else {
    return ptr::null_mut();
  };
  match conn.path_peer_context(local_addr, remote_addr) {
    Ok(Some(v)) => v
      .downcast_mut::<Context>()
      .map_or(ptr::null_mut(), |context| context.0),
    _ => ptr::null_mut(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn published_tls_settings_are_immutable() {
    let pointer = quic_tls_config_new();
    let handle = unsafe { pointer.as_ref() }.unwrap();
    let protocols = [c"h3".as_ptr()];
    assert_eq!(
      quic_tls_config_set_application_protos(handle, protocols.as_ptr(), 1),
      0
    );
    let first = handle.share().unwrap();
    assert!(Arc::ptr_eq(&first, &handle.share().unwrap()));
    drop(first);
    assert_ne!(
      quic_tls_config_set_application_protos(handle, protocols.as_ptr(), 1),
      0
    );
    let retained = handle.share().unwrap();
    quic_tls_config_free(pointer);
    assert!(retained.new_session(Some("example.test")).is_ok());
  }

  #[test]
  fn application_protocols() {
    let protocols = [c"h3".as_ptr(), c"http/0.9".as_ptr()];
    assert_eq!(
      unsafe { convert_application_protos(protocols.as_ptr(), 2) },
      Some(vec![b"h3".to_vec(), b"http/0.9".to_vec()])
    );
    let invalid = [c"h3".as_ptr(), ptr::null()];
    assert!(
      unsafe { convert_application_protos(invalid.as_ptr(), 2) }.is_none()
    );
    assert!(unsafe { read_slice::<u8>(ptr::null(), 1) }.is_none());
    assert_eq!(unsafe { read_slice::<u8>(ptr::null(), 0) }, Some(&[][..]));
  }

  #[test]
  fn validate_address_before_reading() {
    assert_eq!(sock_addr_from_c(ptr::null(), 0), None);
    for address in ["127.0.0.1:443", "[::1]:443"] {
      let address = address.parse().unwrap();
      let mut storage: sockaddr_storage = unsafe { mem::zeroed() };
      let length = sock_addr_to_c(&address, &mut storage);
      let pointer = (&raw const storage).cast();
      assert_eq!(sock_addr_from_c(pointer, length - 1), None);
      assert_eq!(sock_addr_from_c(pointer, length), Some(address));
    }
  }

  #[test]
  fn reject_overlong_identifiers() {
    let mut packet = [0u8; 32];
    assert!(crate::PacketHeader::header_info(&packet, 21).is_err());
    packet[0] = 128;
    packet[5] = 21;
    assert!(crate::PacketHeader::header_info(&packet, 0).is_err());
  }

  #[test]
  fn copy_only_successfully_read_bytes() {
    let mut bytes = [9u8; 8];
    unsafe {
      assert_eq!(read_output(ptr::null_mut(), 8, -1, |_| Ok(0)), -1);
      assert_eq!(read_output(bytes.as_mut_ptr(), 8, -1, |_| Err(-5)), -5);
      assert_eq!(bytes, [9; 8]);
      assert_eq!(
        read_output(bytes.as_mut_ptr(), 8, -1, |output| {
          output[..2].copy_from_slice(&[1, 2]);
          Ok(2)
        }),
        2
      );
      assert_eq!(bytes, [1, 2, 9, 9, 9, 9, 9, 9]);
    }
    assert!(!check_connection_error(
      None,
      ptr::null_mut(),
      ptr::null_mut(),
      ptr::null_mut(),
      ptr::null_mut()
    ));
  }
}
