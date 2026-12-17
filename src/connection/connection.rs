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

//! Implementation of QUIC protocol.

mod constants;

#[cfg(test)]
use crate::connection::constants::tests::FOUR_BYTE_GAP_PACKET_SPACING;
use std::any::Any;
use std::cell::RefCell;
use std::cmp;
use std::collections::VecDeque;
use std::mem;
use std::net::SocketAddr;
use std::rc::Rc;
use std::time;

use bytes::Bytes;
use enumflags2::BitFlags;
use enumflags2::bitflags;
use log::*;
use strum::IntoEnumIterator;

use self::ConnectionFlags::*;
use self::cid::ConnectionIdItem;
use self::space::BufferFlags;
use self::space::BufferType;
use self::space::SpaceId;
use self::stream::SendBuf;
use self::stream::Stream;
use self::stream::StreamIter;
use self::timer::Timer;
use crate::Config;
use crate::ConnectionId;
use crate::ConnectionIdGenerator;
use crate::ConnectionQueues;
use crate::EcnCodepoint;
use crate::Event;
use crate::EventQueue;
use crate::FourTuple;
use crate::FourTupleIter;
use crate::MultipathConfig;
use crate::PacketInfo;
use crate::PathEvent;
use crate::RecoveryConfig;
use crate::Result;
use crate::Shutdown;
use crate::codec::Decoder;
use crate::codec::Encoder;
use crate::error::ConnectionError;
use crate::error::Error;
use crate::frame;
use crate::frame::Frame;
use crate::multipath_scheduler::*;
use crate::packet;
use crate::packet::PacketHeader;
use crate::packet::PacketType;
#[cfg(feature = "qlog")]
use crate::qlog;
#[cfg(feature = "qlog")]
use crate::qlog::events;
use crate::tls;
use crate::tls::Level;
use crate::tls::TlsSession;
use crate::token::AddressToken;
use crate::token::ResetToken;
use crate::trans_param::TransportParams;

/// A QUIC connection.
pub struct Connection {
  /// QUIC version used for the connection.
  version: u32,

  /// Connection Identifiers.
  cids: cid::ConnectionIdMgr,

  /// Packet number spaces.
  spaces: space::PacketNumSpaceMap,

  /// The path manager.
  paths: path::PathMap,

  /// Multipath scheduler for MPQUIC
  multipath_scheduler: Option<Box<dyn MultipathScheduler>>,

  /// Config for multipath scheduler
  multipath_conf: MultipathConfig,

  /// When true (client only), omit SCID in Initial packet headers.
  omit_client_initial_scid: bool,
  initial_peer_id: Option<ConnectionId>,

  /// The stream manager.
  streams: stream::StreamMap,

  /// TLS session.
  tls_session: TlsSession,

  /// The crypto streams for Initial/Handshake/1RTT level, each of which
  /// starts at an offset of 0.
  crypto_streams: Rc<RefCell<CryptoStreams>>,

  /// Raw packets that were received before decryption keys are available.
  undecryptable_packets: UndecryptablePackets,

  /// Peer transport parameters.
  peer_transport_params: TransportParams,
  session_parameters: Option<Box<TransportParams>>,
  early_stream_protocol: Option<Box<[u8]>>,
  early_datagram_limit: Option<usize>,

  /// Local transport parameters.
  local_transport_params: TransportParams,

  /// Recovery and congestion control configurations.
  recovery_conf: RecoveryConfig,

  /// Error to be sent to the peer in a CONNECTION_CLOSE frame.
  local_error: Option<ConnectionError>,

  /// Error received from the peer in a CONNECTION_CLOSE frame.
  peer_error: Option<ConnectionError>,

  /// Various connection timers.
  timers: timer::TimerTable,

  /// Various connection states.
  flags: BitFlags<ConnectionFlags>,

  /// Various connection metrics.
  stats: ConnectionStats,
  failed_authentications: u64,

  /// Original destination connection ID created by the client.
  odcid: Option<ConnectionId>,

  /// Retry source connection ID from server.
  rscid: Option<ConnectionId>,

  /// For client, it is the received address token from server;
  /// For server, it is the resume address token to issue to the client.
  token: Option<Vec<u8>>,

  /// Internal Identifier of connection on the Endpoint.
  index: Option<u64>,

  /// Events to be sent to the endpoint.
  events: EventQueue,

  /// Status observed by the endpoint.
  queues: Option<Rc<RefCell<ConnectionQueues>>>,

  /// User context for the connection.
  context: Option<Box<dyn Any + Send + Sync>>,

  /// Qlog writer
  #[cfg(feature = "qlog")]
  qlog: Option<qlog::QlogWriter>,

  last_activity_time: time::Instant,

  network_idle_timeout: Option<time::Duration>,

  idle_activity_time: Option<time::Instant>,

  pending_initial_plaintext: Option<InitialPlaintext>,

  close_packet_types: Option<VecDeque<PacketType>>,

  is_close_frame_deferred: bool,

  /// Unique trace id for debug logging
  trace_id: String,
}

fn adjust_client_idle_timeout(timeout: time::Duration) -> time::Duration {
  if timeout > crate::CLIENT_IDLE_TIMEOUT_MARGIN {
    timeout - crate::CLIENT_IDLE_TIMEOUT_MARGIN
  } else {
    timeout
  }
}

pub(crate) fn copy_session_without_early_data(
  mut buf: &[u8],
  copy_tls_session: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
  let session_length =
    usize::try_from(buf.read_u64()?).map_err(|_| Error::BufferTooShort)?;
  let session_bytes = buf.read(session_length)?;
  let parameters_length = buf.read_u64()?;
  let parameters_bytes = buf.read(
    usize::try_from(parameters_length).map_err(|_| Error::BufferTooShort)?,
  )?;
  if !buf.is_empty() {
    return Err(Error::InvalidOperation("trailing session data".into()));
  }
  let copied = copy_tls_session(&session_bytes)?;
  let mut session =
    Vec::with_capacity(16 + copied.len() + parameters_bytes.len());

  session.extend_from_slice(&(copied.len() as u64).to_be_bytes());
  session.extend_from_slice(&copied);
  session.extend_from_slice(&parameters_length.to_be_bytes());
  session.extend_from_slice(&parameters_bytes);

  Ok(session)
}

impl Connection {
  /// Create a new QUIC client connection
  #[doc(hidden)]
  pub fn new_client(
    scid: &ConnectionId,
    local: SocketAddr,
    remote: SocketAddr,
    server_name: Option<&str>,
    conf: &Config,
  ) -> Result<Self> {
    if conf.omit_client_initial_scid() && !scid.is_empty() {
      return Err(Error::InvalidConfig(
        "unexpected initial source connection ID".into(),
      ));
    }
    let address;
    let name = match server_name {
      Some("") => return Err(Error::TlsFail("empty server name".into())),
      Some(name) => name,
      None => {
        address = remote.ip().to_string();
        &address
      }
    };
    Connection::new(scid, local, remote, Some(name), None, conf)
  }

  /// Create a new QUIC connection
  ///
  /// The `scid` is the local cid for the connection.
  /// The `addr_token` is optional and used to create the server connection. It
  /// is extracted from Initial packet with Token sent by the client connection.
  fn new(
    scid: &ConnectionId,
    local: SocketAddr,
    remote: SocketAddr,
    server_name: Option<&str>,
    addr_token: Option<&AddressToken>,
    conf: &Config,
  ) -> Result<Self> {
    let trace_id = format!("CLIENT-{}", scid);

    let path = path::Path::new(local, remote, true, &conf.recovery, &trace_id);

    let cid_limit = conf.local_transport_params.active_conn_id_limit as usize;
    let paths = path::PathMap::new(path, cid_limit);

    let active_pid = paths.get_active_path_id()?;
    let reset_token = None;
    let cids =
      cid::ConnectionIdMgr::new(cid_limit, scid, active_pid, reset_token);

    let mut streams = stream::StreamMap::new(
      conf.max_connection_window,
      conf.max_stream_window,
      stream::StreamTransportParams::from(&conf.local_transport_params),
    );
    streams.set_trace_id(&trace_id);

    let mut tls_session = conf.new_tls_session(server_name)?;

    if let Some(tls_config_selector) = &conf.tls_config_selector {
      tls_session.set_config_selector(tls_config_selector.clone());
    }
    tls_session.set_trace_id(&trace_id);

    let mut conn = Connection {
      version: crate::QUIC_VERSION_V1,
      cids,
      spaces: space::PacketNumSpaceMap::new(),
      paths,
      multipath_scheduler: None,
      multipath_conf: conf.multipath.clone(),
      omit_client_initial_scid: conf.omit_client_initial_scid(),
      initial_peer_id: None,
      streams,
      tls_session,
      crypto_streams: Rc::new(RefCell::new(CryptoStreams::new())),
      undecryptable_packets: UndecryptablePackets::new(
        conf.max_undecryptable_packets,
      ),
      peer_transport_params: TransportParams::default(),
      session_parameters: None,
      early_stream_protocol: None,
      early_datagram_limit: None,
      local_transport_params: conf.local_transport_params.clone(),
      recovery_conf: conf.recovery.clone(),
      local_error: None,
      peer_error: None,
      timers: timer::TimerTable::default(),
      flags: BitFlags::default(),
      stats: ConnectionStats::default(),
      failed_authentications: 0,
      odcid: None,
      rscid: None,
      token: None,
      index: None,
      events: EventQueue::default(),
      queues: None,
      context: None,
      #[cfg(feature = "qlog")]
      qlog: None,
      last_activity_time: time::Instant::now(),
      network_idle_timeout: None,
      idle_activity_time: None,
      pending_initial_plaintext: None,
      close_packet_types: None,
      is_close_frame_deferred: false,
      trace_id,
    };

    let write_method = conn.get_write_method();
    conn.tls_session.set_write_method(write_method);

    // When advertising the enable_multipath transport parameter, the
    // endpoint MUST use non-zero source and destination CIDs.
    if conn.cids.zero_length_scid() || conn.cids.zero_length_dcid() {
      conn.local_transport_params.enable_multipath = false;
    }

    // Always advertise initial_source_connection_id (can be zero-length).
    conn.local_transport_params.initial_source_connection_id =
      Some(conn.cids.get_scid(0)?.cid);
    if let Some(addr_token) = addr_token {
      conn
        .local_transport_params
        .original_destination_connection_id = addr_token.odcid;
      conn.local_transport_params.retry_source_connection_id = addr_token.rscid;
      conn.flags.insert(DidRetry);
    }
    conn.local_transport_params.stateless_reset_token = reset_token;
    conn.set_transport_params()?;

    // Generate the client's original DCID using configured cid_len.
    let dcid = crate::RandomConnectionIdGenerator::new(
      conf
        .cid_len
        .max(constants::cid::MINIMUM_INITIAL_DESTINATION_LENGTH),
    )
    .generate();
    let reset_token = conn.peer_transport_params.stateless_reset_token;
    conn.set_initial_dcid(dcid, reset_token, active_pid)?;

    conn
      .tls_session
      .derive_initial_secrets(&dcid, conn.version)?;
    conn.flags.insert(DerivedInitialSecrets);

    if !conf.max_handshake_timeout.is_zero() {
      conn.timers.set(
        Timer::Handshake,
        time::Instant::now()
          .checked_add(conf.max_handshake_timeout)
          .ok_or_else(|| {
            Error::InvalidConfig("handshake timeout out of range".into())
          })?,
      );
    }

    if !conf.max_idle_timeout_before_handshake.is_zero() {
      conn.network_idle_timeout = Some(adjust_client_idle_timeout(
        conf.max_idle_timeout_before_handshake,
      ));
      conn.restart_idle_timer(time::Instant::now());
    }

    Ok(conn)
  }

  /// Configure the given session data for resumption.
  pub fn set_session(&mut self, mut buf: &[u8]) -> Result<()> {
    let session_length =
      usize::try_from(buf.read_u64()?).map_err(|_| Error::BufferTooShort)?;
    let session_bytes = buf.read(session_length)?;
    let parameters_length =
      usize::try_from(buf.read_u64()?).map_err(|_| Error::BufferTooShort)?;
    let parameters = buf.read(parameters_length)?;
    let (peer_parameters, _) = TransportParams::decode(&parameters)?;
    if !buf.is_empty()
      || self.flags.contains(InitiatedClientHandshake)
      || self.flags.contains(AppliedPeerTransportParams)
    {
      return Err(Error::InvalidOperation(
        "invalid session data or handshake state".into(),
      ));
    }
    if let Some(token) = &self.token
      && !self.check_initial_token_fits(
        token.len(),
        self.dcid()?,
        Some(&peer_parameters),
      )
    {
      return Err(Error::InvalidToken);
    }
    self.tls_session.set_session(&session_bytes)?;
    self.session_parameters = Some(Box::new(peer_parameters));

    Ok(())
  }

  fn check_initial_token_fits(
    &self,
    token_length: usize,
    destination: ConnectionId,
    parameters: Option<&TransportParams>,
  ) -> bool {
    let Some(source) = self.local_transport_params.initial_source_connection_id
    else {
      return false;
    };
    let Some(tag_length) = self.tls_session.get_overhead(Level::Initial) else {
      return false;
    };
    let overhead = constants::cid::LONG_HEADER_FIXED_LENGTH
      + source.len()
      + destination.len()
      + crate::codec::encode_varint_len(token_length as u64)
      + crate::LENGTH_FIELD_LEN
      + crate::constants::packet::MAX_PKT_NUM_LEN
      + tag_length
      + frame::MAX_CRYPTO_OVERHEAD;
    token_length
      < self
        .initial_datagram_size(parameters)
        .saturating_sub(overhead)
  }

  /// Set address token used by the client connection.
  pub fn set_token(&mut self, token: Vec<u8>) -> Result<()> {
    if self.flags.contains(InitiatedClientHandshake) {
      return Err(Error::InvalidOperation("handshake already started".into()));
    }
    if !self.check_initial_token_fits(
      token.len(),
      self.dcid()?,
      self.session_parameters.as_deref(),
    ) {
      return Err(Error::InvalidToken);
    }
    self.token = Some(token);
    Ok(())
  }

  /// Set keylog output to the given [`writer`]
  ///
  /// [`Writer`]: https://doc.rust-lang.org/std/io/trait.Write.html
  pub fn set_keylog(&mut self, writer: Box<dyn std::io::Write + Send + Sync>) {
    self.tls_session.set_keylog(writer);
  }

  #[cfg(feature = "qlog")]
  pub fn finish_qlog(&mut self) -> Result<()> {
    if let Some(writer) = self.qlog.take() {
      writer.finish()?;
    }
    Ok(())
  }

  /// Set qlog output to the given [`writer`]
  ///
  /// [`Writer`]: https://doc.rust-lang.org/std/io/trait.Write.html
  #[cfg(feature = "qlog")]
  pub fn set_qlog(
    &mut self,
    writer: Box<dyn std::io::Write + Send + Sync>,
    title: String,
    description: String,
  ) -> Result<()> {
    self.finish_qlog()?;
    let reference = time::SystemTime::now()
      .duration_since(time::UNIX_EPOCH)
      .ok();
    let trace = qlog::TraceSeq::new(
      Some(title.to_string()),
      Some(description.clone()),
      Some(qlog::CommonFields {
        time_format: Some("relative".into()),
        reference_time: reference.map(|elapsed| elapsed.as_secs_f64() * 1000.0),
        ..Default::default()
      }),
      qlog::VantagePoint::new(None),
    );
    let level = events::EventImportance::Extra;
    let mut writer = qlog::QlogWriter::new(
      Some(title),
      Some(description),
      trace,
      level,
      writer,
      time::Instant::now(),
    );
    writer.start()?;

    // Write TransportParametersSet event to qlog
    Self::qlog_quic_params_set(
      &mut writer,
      &self.local_transport_params,
      events::Owner::Local,
      self.tls_session.cipher(),
    );

    if self.flags.contains(AppliedPeerTransportParams) {
      Self::qlog_quic_params_set(
        &mut writer,
        &self.peer_transport_params,
        events::Owner::Remote,
        self.tls_session.cipher(),
      );
    }
    for (_, path) in self.paths.iter_mut() {
      path
        .recovery
        .qlog_recovery_metrics_updated(&mut writer, true);
    }

    writer.flush()?;
    self.qlog = Some(writer);
    Ok(())
  }

  /// Process an incoming UDP datagram from the peer.
  ///
  /// On success the number of bytes processed is returned. On error the
  /// connection will be closed with an error code.
  #[doc(hidden)]
  pub fn recv(&mut self, buf: &mut [u8], info: &PacketInfo) -> Result<usize> {
    let len = buf.len();
    if len == 0 {
      return Err(Error::NoError);
    }

    // Check path of incoming datagram
    let pid = self.paths.get_path_id(&(info.dst, info.src)); // (local, remote)
    if pid.is_none() {
      // If a client receives packets from an unknown address, it
      // discards these invalid packets.
      trace!(
        "{} client drop packet with unknown addr {:?}",
        self.trace_id, info
      );
      return Ok(len);
    }

    // Process each QUIC packet in the UDP datagram
    let mut left = len;
    let mut destination = None;
    while left > 0 {
      let read = match self.recv_packet(
        &mut buf[(len - left)..len],
        info,
        pid,
        &mut destination,
      ) {
        Ok(s) => s,
        Err(Error::Done) => left, // stop and skip the remaining data
        Err(e) => {
          self.close(false, e.to_wire(), b"").ok(); // close connection
          if e == Error::AeadLimitReached {
            self.abort();
          }
          info!("{} recv error and close {:?}", self.trace_id, e);
          return Err(e);
        }
      };
      left -= read;
    }

    // Try to process undecryptable packets
    if !self.is_established() {
      self.try_process_undecryptable_packets();
    }

    Ok(len - left)
  }

  /// Process an incoming QUIC packet from the peer.
  fn recv_packet(
    &mut self,
    buf: &mut [u8],
    info: &PacketInfo,
    pid: Option<usize>,
    destination: &mut Option<ConnectionId>,
  ) -> Result<usize> {
    if buf.is_empty() {
      return Err(Error::Done);
    }
    let now = time::Instant::now();

    // Check close status of connection
    if self.is_closing() || self.is_draining() || self.is_closed() {
      return Err(Error::Done);
    }

    // Parse header of the QUIC packet
    let source_length = self
      .local_transport_params
      .initial_source_connection_id
      .ok_or(Error::InternalError)?
      .len();
    let (mut hdr, mut read) =
      PacketHeader::from_bytes(buf, source_length).map_err(|_| Error::Done)?;
    if self.cids.find_scid(&hdr.dcid).is_none()
      || *destination.get_or_insert(hdr.dcid) != hdr.dcid
      || (hdr.pkt_type == PacketType::Initial
        && hdr.token.as_ref().is_some_and(|token| !token.is_empty()))
      || (matches!(hdr.pkt_type, PacketType::Initial | PacketType::Handshake)
        && self.flags.contains(GotPeerCid)
        && Some(hdr.scid) != self.initial_peer_id)
    {
      return Err(Error::Done);
    }

    // Process Version Negotiation packet
    if hdr.pkt_type == PacketType::VersionNegotiation {
      return self.process_version_negotiation(&hdr, &buf[read..], info.time);
    }

    // Process Retry packet
    if hdr.pkt_type == PacketType::Retry {
      return self.process_retry(&hdr, buf, info.time);
    }

    if hdr.pkt_type != PacketType::OneRTT && hdr.version != self.version {
      return Err(Error::Done);
    }

    // Create new path if need.
    let pid = if hdr.pkt_type == PacketType::OneRTT
      && self.flags.contains(HandshakeCompleted)
    {
      pid.ok_or(Error::Done)?
    } else {
      // Use the initial path during handshake.
      self.paths.get_active_path_id()?
    };

    // Get length of pakcet number field and packet payload
    let length = if hdr.pkt_type == PacketType::OneRTT {
      // A packet with a short header does not include a length field, so it
      // can only be the last packet included in a UDP datagram.
      buf.len() - read
    } else {
      let mut b = &buf[read..];
      let len = b.read_varint().map_err(|_| Error::Done)?;
      read = buf.len() - b.len();
      // Make sure the length field is valid.
      if len > b.len() as u64 {
        return Err(Error::Done);
      }
      len as usize
    };
    let pkt_num_offset = read;

    // Derive initial secrets for the server
    if !self.flags.contains(DerivedInitialSecrets) {
      self
        .tls_session
        .derive_initial_secrets(&hdr.dcid, self.version)?;
      self.flags.insert(DerivedInitialSecrets);
    }

    // Decrypt packet header
    let key = self.tls_session.get_keys(hdr.pkt_type.to_level()?);
    let key = match &key.open {
      Some(open) => open,
      None => {
        let pkt = buf[..read + length].to_vec();
        self.try_buffer_undecryptable_packets(&hdr, pkt, info);
        return Ok(read + length);
      }
    };
    let is_encryption_disabled = self.check_encryption_disabled(hdr.pkt_type);
    packet::decrypt_header(
      &mut buf[..read + length],
      pkt_num_offset,
      &mut hdr,
      key,
      is_encryption_disabled,
    )
    .map_err(|_| Error::Done)?;

    // Decode packet sequence number
    let handshake_confirmed = self.is_confirmed();
    let space_id = self.get_space_id(hdr.pkt_type, pid)?;
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
    let largest_rx_pkt_num = space.largest_rx_pkt_num;
    let pkt_num = packet::decode_packet_num(
      largest_rx_pkt_num,
      hdr.pkt_num,
      hdr.pkt_num_len,
    );

    hdr.pkt_num = pkt_num;
    if space.check_duplicate_packet_number(pkt_num) {
      trace!(
        "{} ignore duplicated packet {:?}:{}",
        self.trace_id, space_id, pkt_num
      );
      return Ok(read + length);
    }

    // Select key and decrypt packet payload.
    let payload_offset = pkt_num_offset + hdr.pkt_num_len;
    let payload_len = length.checked_sub(hdr.pkt_num_len).ok_or(Error::Done)?;
    let mut cid_seq = None;
    if self.flags.contains(EnableMultipath) {
      let (seq, _) = self
        .cids
        .find_scid(&hdr.dcid)
        .ok_or(Error::InvalidState("unknown dcid".into()))?;
      cid_seq = Some(u32::try_from(seq).map_err(|_| Error::ProtocolViolation)?);
    }

    let (key, attempt_key_update) = self.tls_session.select_key(
      handshake_confirmed,
      self.flags.contains(EnableMultipath),
      &hdr,
      space,
    )?;
    let mut payload = if !is_encryption_disabled {
      packet::decrypt_payload(
        buf,
        payload_offset,
        payload_len,
        cid_seq,
        pkt_num,
        key,
      )
      .map_err(|error| {
        if error == Error::CryptoFail {
          self.failed_authentications += 1;
          if self.failed_authentications
            >= key.algor().authentication_failure_limit()
          {
            return Error::AeadLimitReached;
          }
        }
        Error::Done
      })?
    } else {
      bytes::Bytes::copy_from_slice(
        &buf[payload_offset..payload_offset + payload_len],
      )
    };
    let reserved_bits = if hdr.pkt_type == PacketType::OneRTT {
      0x18
    } else {
      0x0c
    };
    if buf[0] & reserved_bits != 0 {
      return Err(Error::ProtocolViolation);
    }
    if payload.is_empty() {
      // An endpoint MUST treat receipt of a packet containing no frames as a connection error
      // of type PROTOCOL_VIOLATION.
      return Err(Error::ProtocolViolation);
    }
    read += length;

    debug!(
      "{} recv packet {:?} pn={} {:?}",
      self.trace_id,
      hdr,
      pkt_num,
      self.paths.get(pid)?
    );

    // Try to update key.
    self.tls_session.try_update_key(
      &mut self.timers,
      space,
      attempt_key_update,
      &hdr,
      now,
      self.paths.max_pto(),
    )?;

    if hdr.pkt_type == PacketType::OneRTT
      && self.flags.contains(HandshakeCompleted)
    {
      self.get_or_create_path(Some(pid), &hdr.dcid, info, buf.len())?;
    }
    // Update dcid for initial path
    self.try_set_dcid_for_initial_path(pid, &hdr)?;

    // Process each QUIC frame in the QUIC packet
    let mut ack_eliciting_pkt = false;
    let mut probing_pkt = true;
    #[cfg(feature = "qlog")]
    let mut qframes = vec![];
    #[cfg(feature = "qlog")]
    let frame_bytes = payload.len();

    while !payload.is_empty() {
      let (frame, len) = Frame::from_bytes(&mut payload, hdr.pkt_type)
        .map_err(|error| match error {
          Error::BufferTooShort => Error::FrameEncodingError,
          other => other,
        })?;
      if matches!(frame, Frame::Datagram { .. })
        && len as u64 > self.local_transport_params.max_datagram_frame_size
      {
        return Err(Error::ProtocolViolation);
      }
      if frame.check_ack_eliciting() {
        ack_eliciting_pkt = true;
      }
      if !frame.check_probing() {
        probing_pkt = false;
      }
      #[cfg(feature = "qlog")]
      if self
        .qlog
        .as_ref()
        .is_some_and(qlog::QlogWriter::check_ready)
      {
        qframes
          .push(frame.to_qlog(self.peer_transport_params.ack_delay_exponent));
      }

      self.recv_frame(frame, &hdr, pid, space_id, info.time)?;
      let _ = payload.split_to(len);
    }

    // Write events to qlog.
    #[cfg(feature = "qlog")]
    if let Some(qlog) = self.qlog.as_mut().filter(|writer| writer.check_ready())
    {
      // Write TransportPacketReceived event to qlog.
      Self::qlog_quic_packet_received(
        qlog,
        &hdr,
        pkt_num,
        read,
        frame_bytes,
        qframes,
      );

      // Write RecoveryMetricsUpdate event to qlog.
      if let Ok(path) = self.paths.get_mut(pid) {
        path.recovery.qlog_recovery_metrics_updated(qlog, false);
      }
    }

    // Process acknowledged frames.
    self.try_process_acked_frames();

    // The peer may issue new connection ids. If there is any path waiting
    // for a dcid, try to allocate one for it.
    self.try_allocate_cids_from_peer();

    self.record_received_packet(
      space_id,
      pkt_num,
      ack_eliciting_pkt,
      probing_pkt,
      info,
      now,
    )?;

    // An endpoint restarts its idle timer when a packet from its peer is
    // received and processed successfully.
    // See RFC 9000 Section 10.1
    self.flags.remove(SentAckElicitingSinceRecvPkt);
    self.restart_idle_timer(now);
    self.last_activity_time = now;

    // Update statistic metrics
    self.stats.recv_count += 1;
    self.stats.recv_bytes += read as u64;
    self
      .paths
      .get_mut(pid)?
      .recovery
      .stat_recv_event(1, read as u64);

    self.flags.insert(NeedSendAckEliciting);
    if self.is_multipath() {
      self.remove_inactive_paths()?;
    }

    Ok(read)
  }

  /// Process an incoming QUIC frame from the peer.
  fn recv_frame(
    &mut self,
    frame: Frame,
    hdr: &PacketHeader,
    path_id: usize,
    space_id: SpaceId,
    now: time::Instant,
  ) -> Result<()> {
    debug!("{} recv frame {:?}", self.trace_id, frame);
    match frame {
      Frame::Paddings { .. } => (), // just ignore

      Frame::Ping { .. } => (), // just ignore
      Frame::Datagram { data, .. } => {
        self.events.add(Event::Datagram(data));
      }

      Frame::Ack {
        ack_delay,
        ack_ranges,
        ..
      } => {
        // ACK Delay is decoded by multiplying the value in the field
        // by 2 to the power of the ack_delay_exponent transport
        // parameter sent by the sender of the ACK frame.
        let mul =
          2_u64.pow(self.peer_transport_params.ack_delay_exponent as u32);
        let ack_delay = ack_delay
          .checked_mul(mul)
          .ok_or(Error::FrameEncodingError)?;

        if space_id == SpaceId::Handshake {
          self.flags.insert(PeerVerifiedInitialAddress);
        }
        if space_id == SpaceId::Data && self.is_established() {
          self.flags.insert(PeerVerifiedInitialAddress);
          // A client MAY consider the handshake to be confirmed when
          // it receives an acknowledgment for a 1-RTT packet. This
          // can be implemented by recording the lowest packet number
          // sent with 1-RTT keys and comparing it to the Largest
          // Acknowledged field in any received 1-RTT ACK frame
          // See RFC 9001 Section 4.1.2
          let space = self.spaces.get(space_id).ok_or(Error::InternalError)?;
          if ack_ranges.max() >= Some(space.lowest_1rtt_pkt_num) {
            self.flags.insert(HandshakeConfirmed);
          }
        }

        // Process acknowledgement
        let handshake_status = self.handshake_status();
        let path = self.paths.get_mut(path_id)?;
        let (lost_pkts, lost_bytes) = path.recovery.on_ack_received(
          (&ack_ranges, ack_delay),
          space_id,
          &mut self.spaces,
          handshake_status,
          #[cfg(feature = "qlog")]
          self.qlog.as_mut().filter(|writer| writer.check_ready()),
          now,
        )?;
        self.stats.lost_count += lost_pkts;
        self.stats.lost_bytes += lost_bytes;

        // An endpoint MUST discard its Handshake keys when the TLS
        // handshake is confirmed.
        if self.flags.contains(HandshakeConfirmed) {
          self.drop_space_state(SpaceId::Handshake, now);
        }
      }

      Frame::Crypto { offset, data, .. } => {
        let level = space_id.to_level();

        // Insert crypto data to the corresponding crypto stream.
        {
          // Note: The crypto_streams is shared between the QUIC connection and
          // the TLS session. It may be mutably borrowed during calling
          // self.tls_session.read(). Do NOT mutably borrrow it again at the
          // same scope.
          let mut crypto_streams = self.crypto_streams.borrow_mut();
          let crypto_stream = crypto_streams.get_mut(level)?;
          crypto_stream.recv.write_crypto(offset, data)?;
        }

        // Read crypto data in order and feed it to the TLS session
        let mut crypto_buf = [0; 512];
        loop {
          let read = {
            let mut crypto_streams = self.crypto_streams.borrow_mut();
            let crypto_stream = crypto_streams.get_mut(level)?;
            match crypto_stream.recv.read(&mut crypto_buf) {
              Ok((read, _)) => read,
              _ => break,
            }
          };

          let r = self.tls_session.provide(level, &crypto_buf[..read]);
          self.process_tls_session(r, now)?;
        }
      }

      Frame::HandshakeDone => {
        self.flags.insert(PeerVerifiedInitialAddress);
        self.flags.insert(HandshakeConfirmed);
        // An endpoint MUST discard its Handshake keys when the TLS
        // handshake is confirmed.
        self.drop_space_state(SpaceId::Handshake, now);
      }

      Frame::NewConnectionId {
        seq_num,
        retire_prior_to,
        conn_id,
        reset_token,
      } => {
        if self.cids.zero_length_dcid() {
          // An endpoint that is sending packets with a zero-length
          // Destination CID MUST treat receipt of a NEW_CONNECTION_ID
          // frame as a connection error of type PROTOCOL_VIOLATION.
          return Err(Error::ProtocolViolation);
        }

        // Add a new dcid and retire the specified dcids
        let retired_tokens: Vec<_> = self
          .cids
          .dcid_iter()
          .filter(|entry| entry.seq < retire_prior_to)
          .filter_map(|entry| entry.reset_token)
          .collect();
        let is_new = self.cids.get_dcid(seq_num).is_err();
        let mut retired_dcids = self.cids.add_dcid(
          conn_id,
          seq_num,
          u128::from_be_bytes(reset_token.0),
          retire_prior_to,
        )?;
        for token in retired_tokens {
          self
            .events
            .add(Event::DcidRetired(ResetToken::from_u128(token)));
        }
        if is_new && self.cids.get_dcid(seq_num).is_ok() {
          self.events.add(Event::DcidAdvertised(reset_token));
        }

        // Try to assign unused dcids to the affected paths
        retired_dcids.sort_by_key(|&(seq, pid)| {
          !self
            .paths
            .get(pid)
            .is_ok_and(|path| path.active() && path.dcid_seq == Some(seq))
        });
        for (dcid_seq, pid) in retired_dcids {
          let path = self.paths.get_mut(pid)?;
          if path.dcid_seq != Some(dcid_seq) {
            continue;
          }
          if let Some(new_dcid_seq) = self.cids.lowest_unused_dcid_seq() {
            path.dcid_seq = Some(new_dcid_seq);
            self.cids.mark_dcid_used(new_dcid_seq, pid)?;
          } else {
            path.dcid_seq = None; // wait for a new DCID from peer
          }
        }
      }

      Frame::RetireConnectionId { seq_num } => {
        if self.cids.zero_length_scid() {
          // An endpoint that provides a zero-length connection ID
          // MUST treat receipt of a RETIRE_CONNECTION_ID frame as
          // a connection error of type PROTOCOL_VIOLATION.
          return Err(Error::ProtocolViolation);
        }

        // Remove the connection route entry on the endpoint
        let retired = self.cids.get_scid(seq_num).ok().map(|entry| entry.cid);
        let affected_path = self.cids.retire_scid(seq_num, &hdr.dcid)?;
        if let Some(cid) = retired {
          self.events.add(Event::ScidRetired(cid));
          self.events.add(Event::ScidToAdvertise(1));
        }
        if let Some(pid) = affected_path {
          let path = self.paths.get_mut(pid)?;
          if path.scid_seq == Some(seq_num) {
            path.scid_seq = None;
          }
        }
      }

      Frame::PathChallenge { data } => {
        self.paths.on_path_chal_received(path_id, data);
      }

      Frame::PathResponse { data } => {
        if let Some(validated) = self.paths.on_path_resp_received(data) {
          // Notify the path event to the multipath scheduler
          if let Some(ref mut scheduler) = self.multipath_scheduler {
            scheduler.on_path_updated(
              &mut self.paths,
              PathEvent::Validated(validated),
            );
          }
        }
      }

      Frame::PathAbandon { dcid_seq_num, .. } => {
        if !self.is_multipath() {
          return Err(Error::ProtocolViolation);
        }
        if let Some(index) = self
          .cids
          .get_dcid(dcid_seq_num)
          .ok()
          .and_then(|entry| entry.path_id)
        {
          self.paths.get_mut(index)?.is_abandon = true;
        } else {
          // temparaily ignore
          return Ok(());
        }
      }

      Frame::PathStatus {
        dcid_seq_num,
        seq_num,
        status,
      } => {
        if !self.is_multipath() {
          return Err(Error::ProtocolViolation);
        }
        if !matches!(status, 1 | 2) {
          return Err(Error::MultipathProtocolViolation);
        }
        if let Some(index) = self
          .cids
          .get_dcid(dcid_seq_num)
          .ok()
          .and_then(|entry| entry.path_id)
        {
          self.paths.get_mut(index)?.update_status(
            dcid_seq_num,
            seq_num,
            status == 1,
          );
        } else {
          // temparaily ignore
          return Ok(());
        }
      }

      Frame::NewToken { token } => {
        self.events.add(Event::NewToken(token));
      }

      // After receiving a CONNECTION_CLOSE frame, endpoints enter the
      // draining state. While otherwise identical to the closing state,
      // an endpoint in the draining state MUST NOT send any packets.
      Frame::ConnectionClose {
        error_code, reason, ..
      } => {
        self.peer_error = Some(ConnectionError {
          is_app: false,
          frame: None,
          error_code,
          reason,
        });
        self.start_draining(now);
      }
      Frame::ApplicationClose { error_code, reason } => {
        self.peer_error = Some(ConnectionError {
          is_app: true,
          frame: None,
          error_code,
          reason,
        });
        self.start_draining(now);
      }

      Frame::Stream {
        stream_id,
        offset,
        length,
        fin,
        data,
      } => {
        self
          .streams
          .on_stream_frame_received(stream_id, offset, length, fin, data)?;
      }

      Frame::ResetStream {
        stream_id,
        error_code,
        final_size,
      } => {
        self
          .streams
          .on_reset_stream_frame_received(stream_id, error_code, final_size)?;
      }

      Frame::StopSending {
        stream_id,
        error_code,
      } => {
        self
          .streams
          .on_stop_sending_frame_received(stream_id, error_code)?;
      }

      Frame::MaxData { max } => {
        self.streams.on_max_data_frame_received(max);
      }

      Frame::MaxStreamData { stream_id, max } => {
        self
          .streams
          .on_max_stream_data_frame_received(stream_id, max)?;
      }

      Frame::MaxStreams { bidi, max } => {
        self.streams.on_max_streams_frame_received(max, bidi)?;
      }

      Frame::DataBlocked { max } => {
        self.streams.on_data_blocked_frame_received(max);
      }

      Frame::StreamDataBlocked { stream_id, max } => {
        self
          .streams
          .on_stream_data_blocked_frame_received(stream_id, max)?;
      }

      Frame::StreamsBlocked { bidi, max } => {
        self.streams.on_streams_blocked_frame_received(max, bidi)?;
      }
    }

    Ok(())
  }

  /// Process the incoming Version Negotiation packet.
  fn process_version_negotiation(
    &mut self,
    pkt_hdr: &PacketHeader,
    mut payload: &[u8],
    now: time::Instant,
  ) -> Result<usize> {
    if self.flags.contains(DidVersionNegotiation) {
      return Err(Error::Done);
    }

    // A client MUST discard any Version Negotiation packet if it has
    // received and successfully processed any other packet, including an
    // earlier Version Negotiation packet.
    if self.stats.recv_count > 0 {
      return Err(Error::Done);
    }

    // The sever must echo both CIDs gives clients some assurance that the
    // server received the packet and that the Version Negotiation packet
    // was not generated by an entity that did not observe the Initial packet.
    if pkt_hdr.dcid != self.scid()? {
      return Err(Error::Done);
    }
    if pkt_hdr.scid != self.dcid()? {
      return Err(Error::Done);
    }

    let mut found_version = 0;
    while !payload.is_empty() {
      let version = payload.read_u32().map_err(|_| Error::Done)?;
      if crate::check_version_supported(version) {
        found_version = cmp::max(found_version, version);
      }
    }

    if found_version == 0 {
      return Err(Error::UnknownVersion);
    }

    // A client MUST discard a Version Negotiation packet that lists the
    // QUIC version selected by the client.
    if found_version == self.version {
      return Err(Error::Done);
    }

    self.version = found_version;
    self.flags.insert(DidVersionNegotiation);
    self.flags.remove(GotPeerCid);

    // Reset connection state to force sending another Initial packet.
    self.drop_space_state(SpaceId::Initial, now);
    self.tls_session.clear()?;
    self.set_transport_params()?;

    // Derive Initial secrets based on the new version.
    self
      .tls_session
      .derive_initial_secrets(&self.dcid()?, self.version)?;
    self.tls_session.process()?;

    Err(Error::Done)
  }

  /// Process the incoming RETRY packet.
  fn process_retry(
    &mut self,
    pkt_hdr: &PacketHeader,
    pkt_buf: &mut [u8],
    now: time::Instant,
  ) -> Result<usize> {
    // A client MUST accept and process at most one Retry packet for each
    // connection attempt. After the client has received and processed an
    // Initial or Retry packet from the server, it MUST discard any
    // subsequent Retry packets that it receives.
    if self.flags.contains(DidRetry)
      || self.flags.contains(GotPeerCid)
      || pkt_hdr.version != self.version
      || pkt_hdr.token.as_ref().is_none_or(|token| {
        token.is_empty()
          || !self.check_initial_token_fits(
            token.len(),
            pkt_hdr.scid,
            self.session_parameters.as_deref(),
          )
      })
      || pkt_hdr.scid == self.dcid()?
    {
      return Err(Error::Done);
    }

    // Clients MUST discard Retry packets that have a Retry Integrity Tag
    // that cannot be validated. This diminishes an attacker's ability to
    // inject a Retry packet and protects against accidental corruption of
    // Retry packets.
    if packet::verify_retry_integrity_tag(pkt_buf, &self.dcid()?, self.version)
      .is_err()
    {
      return Err(Error::Done);
    }

    self.token.clone_from(&pkt_hdr.token);
    self.flags.insert(DidRetry);
    if let (Some(index), Some(queues)) = (self.index, &self.queues) {
      queues.borrow_mut().retried_connections.insert(index);
    }
    self.flags.remove(GotPeerCid);

    // A client sets the Destination Connection ID field of this Initial
    // packet to the value from the Source Connection ID field in the Retry
    // packet.
    self.odcid = Some(self.dcid()?);
    self.set_initial_dcid(
      pkt_hdr.scid,
      None,
      self.paths.get_active_path_id()?,
    )?;
    self.rscid = Some(self.dcid()?);

    // Reset connection state to force sending another Initial packet.
    self.discard_recovery_state(SpaceId::Initial, now);
    self.retransmit_zero_rtt_data(now);
    {
      let mut streams = self.crypto_streams.borrow_mut();
      let send = &mut streams.get_mut(Level::Initial)?.send;
      let sent = usize::try_from(send.unsent_range().start)
        .map_err(|_| Error::InternalError)?;
      send.retransmit(0, sent);
    }

    // Changing the Destination Connection ID field also results in a
    // change to the keys used to protect the Initial packet.
    self
      .tls_session
      .derive_initial_secrets(&self.dcid()?, self.version)?;
    Err(Error::Done)
  }

  pub(crate) fn enable_application_replay(&mut self) {
    self.flags.insert(ApplicationReplaysEarlyData);
  }

  fn retransmit_zero_rtt_data(&mut self, now: time::Instant) {
    let handshake_status = self.handshake_status();
    if let Ok(path) = self.paths.get_active_mut() {
      path.recovery.on_zero_rtt_rejected(
        SpaceId::Data,
        &mut self.spaces,
        handshake_status,
        now,
      );
    }
  }

  fn validate_replay_protocol(&self, negotiated: &[u8]) -> Result<()> {
    if let Some(expected) = self.early_stream_protocol.as_deref()
      && expected != negotiated
      && !self.flags.contains(ApplicationReplaysEarlyData)
    {
      return Err(Error::TlsFail(
        "application protocol changed before stream replay".into(),
      ));
    }
    Ok(())
  }

  /// Check and record handshake status.
  fn process_tls_session(
    &mut self,
    tls_result: Result<()>,
    now: time::Instant,
  ) -> Result<()> {
    if self.early_stream_protocol.is_some()
      && self.tls_session.check_early_data_rejected()
      && (self.tls_session.is_completed()
        || !self.application_proto().is_empty())
    {
      self.validate_replay_protocol(self.application_proto())?;
    }

    if self.tls_session.check_early_data_rejected()
      && !self.flags.contains(RetransmittedZeroRttData)
    {
      self.early_datagram_limit = None;
      self.flags.insert(RetransmittedZeroRttData);
      if let (Some(index), Some(queues)) = (self.index, &self.queues) {
        queues.borrow_mut().rejected_early_data.insert(index);
      }
      self.retransmit_zero_rtt_data(now);
      if self.flags.contains(ApplicationReplaysEarlyData) {
        self.streams.discard_early_streams();
        if let Some(space) = self.spaces.get_mut(SpaceId::Data) {
          space.lost.clear();
        }
        if self.flags.contains(AppliedPeerTransportParams) {
          self.streams.update_peer_stream_transport_params(
            stream::StreamTransportParams::from(&self.peer_transport_params),
          );
        }
      }
    }

    if self.flags.contains(HandshakeCompleted) {
      return tls_result;
    }

    if self.session_parameters.is_some()
      && matches!(tls_result, Ok(()) | Err(Error::Done))
      && self.check_and_apply_session_parameters()
    {
      self.events.add(Event::EarlyDataReady);
    }

    let is_waiting = match tls_result {
      Ok(_) => false,
      Err(Error::Done) => true,
      Err(error) => return Err(error),
    };

    // Try to parse transport parameters as soon as the first flight data is processed.
    let peer_params = self.tls_session.peer_transport_params();
    if !self.flags.contains(AppliedPeerTransportParams)
      && !peer_params.is_empty()
    {
      let (peer_params, _) = TransportParams::decode(peer_params)?;
      self.process_peer_trans_params(peer_params)?;
    }
    if is_waiting {
      return Ok(());
    }

    if self.tls_session.is_completed() {
      if !self.flags.contains(AppliedPeerTransportParams) {
        return Err(Error::TransportParameterError);
      }
      // Try to promote to multipath mode.
      if self.peer_transport_params.enable_multipath
        && self.local_transport_params.enable_multipath
      {
        // If an enable_multipath transport parameter is received and
        // the carrying packet contains a zero length connection ID,
        // the receiver MUST treat this as a connection error.
        if self.cids.zero_length_dcid() {
          return Err(Error::MultipathProtocolViolation);
        }

        self.multipath_scheduler =
          Some(build_multipath_scheduler(&self.multipath_conf));
        self.paths.enable_multipath();
        self.flags.insert(EnableMultipath);
        debug!("{} enable multipath", self.trace_id);
      }

      self.early_stream_protocol = None;
      self.early_datagram_limit = None;
      self.flags.insert(HandshakeCompleted);
      self.events.add(Event::ConnectionEstablished);
      self.timers.stop(Timer::Handshake);
      self.update_network_timeouts();
      self.try_process_undecryptable_packets();

      // Prepare for sending NEW_CONNECTION_ID/NEW_TOKEN frames.
      self.try_schedule_control_frames();
    }

    Ok(())
  }

  /// Validate and apply transport parameters advertised by the peer.
  fn process_peer_trans_params(
    &mut self,
    peer_params: TransportParams,
  ) -> Result<()> {
    // Validate cid related transport parameters
    if (peer_params.preferred_address.is_some() && self.cids.zero_length_dcid())
      || peer_params.initial_source_connection_id != Some(self.dcid()?)
    {
      return Err(Error::TransportParameterError);
    }
    if peer_params.original_destination_connection_id != self.odcid() {
      return Err(Error::TransportParameterError);
    }
    if peer_params.retry_source_connection_id != self.rscid {
      return Err(Error::TransportParameterError);
    }

    if let Some(information) = &peer_params.version_information
      && information.chosen_version != self.version
    {
      return Err(Error::TransportParameterError);
    }
    if self.check_early_data_accepted()
      && (peer_params.active_conn_id_limit
        < self.peer_transport_params.active_conn_id_limit
        || peer_params.max_datagram_frame_size
          < self.peer_transport_params.max_datagram_frame_size)
    {
      return Err(Error::TransportParameterError);
    }
    self.streams.reconcile_initial_limits(
      stream::StreamTransportParams::from(&peer_params),
      self.check_early_data_accepted(),
    )?;

    // The remote server can issue a stateless_reset_token transport parameter
    // that applies to the connection ID that it selected during the handshake.
    if let Some(reset_token) = peer_params.stateless_reset_token {
      self.cids.set_initial_reset_token(reset_token)?;
      let reset_token = ResetToken::from_u128(reset_token);
      self.events.add(Event::ResetTokenAdvertised(reset_token));
    }

    // The connection enters disable_1rtt_encryption mode
    if peer_params.disable_encryption
      && self.local_transport_params.disable_encryption
    {
      self.flags.insert(DisableEncryption);
      debug!(
        "{} encryption on 1-RTT packets has been negotiated to be disabled",
        self.trace_id
      );
    }

    self.set_peer_trans_params(peer_params)?;
    self.flags.insert(AppliedPeerTransportParams);

    // Write TransportParametersSet event to qlog.
    #[cfg(feature = "qlog")]
    if let Some(qlog) = self.qlog.as_mut().filter(|writer| writer.check_ready())
    {
      Self::qlog_quic_params_set(
        qlog,
        &self.peer_transport_params,
        events::Owner::Remote,
        self.tls_session.cipher(),
      );
    }

    Ok(())
  }

  /// Set transport parameters advertised by the peer
  fn set_peer_trans_params(
    &mut self,
    peer_params: TransportParams,
  ) -> Result<()> {
    trace!("{} set peer transport parameters", self.trace_id);

    let active_path = self.paths.get_active_mut()?;
    let max_ack_delay = time::Duration::from_millis(peer_params.max_ack_delay);
    active_path.recovery.max_ack_delay = max_ack_delay;

    let max_datagram_size =
      peer_params.max_udp_payload_size.min(65527) as usize;
    active_path.dplpmtud.apply_peer_limit(max_datagram_size);
    active_path
      .recovery
      .update_max_datagram_size(max_datagram_size, true);

    self.cids.set_scid_limit(peer_params.active_conn_id_limit);

    self.peer_transport_params = peer_params;
    Ok(())
  }

  /// Set peer context for the specific path
  pub fn set_path_peer_context<T: Any + Send + Sync>(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    ctx: T,
  ) -> Result<()> {
    let path_id = self
      .paths
      .get_path_id(&(local_addr, remote_addr))
      .ok_or(Error::InternalError)?;

    let path = self.paths.get_mut(path_id)?;
    path.set_peer_context(ctx);
    Ok(())
  }

  /// Get peer context for the specific path
  pub fn path_peer_context(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
  ) -> Result<Option<&mut dyn Any>> {
    let path_id = self
      .paths
      .get_path_id(&(local_addr, remote_addr))
      .ok_or(Error::InternalError)?;

    let path = self.paths.get_mut(path_id)?;
    Ok(path.peer_context())
  }

  /// Prepare for sending NEW_CONNECTION_ID/NEW_TOKEN frames.
  fn try_schedule_control_frames(&mut self) {
    // An endpoint SHOULD ensure that its peer has a sufficient number of
    // available and unused connection IDs. An endpoint MUST NOT provide
    // more connection IDs than the peer's limit.
    let id_limit = cmp::min(
      self.peer_transport_params.active_conn_id_limit,
      crate::MAX_CID_LIMIT,
    );
    let num = (id_limit - 1) as u8;
    self.events.add(Event::ScidToAdvertise(num));
  }

  /// Try to buffer undecryptable packets when the keys are not yet available.
  fn try_buffer_undecryptable_packets(
    &mut self,
    hdr: &PacketHeader,
    pkt: Vec<u8>,
    info: &PacketInfo,
  ) {
    if self.is_established()
      || (hdr.pkt_type != PacketType::Handshake
        && hdr.pkt_type != PacketType::OneRTT)
    {
      trace!("{} drop packet {:?}", self.trace_id, hdr);
      return;
    }

    if self.undecryptable_packets.push(&hdr.pkt_type, pkt, info) {
      trace!("{} buffer undecryptable packets: {:?}", self.trace_id, hdr);
    } else {
      trace!(
        "{} key not yet available, drop packet {:?}",
        self.trace_id, hdr
      );
    }
  }

  /// Try to process undecryptable packets.
  fn try_process_undecryptable_packets(&mut self) {
    if self.flags.contains(ProcessingBufferedPackets)
      || self.undecryptable_packets.check_all_empty()
    {
      return;
    }

    self.flags.insert(ProcessingBufferedPackets);
    let pkt_types = [PacketType::Handshake, PacketType::OneRTT];

    for pkt_type in pkt_types {
      if self.undecryptable_packets.is_empty(&pkt_type) {
        continue;
      }

      let level = pkt_type.to_level().unwrap();
      let key = self.tls_session.get_keys(level);
      if key.open.is_none() {
        continue;
      }

      while let Some((mut pkt, info)) =
        self.undecryptable_packets.pop(&pkt_type)
      {
        if let Err(e) = self.recv(&mut pkt, &info) {
          error!(
            "{} try process undecryptable packet error {:?} type {:?}",
            self.trace_id, e, pkt_type
          );
        }
      }
    }
    self.flags.remove(ProcessingBufferedPackets);
  }

  fn read_local_max_ack_delay(&self, space_id: SpaceId) -> time::Duration {
    if space_id == SpaceId::Initial || space_id == SpaceId::Handshake {
      return time::Duration::ZERO;
    }
    time::Duration::from_millis(self.local_transport_params.max_ack_delay)
  }

  fn check_ack_decimation_reached(
    space: &space::PacketNumSpace,
    pkt_num: u64,
  ) -> bool {
    space
      .least_received_packet_number
      .is_some_and(|least_received| {
        pkt_num
          >= least_received
            .saturating_add(crate::ACK_DECIMATION_RECEIVED_PACKETS)
      })
  }

  fn read_max_ack_delay(
    &self,
    space_id: SpaceId,
    pkt_num: u64,
  ) -> Result<time::Duration> {
    let local_max_ack_delay = self.read_local_max_ack_delay(space_id);
    let space = self.spaces.get(space_id).ok_or(Error::InternalError)?;
    if !Connection::check_ack_decimation_reached(space, pkt_num) {
      return Ok(local_max_ack_delay);
    }

    let path = if matches!(space_id, SpaceId::Data | SpaceId::DataExt(_)) {
      self
        .paths
        .iter()
        .find(|(_, path)| path.space_id == space_id)
        .map(|(_, path)| path)
        .ok_or(Error::InternalError)?
    } else {
      self.paths.get_active()?
    };
    let min_rtt = path.recovery.rtt.read_sampled_min_rtt();
    let decimation_delay = time::Duration::from_micros(
      (min_rtt.as_micros() as f64 * crate::ACK_DECIMATION_DELAY).round() as u64,
    );
    Ok(local_max_ack_delay.min(decimation_delay.max(crate::TIMER_GRANULARITY)))
  }

  fn check_missing_packets(space: &space::PacketNumSpace) -> bool {
    let Some(least_received) = space.recv_pkt_num_need_ack.min() else {
      return false;
    };
    space.recv_pkt_num_need_ack.len() > 1
      || space
        .peer_least_packet_awaiting_ack
        .is_some_and(|least_awaiting| least_received > least_awaiting)
  }

  fn check_new_missing_packets(space: &space::PacketNumSpace) -> bool {
    Connection::check_missing_packets(space)
      && space
        .recv_pkt_num_need_ack
        .iter()
        .next_back()
        .is_some_and(|range| {
          range.end - range.start <= crate::MAXIMUM_PACKETS_AFTER_NEW_MISSING
        })
  }

  /// Check and schedule an ACK frame to acknowledge incoming packets.
  fn try_schedule_ack_frame(
    &mut self,
    space_id: SpaceId,
    pkt_num: u64,
    is_ack_eliciting: bool,
    is_packet_missing: bool,
    receipt_time: time::Instant,
    now: time::Instant,
  ) -> Result<()> {
    let ack_eliciting_threshold = self.recovery_conf.ack_eliciting_threshold;
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
    let has_changed_to_ce = std::mem::take(&mut space.has_changed_to_ce_marked);
    if is_packet_missing
      && space
        .last_sent_largest_acknowledged
        .is_some_and(|last_sent_largest| pkt_num < last_sent_largest)
    {
      space.need_send_ack = true;
      space.ack_timer = None;
      return Ok(());
    }

    if has_changed_to_ce
      || (is_ack_eliciting
        && (!space.is_data || self.local_transport_params.max_ack_delay == 0))
    {
      space.need_send_ack = true;
      space.ack_timer = None;
      return Ok(());
    }

    if !is_ack_eliciting {
      return Ok(());
    }

    // A receiver SHOULD send an ACK frame after receiving at least two
    // ack-eliciting packets.
    space.ack_eliciting_pkts_since_last_sent_ack += 1;
    if Connection::check_ack_decimation_reached(space, pkt_num) {
      space.is_ack_decimation_enabled = true;
    }
    let ack_frequency =
      if space.is_ack_decimation_enabled && ack_eliciting_threshold > 1 {
        self
          .recovery_conf
          .configured_ack_limit
          .unwrap_or(crate::ACK_DECIMATION_THRESHOLD)
          .min(crate::ACK_DECIMATION_THRESHOLD)
      } else {
        ack_eliciting_threshold
      };
    if space.ack_eliciting_pkts_since_last_sent_ack >= ack_frequency {
      space.need_send_ack = true;
      space.ack_timer = None;
      return Ok(());
    }

    // In order to assist loss detection at the sender, an endpoint SHOULD
    // generate and send an ACK frame without delay when it receives an
    // ack-eliciting packet either:
    // - when the received packet has a packet number less than another
    //   ack-eliciting packet that has been received, or
    // - when the packet has a packet number larger than the highest-numbered
    // ack-eliciting packet that has been received and there are missing
    // packets between that packet and this packet.
    if Connection::check_new_missing_packets(space) {
      space.need_send_ack = true;
      space.ack_timer = None;
      return Ok(());
    }

    // All ack-eliciting 0-RTT and 1-RTT packets within its advertised
    // max_ack_delay.
    let max_ack_delay = self.read_max_ack_delay(space_id, pkt_num)?;
    let ack_time = cmp::max(now, cmp::min(receipt_time, now) + max_ack_delay);
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
    if !space.need_send_ack
      && space.ack_timer.is_none_or(|timer| timer > ack_time)
    {
      space.ack_timer = Some(ack_time);
      debug!(
        "{} set ack timer for space {:?}, timeout {:?} ",
        self.trace_id, space_id, space.ack_timer
      );
    }
    Ok(())
  }

  fn record_received_packet(
    &mut self,
    space_id: SpaceId,
    pkt_num: u64,
    is_ack_eliciting: bool,
    is_probing: bool,
    info: &PacketInfo,
    now: time::Instant,
  ) -> Result<()> {
    let receipt_time = info.time;
    let ecn_codepoint = info.ecn_codepoint;
    // Update packet number space
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
    let is_packet_missing = pkt_num < space.largest_rx_pkt_num
      && !space.recv_pkt_num_need_ack.contains(pkt_num);
    if space.recv_pkt_num_need_ack.max() < Some(pkt_num) {
      space.largest_rx_pkt_time = receipt_time;
    }
    space.recv_pkt_num_win.insert(pkt_num);
    space.recv_pkt_num_need_ack.add_elem(pkt_num);
    if ecn_codepoint == EcnCodepoint::Ce && !space.is_last_packet_ce_marked {
      space.has_changed_to_ce_marked = true;
    }
    space.is_last_packet_ce_marked = ecn_codepoint == EcnCodepoint::Ce;
    if ecn_codepoint != EcnCodepoint::NotEct {
      space
        .ecn_counts
        .get_or_insert_with(frame::EcnCounts::default)
        .update(ecn_codepoint);
    }
    space.largest_rx_pkt_num = cmp::max(space.largest_rx_pkt_num, pkt_num);
    space.least_received_packet_number = Some(
      space
        .least_received_packet_number
        .map_or(pkt_num, |least_received| cmp::min(least_received, pkt_num)),
    );
    if !is_probing {
      space.largest_rx_non_probing_pkt_num =
        cmp::max(space.largest_rx_non_probing_pkt_num, pkt_num);
      // TODO: try to do connection migration
    }

    self.try_schedule_ack_frame(
      space_id,
      pkt_num,
      is_ack_eliciting,
      is_packet_missing,
      receipt_time,
      now,
    )
  }

  /// Process acknowledged frames in each packet number space
  fn try_process_acked_frames(&mut self) {
    let mut has_stream_ack = false;
    for (_, space) in self.spaces.iter_mut() {
      for acked_frame in space.acked.drain(..) {
        match acked_frame {
          // When a packet containing an ACK frame is acknowledged by
          // the peer, the endpoint can stop acknowledging packets
          // less than or equal to the Largest Acknowledged field in
          // the sent ACK frame.
          Frame::Ack { ack_ranges, .. } => {
            if let Some(largest_acked) = ack_ranges.max() {
              for range in ack_ranges.iter() {
                space.recv_pkt_num_need_ack.remove(range);
              }
              space.peer_least_packet_awaiting_ack = cmp::max(
                space.peer_least_packet_awaiting_ack,
                Some(largest_acked.saturating_add(1)),
              );
            }
          }

          Frame::Crypto { offset, length, .. } => {
            let level = space.id.to_level();
            let mut crypto_streams = self.crypto_streams.borrow_mut();
            if let Ok(stream) = crypto_streams.get_mut(level) {
              stream.send.ack_and_drop(offset, length);
            }
          }

          // HandshakeDone has been successfully deliveried to client.
          Frame::HandshakeDone => {
            self.flags.remove(NeedSendHandshakeDone);
            self.flags.insert(HandshakeDoneAcked);
          }

          Frame::Stream {
            stream_id,
            offset,
            length,
            fin,
            ..
          } => {
            has_stream_ack = true;
            let _released = self
              .streams
              .on_stream_frame_acked(stream_id, offset, length, fin);

            // Write QuicStreamDataMoved event to qlog
            #[cfg(feature = "qlog")]
            if _released.1 > 0
              && let Some(qlog) =
                self.qlog.as_mut().filter(|writer| writer.check_ready())
            {
              Self::qlog_quic_data_acked(
                qlog,
                stream_id,
                _released.0,
                _released.1,
              );
            }
          }

          Frame::MaxStreamData { stream_id, max } => {
            self.streams.on_max_stream_data_frame_acked(stream_id, max)
          }
          Frame::MaxData { max } => self.streams.on_max_data_frame_acked(max),
          Frame::MaxStreams { bidi, max } => {
            self.streams.on_max_streams_frame_acked(bidi, max)
          }
          Frame::ResetStream { stream_id, .. } => {
            self.streams.on_reset_stream_frame_acked(stream_id);
          }

          Frame::Ping {
            pmtu_probe: Some((path_id, probe_size)),
          } => {
            if let Ok(path) = self.paths.get_mut(path_id) {
              let peer_mds =
                self.peer_transport_params.max_udp_payload_size.min(65527)
                  as usize;
              path.dplpmtud.on_pmtu_probe_acked(probe_size, peer_mds);
              let current = path.dplpmtud.get_current_size();
              path.recovery.update_max_datagram_size(current, false);
              debug!(
                "{} path {:?} MTU is {} now",
                self.trace_id, path, current
              );
            }
          }

          _ => (),
        }
      }
    }
    if has_stream_ack && self.flags.contains(EnableMultipath) {
      for (_, space) in self.spaces.iter_mut() {
        space.buffered.discard_acknowledged(&self.streams);
      }
    }
  }

  /// If any path doesn't has a DCID, try to allocate one for it.
  fn try_allocate_cids_from_peer(&mut self) {
    let paths_no_dcid =
      self.paths.iter_mut().filter(|(_, p)| p.dcid_seq.is_none());

    for (pid, path) in paths_no_dcid {
      if self.cids.zero_length_dcid() {
        path.dcid_seq = Some(0);
        continue;
      }

      let dcid_seq = match self.cids.lowest_unused_dcid_seq() {
        Some(seq) => seq,
        None => break,
      };
      let _ = self.cids.mark_dcid_used(dcid_seq, pid); // alaways success
      path.dcid_seq = Some(dcid_seq);
    }
  }

  pub(crate) fn send_buffer_size(&self) -> usize {
    if !self.is_established() {
      return crate::MIN_CLIENT_INITIAL_LEN;
    }

    let limit =
      self.peer_transport_params.max_udp_payload_size.min(65527) as usize;
    self
      .paths
      .iter()
      .map(|(_, path)| {
        if path.validated() {
          path.dplpmtud.send_buffer_size(limit)
        } else {
          path.recovery.max_datagram_size.min(limit)
        }
      })
      .max()
      .unwrap_or(crate::MIN_CLIENT_INITIAL_LEN)
  }

  fn initial_datagram_size(
    &self,
    parameters: Option<&TransportParams>,
  ) -> usize {
    let pending_limit = parameters.map_or(usize::MAX, |peer| {
      peer.max_udp_payload_size.min(65527) as usize
    });
    self
      .recovery_conf
      .max_datagram_size
      .min(crate::MIN_CLIENT_INITIAL_LEN)
      .min(self.early_datagram_limit.unwrap_or(usize::MAX))
      .min(pending_limit)
  }

  /// Get the maximum datagram size of the given path.
  pub(crate) fn max_datagram_size(&self, pid: usize) -> usize {
    // The peer's `max_udp_payload_size` transport parameter limits the
    // size of UDP payloads that it is willing to receive. Therefore,
    // prior to receiving that parameter, we also honor any early data limit.
    if !self.flags.contains(AppliedPeerTransportParams) {
      return self.initial_datagram_size(None);
    }
    let limit = self.early_datagram_limit.unwrap_or(usize::MAX);

    // Use the validated max_datagram_size
    self
      .paths
      .get(pid)
      .ok()
      .map_or(crate::MIN_CLIENT_INITIAL_LEN, |path| {
        path.recovery.max_datagram_size.min(
          self.peer_transport_params.max_udp_payload_size.min(65527) as usize,
        )
      })
      .min(limit)
  }

  fn record_transmission(
    &mut self,
    transmission: Transmission,
    written: usize,
  ) -> Result<()> {
    let Transmission {
      hdr,
      pkt_num,
      now,
      path_id,
      write_status,
    } = transmission;
    let pkt_type = hdr.pkt_type;
    let space_id = self.get_space_id(pkt_type, path_id)?;
    #[cfg(feature = "qlog")]
    let payload_len = write_status.written;
    for frame in &write_status.frames {
      match frame {
        Frame::NewConnectionId { seq_num, .. } => {
          self.cids.record_advertisement(*seq_num)
        }
        Frame::Stream { stream_id, .. }
        | Frame::ResetStream { stream_id, .. }
        | Frame::StreamDataBlocked { stream_id, .. }
        | Frame::StopSending { stream_id, .. }
        | Frame::MaxStreamData { stream_id, .. } => {
          self.streams.record_local_stream(*stream_id)
        }
        _ => {}
      }
    }
    let sent_pkt = space::SentPacket {
      pkt_type,
      pkt_num,
      time_sent: now,
      time_acked: None,
      time_lost: None,
      sent_size: written,
      ack_eliciting: write_status.ack_eliciting,
      in_flight: write_status.in_flight,
      has_data: write_status.has_data,
      pmtu_probe: write_status.is_pmtu_probe,
      pacing: write_status.pacing,
      frames: write_status.frames,
      rate_sample_state: space::RateSamplePacketState {
        is_app_limited: space_id != SpaceId::Initial
          && space_id != SpaceId::Handshake
          && !self.streams.check_pending_stream_frames()
          && !self.spaces.check_pending_buffered_frames()
          && self
            .paths
            .get(path_id)?
            .recovery
            .check_window_available(written),
        ..Default::default()
      },
      buffer_flags: write_status.buffer_flags,
    };
    debug!(
      "{} sent packet {:?} {:?} {:?}",
      self.trace_id,
      hdr,
      sent_pkt,
      self.paths.get(path_id)?
    );

    // Write events to qlog.
    #[cfg(feature = "qlog")]
    if let Some(qlog) = self.qlog.as_mut().filter(|writer| writer.check_ready())
    {
      // Write TransportPacketSent event to qlog.
      let mut qframes = Vec::with_capacity(sent_pkt.frames.len());
      for frame in &sent_pkt.frames {
        qframes
          .push(frame.to_qlog(self.local_transport_params.ack_delay_exponent));
      }
      let event = Self::qlog_quic_packet_sent(
        &hdr,
        pkt_num,
        written,
        payload_len,
        qframes,
      );
      if let Some(initial) = &mut self.pending_initial_plaintext {
        initial.following_packets.push(event);
      } else {
        qlog.record(time::Instant::now(), event);
      }
    }

    // Notify the packet sent event to the multipath scheduler
    if let Some(ref mut scheduler) = self.multipath_scheduler {
      scheduler.on_sent(
        &sent_pkt,
        now,
        path_id,
        &mut self.paths,
        &mut self.spaces,
        &mut self.streams,
      );
    }

    // TODO: check app limited
    // if write_status.in_flight == true and check app limited

    let handshake_status = self.handshake_status();
    self.paths.get_mut(path_id)?.recovery.on_packet_sent(
      sent_pkt,
      space_id,
      &mut self.spaces,
      handshake_status,
      now,
    );

    if let Some(data) = write_status.challenge {
      // Record packet size and loss time if a PATH_CHALLENGE is sent.
      self.paths.on_path_chal_sent(path_id, data, written, now)?;
    }

    if write_status.is_pmtu_probe {
      self
        .paths
        .get_mut(path_id)?
        .dplpmtud
        .on_pmtu_probe_sent(written);
    }

    // Update connection state and statistic metrics
    self.stats.sent_count += 1;
    self.stats.sent_bytes += written as u64;
    self
      .paths
      .get_mut(path_id)?
      .recovery
      .stat_sent_event(1, written as u64);
    {
      let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
      space.next_pkt_num = pkt_num + 1;
      if pkt_type == PacketType::OneRTT {
        let lowest_1rtt_pkt_num = space.lowest_1rtt_pkt_num;
        space.lowest_1rtt_pkt_num = cmp::min(lowest_1rtt_pkt_num, pkt_num);
        if space.first_pkt_num_sent.is_none() {
          space.first_pkt_num_sent = Some(pkt_num);
        }
      }
    }

    if pkt_type == PacketType::Handshake {
      self.flags.insert(SentHandshakePacket);
    }

    // An endpoint also restarts its idle timer when sending an ack-eliciting
    // packet if no other ack-eliciting packets have been sent since last
    // receiving and processing a packet.
    if write_status.ack_eliciting
      && !self.flags.contains(SentAckElicitingSinceRecvPkt)
    {
      self.restart_idle_timer(now);
    }
    if write_status.ack_eliciting {
      self.flags.insert(SentAckElicitingSinceRecvPkt);
      self.last_activity_time = now;
    }

    Ok(())
  }

  /// Write coalesced multiple QUIC packets to the given buffer which will
  /// then be sent to the peer.
  ///
  /// The size of `out` should be at least 1200 bytes, ideally matching or
  /// exceeding the maximum possible MTU.
  ///
  /// Return Error::Done if no packet can be sent.
  pub(crate) fn send_datagram(
    &mut self,
    out: &mut [u8],
  ) -> Result<(usize, PacketInfo, Option<usize>)> {
    if out.len() < 1200 {
      return Err(Error::BufferTooShort);
    }

    // Check close status of connection
    if self.is_draining() || self.is_closed() {
      return Err(Error::Done);
    }

    if !self.flags.contains(DerivedInitialSecrets) {
      return Err(Error::Done);
    }

    self.start_handshake()?;

    // Process all lost frames and prepare for retransmitting
    self.process_all_lost_frames();

    // Select a path for sending a packet
    let pid = self.select_send_path()?;

    // Limit bytes sent by path MTU limit and server send limit before address validation
    let mut left = cmp::min(out.len(), self.max_datagram_size(pid));

    let mut done = 0;

    // Write QUIC packets to the buffer
    let mut initial_offset = 0;
    let mut early_data_offset = None;
    let mut has_handshake = false;
    if self.local_error.is_some() && self.close_packet_types.is_none() {
      self.close_packet_types = Some(self.list_close_packet_types());
    }
    let is_finished_held =
      self.close_packet_types.is_none() && self.check_handshake_finished_held();
    self.pending_initial_plaintext = None;
    while left > 0 {
      let close_packet_type = match &self.close_packet_types {
        Some(close_packet_types) => match close_packet_types.front() {
          Some(close_packet_type) => Some(*close_packet_type),
          None => break,
        },
        None => None,
      };
      let sent = self.send_packet(
        &mut out[done..],
        left,
        pid,
        done == 0,
        close_packet_type,
      );
      let is_close_packet_finished = match &sent {
        Ok(_) => !self.is_close_frame_deferred,
        Err(_) => false,
      };
      if close_packet_type.is_some()
        && is_close_packet_finished
        && let Some(close_packet_types) = self.close_packet_types.as_mut()
      {
        close_packet_types.pop_front();
        self.is_close_frame_deferred = false;
      }
      let (pkt_type, is_pmtu_probe, written) = match sent {
        Ok(v) => v,
        Err(Error::BufferTooShort) | Err(Error::Done)
          if close_packet_type.is_some() =>
        {
          if done == 0 {
            return Err(Error::BufferTooShort);
          }
          break;
        }
        Err(Error::BufferTooShort) if done == 0 => {
          return Err(Error::BufferTooShort);
        }
        Err(Error::BufferTooShort) | Err(Error::Done) => break,
        Err(e) => return Err(e),
      };

      if pkt_type == PacketType::Initial {
        initial_offset = done;
      } else if pkt_type == PacketType::ZeroRTT {
        early_data_offset.get_or_insert(done);
      }
      left = left.saturating_sub(written);
      done = done.saturating_add(written);

      match pkt_type {
        PacketType::Initial => {}

        // A packet with a short header does not include a length, so it
        // can only be the last packet included in a UDP datagram.
        PacketType::OneRTT => break,

        PacketType::Handshake if is_finished_held => {
          has_handshake = true;
          break;
        }

        PacketType::Handshake => has_handshake = true,

        _ => (),
      }

      // The PMTU probe is not coalesced with other packets, since packets
      // that are larger than the current maximum datagram size are more
      // likely to be dropped by the network.
      if is_pmtu_probe {
        break;
      }
    }

    if self.is_closed() {
      return Err(Error::Done);
    }

    if self
      .close_packet_types
      .as_ref()
      .is_some_and(VecDeque::is_empty)
      && !self.is_draining()
    {
      self.start_draining(time::Instant::now());
    }

    if done == 0 {
      return Err(Error::Done);
    }

    // Sending UDP datagrams carrying Initial packets of this size ensures
    // that the network path supports a reasonable Path Maximum Transmission
    // Unit (PMTU), in both directions. Initial packets can even be coalesced
    // with invalid packets, which a receiver will discard.
    // See RFC 9000 Section 14.1
    //
    // Expand the payload of all UDP datagrams carrying Initial packets to
    // at least the smallest allowed maximum datagram size. Sending UDP
    // datagrams of this size ensures that the network path supports a
    // reasonable Path Maximum Transmission Unit (PMTU), in both directions.
    if let Some(plaintext) = self.pending_initial_plaintext.take() {
      let pad_len =
        left.min(crate::MIN_CLIENT_INITIAL_LEN.saturating_sub(done));
      self.pad_initial_packet(out, initial_offset, done, plaintext, pad_len)?;
      done += pad_len;
    }

    // The successful use of Handshake packets indicates that no more
    // Initial packets need to be exchanged, as these keys can only be
    // produced after receiving all CRYPTO frames from Initial packets.
    // Thus, a client MUST discard Initial keys when it first sends a
    // Handshake packet
    if has_handshake {
      self.drop_space_state(SpaceId::Initial, time::Instant::now());
    }

    #[cfg(feature = "qlog")]
    if let Some(qlog) = self.qlog.as_mut().filter(|writer| writer.check_ready())
    {
      // Write RecoveryMetricsUpdate event to qlog.
      if let Ok(path) = self.paths.get_mut(pid) {
        path.recovery.qlog_recovery_metrics_updated(qlog, false);
      }
    }

    let path = self.paths.get(pid)?;
    let info = PacketInfo {
      src: path.local_addr(),
      dst: path.remote_addr(),
      time: time::Instant::now(),
      ecn_codepoint: EcnCodepoint::NotEct,
    };
    Ok((done, info, early_data_offset))
  }

  #[cfg(test)]
  pub(crate) fn send(&mut self, out: &mut [u8]) -> Result<(usize, PacketInfo)> {
    self.send_datagram(out).map(|(size, info, _)| (size, info))
  }

  /// Write a QUIC packet to the given buffer.
  ///
  /// The `out` is the write buffer with a size that must be no less than `left`.
  /// The `left` is the upper limit for the write size when sending a non-PMTU
  /// probe packet.
  /// The `path_id` is the selected path for sending out packets.
  /// The `first` indicates that it is the first packet being written to the UDP
  /// datagram.
  ///
  /// Return a tuple consisting of the packet type, PMUT probe flag, and the
  /// packet size upon success.
  /// Return `Error::BufferTooShort` if the input buffer is too small to
  /// write a single QUIC packet.
  /// Return `Error::Done` if no packet can be sent.
  /// Return other Error if found unexpected error.
  fn send_packet(
    &mut self,
    out: &mut [u8],
    mut left: usize,
    path_id: usize,
    first: bool,
    close_packet_type: Option<PacketType>,
  ) -> Result<(PacketType, bool, usize)> {
    let now = time::Instant::now();

    if out.len() < left {
      return Err(Error::InvalidState("buffer too short".into()));
    }

    if self.is_draining() {
      return Err(Error::Done);
    }

    // Select packet type and encryption level
    let pkt_type = match close_packet_type {
      Some(pkt_type) => pkt_type,
      None => self.select_send_packet_type(path_id)?,
    };
    if matches!(pkt_type, PacketType::ZeroRTT | PacketType::Initial)
      && self.pending_initial_plaintext.is_some()
    {
      return Err(Error::Done);
    }
    let level = pkt_type.to_level()?;

    // Prepare and encode packet header (except for the Length and Packet Number field)
    let space_id = self.get_space_id(pkt_type, path_id)?;
    if !self.check_encryption_disabled(pkt_type)
      && self.tls_session.get_keys(level).check_exhausted()
    {
      let can_rotate = level == Level::OneRTT
        && self.is_confirmed()
        && self
          .tls_session
          .initiate_key_update(
            self.spaces.get_mut(space_id).ok_or(Error::InternalError)?,
            self.flags.contains(EnableMultipath),
          )
          .is_ok();
      if !can_rotate {
        self
          .close(false, Error::AeadLimitReached.to_wire(), b"")
          .ok();
        self.abort();
        return Err(Error::AeadLimitReached);
      }
    }
    let (pkt_num, pkt_num_len) = {
      let space = self.spaces.get(space_id).ok_or(Error::InternalError)?;
      let pkt_num = space.next_pkt_num;
      if pkt_num > crate::codec::VINT_MAX {
        self.flags.insert(Closed);
        return Err(Error::AeadLimitReached);
      }
      let largest_acked = space.get_largest_acked_pkt();
      let pkt_num_len = packet::packet_num_len(pkt_num, largest_acked);
      (pkt_num, pkt_num_len)
    };

    let dcid_seq = self
      .paths
      .get(path_id)?
      .dcid_seq
      .ok_or(Error::InternalError)?;
    let dcid = self.cids.get_dcid(dcid_seq)?.cid;

    let scid =
      if pkt_type == PacketType::Initial && self.omit_client_initial_scid {
        // Omit SCID in client Initial
        ConnectionId::default()
      } else if let Some(scid_seq) = self.paths.get(path_id)?.scid_seq {
        self.cids.get_scid(scid_seq)?.cid
      } else if pkt_type == PacketType::OneRTT {
        ConnectionId::default()
      } else {
        return Err(Error::InternalError);
      };

    let hdr = PacketHeader {
      pkt_type,
      version: self.version,
      dcid,
      scid,
      pkt_num: 0,
      pkt_num_len,
      token: if pkt_type == PacketType::Initial {
        // Note: Retry packet is not sent by send_packet()
        self.token.clone()
      } else {
        None
      },
      key_phase: self.tls_session.check_current_key_phase(),
    };
    let hdr_offset = hdr.to_bytes(&mut out[..left])?;

    // Check the size of remaining space of the buffer
    let mut pkt_num_offset = hdr_offset;
    if pkt_type != PacketType::OneRTT {
      pkt_num_offset += crate::LENGTH_FIELD_LEN; // Reserved for Packet length field
    }
    let crypto_overhead = match self.tls_session.get_overhead(level) {
      Some(v) => v,
      // Keys for this level are not ready yet – nothing to send now.
      None => return Err(Error::Done),
    };
    let total_overhead = if !self.check_encryption_disabled(hdr.pkt_type) {
      pkt_num_offset + pkt_num_len + crypto_overhead
    } else {
      pkt_num_offset + pkt_num_len
    };

    match left.checked_sub(total_overhead) {
      Some(val) => left = val,
      None => {
        return Err(Error::BufferTooShort);
      }
    }
    if left < crate::MIN_PAYLOAD_LEN {
      return Err(Error::BufferTooShort);
    }

    // Encode packet number
    let len = packet::encode_packet_num(
      pkt_num,
      pkt_num_len,
      &mut out[pkt_num_offset..pkt_num_offset + pkt_num_len],
    )?;
    let payload_offset = pkt_num_offset + len;

    // Write frames into the packet payload
    let (ack_elicit_required, is_probe) = {
      let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
      (
        space.check_acknowledgement_required(),
        space.loss_probes > 0,
      )
    };
    let mut write_status = FrameWriteStatus {
      ack_elicit_required,
      is_probe,
      overhead: total_overhead,
      ..FrameWriteStatus::default()
    };

    let frames_written = match close_packet_type {
      Some(_) => self.send_close_frames(
        &mut out[payload_offset..],
        left,
        &mut write_status,
        pkt_type,
        path_id,
      ),
      None => self.send_frames(
        &mut out[payload_offset..],
        left,
        &mut write_status,
        pkt_type,
        path_id,
        first,
      ),
    };
    match frames_written {
      Ok(..) => (),
      Err(Error::Done) if write_status.written > 0 => (), // at least one frame was written
      Err(e) => return Err(e),
    };
    Connection::finish_packet_frames(
      &mut out[payload_offset..],
      left,
      &mut write_status,
    )?;

    // Fill in Length field of the packet header. This is the length of the
    // remainder of the packet (that is, the Packet Number and Payload
    // fields) in bytes
    let payload_len = write_status.written;
    if pkt_type != PacketType::OneRTT {
      // Note: This type of packet is always encrypted, even if the disable_1rtt_encryption
      // transport parameter is successfully negotiated.
      let len = pkt_num_len + payload_len + crypto_overhead;
      let mut out = &mut out[hdr_offset..];
      out.write_varint_with_len(len as u64, crate::LENGTH_FIELD_LEN)?;
    }

    if pkt_type == PacketType::Initial && first {
      let written = total_overhead + payload_len;
      self.pending_initial_plaintext = Some(InitialPlaintext {
        #[cfg(feature = "qlog")]
        following_packets: Vec::new(),
        transmission: Transmission {
          hdr,
          pkt_num,
          now,
          path_id,
          write_status,
        },
        bytes: out[..payload_offset + payload_len].to_vec(),
        header_offset: hdr_offset,
        packet_number: pkt_num,
        packet_number_length: pkt_num_len,
        payload_offset,
        payload_length: payload_len,
      });
      return Ok((pkt_type, false, written));
    }

    // Encrypt the packet header fields and payload
    let mut cid_seq = None;
    if self.flags.contains(EnableMultipath) {
      cid_seq =
        Some(u32::try_from(dcid_seq).map_err(|_| Error::InternalError)?);
    }

    let written = if !self.check_encryption_disabled(hdr.pkt_type) {
      // Seal key not ready; defer sending for now.
      let key = self.tls_session.reserve_packet_key(level)?;
      packet::encrypt_packet(
        out,
        cid_seq,
        pkt_num,
        pkt_num_len,
        payload_len,
        payload_offset,
        key,
      )?
    } else {
      payload_offset + payload_len
    };

    let is_probe = write_status.is_pmtu_probe;
    self.record_transmission(
      Transmission {
        hdr,
        pkt_num,
        now,
        path_id,
        write_status,
      },
      written,
    )?;
    Ok((pkt_type, is_probe, written))
  }

  /// Write QUIC frames to the payload of a QUIC packet.
  ///
  /// The current write offset in the `out` buffer is recorded in `st.written`
  /// Return Error::Done if there is no frame to send or no left room to write more frames.
  /// Return other Error if found unexpected error.
  fn send_frames(
    &mut self,
    buf: &mut [u8],
    left: usize,
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
    first: bool,
  ) -> Result<()> {
    let recovery = &mut self.paths.get_mut(path_id)?.recovery;

    // Check the congestion window
    // - Packets containing frames besides ACK or CONNECTION_CLOSE frames
    // count toward congestion control limits. (RFC 9002 Section 3)
    // - Probe packets are allowed to temporarily exceed the congestion
    // window. (RFC 9002 Section 4.7)
    let can_send = st.is_probe || recovery.check_can_send();
    let should_pad = first && pkt_type == PacketType::Initial;
    if should_pad && !can_send {
      return Err(Error::Done);
    }

    // Write an ACK frame
    self.try_write_ack_frame(&mut buf[..left], st, pkt_type, path_id)?;
    if st.is_full {
      st.pacing = should_pad;
      return Ok(());
    }
    if !can_send {
      return Err(Error::Done);
    }
    st.pacing = true;

    // Write PMTU probe frames
    // Note: To probe the path MTU, the write size will exceed `left` but
    // not surpass the length of `buf`.
    self.try_write_pmut_probe_frames(buf, st, pkt_type, path_id, first)?;

    // Since it's not a PMTU probe packet, let's cap the buffer size for
    // simplicity.
    let out = &mut buf[..left];

    // Write PATH_CHALLENGE/PATH_RESPONSE frames
    self.try_write_path_validation_frames(out, st, pkt_type, path_id)?;

    let can_send_shared_frames = !self.paths.get(path_id)?.check_standby()
      || !self.paths.check_has_preferred_path();
    if can_send_shared_frames {
      // Write NEW_CONNECTION_ID/RETRIE_CONNECTION_ID frames
      self.try_write_cid_control_frame(out, st, pkt_type, path_id)?;

      // Write stream control frames
      self.try_write_stream_control_frames(out, st, pkt_type, path_id)?;
    }

    // Write a CRYPTO frame
    if pkt_type == PacketType::Initial {
      self.try_write_initial_crypto_frames(out, st, path_id)?;
    } else {
      self.try_write_crypto_frame(out, st, pkt_type, path_id)?;
    }

    if can_send_shared_frames {
      // Write buffered frames
      self.try_write_buffered_frames(out, st, pkt_type, path_id)?;

      // Write STREAM frames
      self.try_write_stream_frames(out, st, pkt_type, path_id)?;
    }

    // Write a NEW_TOKEN frame
    self.try_write_new_token_frame(out, st, pkt_type, path_id)?;

    // Write a PING frame
    if ((st.ack_elicit_required && !st.ack_eliciting)
      || self.paths.get_mut(path_id)?.need_send_ping)
      && !self.is_closing()
    {
      let frame = Frame::Ping { pmtu_probe: None };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;
      self.paths.get_mut(path_id)?.need_send_ping = false;
    }

    // No frames to be sent
    if st.frames.is_empty() {
      // TODO: set app-limited
      return Err(Error::Done);
    }

    // Write PADDING frames
    if (out.len() - st.written >= 1)
      && (
        // To prevent deadlock when the server reaches its anti-amplification
        // limit, clients MUST send a packet on a Probe Timeout (PTO).
        // Specifically, the client MUST send an Initial packet in a UDP datagram
        // that contains at least 1200 bytes if it does not have Handshake keys,
        // and otherwise send a Handshake packet.
        (st.is_probe && pkt_type == PacketType::Handshake)
                // An endpoint MUST expand datagrams that contain a PATH_CHALLENGE or
                // PATH_RESPONSE frame to at least the smallest allowed maximum datagram
                // size. This verifies that the path is able to carry datagrams of this
                // size in both directions.
                || self.paths.get(path_id)?.check_padding_required()
      )
    {
      let frame = Frame::Paddings {
        len: out.len() - st.written,
      };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.in_flight = true
    }
    if st.written < crate::MIN_PAYLOAD_LEN {
      let frame = Frame::Paddings {
        len: crate::MIN_PAYLOAD_LEN - st.written,
      };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.in_flight = true
    }

    Ok(())
  }

  fn send_close_frames(
    &mut self,
    buf: &mut [u8],
    left: usize,
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    let out = &mut buf[..left];
    let space_id = self.get_space_id(pkt_type, path_id)?;
    let has_received = !self
      .spaces
      .get(space_id)
      .ok_or(Error::InternalError)?
      .recv_pkt_num_need_ack
      .is_empty();

    if pkt_type != PacketType::ZeroRTT
      && has_received
      && !self.is_close_frame_deferred
    {
      self.write_ack_frame(out, st, space_id)?;
    }

    let mut is_close_frame_deferred = st.is_full;
    if !st.is_full {
      match self.try_write_close_frame(out, st, path_id, pkt_type) {
        Err(Error::Done) if !st.frames.is_empty() => {
          is_close_frame_deferred = true
        }
        result => result?,
      }
    }
    self.is_close_frame_deferred = is_close_frame_deferred;

    if st.written < crate::MIN_PAYLOAD_LEN {
      let frame = Frame::Paddings {
        len: crate::MIN_PAYLOAD_LEN - st.written,
      };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.in_flight = true;
    }

    Ok(())
  }

  /// Write PATH_RESPONSE/PATH_CHALLENGE frames if needed.
  fn try_write_path_validation_frames(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    if pkt_type != PacketType::OneRTT {
      return Ok(());
    }

    // Create PATH_RESPONSE frame if needed.
    while let Some(challenge) = self.paths.get(path_id)?.read_challenge() {
      let frame = Frame::PathResponse { data: challenge };
      Connection::write_frame_to_packet(frame, out, st)?;
      self.paths.get_mut(path_id)?.pop_recv_chal();
      st.ack_eliciting = true;
      st.in_flight = true;
    }

    // Create PATH_CHALLENGE frame if needed.
    if self.paths.get(path_id)?.check_path_challenge_initiated() {
      let data = rand::random::<u64>().to_be_bytes();
      let frame = Frame::PathChallenge { data };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;
      st.challenge = Some(data);
    }

    Ok(())
  }

  /// Write PMTU probe frames if needed.
  fn try_write_pmut_probe_frames(
    &mut self,
    buf: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
    first: bool,
  ) -> Result<()> {
    if pkt_type != PacketType::OneRTT
      || !self.flags.contains(HandshakeCompleted)
      || self.is_closing()
      || !first
      || !st.frames.is_empty()
    {
      return Ok(());
    }

    let peer_mds =
      self.peer_transport_params.max_udp_payload_size.min(65527) as usize;
    let tag_length = if self.check_encryption_disabled(pkt_type) {
      0
    } else {
      self
        .tls_session
        .get_overhead(crate::tls::Level::OneRTT)
        .ok_or(Error::InternalError)?
    };
    let path = self.paths.get_mut(path_id)?;
    let probe_size = path.dplpmtud.get_probe_size(peer_mds);
    if !path.validated()
      || !path.dplpmtud.check_probe_required()
      || probe_size <= st.overhead
      || probe_size
        > buf
          .len()
          .saturating_add(st.overhead)
          .saturating_sub(tag_length)
      || probe_size > path.recovery.remaining_window()
      || path.recovery.congestion.check_recovery_active()
    {
      return Ok(());
    }

    // The content of the PMTU probe is limited to PING and PADDING frames.
    let frame = frame::Frame::Ping {
      pmtu_probe: Some((path_id, probe_size)),
    };
    Connection::write_frame_to_packet(frame, buf, st)?;

    let padding_len = probe_size - st.overhead - 1;
    let frame = frame::Frame::Paddings { len: padding_len };
    Connection::write_frame_to_packet(frame, buf, st)?;

    st.ack_eliciting = true;
    st.in_flight = true;
    st.is_pmtu_probe = true;

    // Finish writing the datagram to prevent it from coalescing with other
    // QUIC packets.
    Err(Error::Done)
  }

  /// Populate Acknowledgement frame to packet payload buffer.
  fn try_write_ack_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    let is_closing = self.is_closing();
    let has_sendable_data = self.check_sendable_data(pkt_type, path_id)?;
    let space_id = self.get_space_id(pkt_type, path_id)?;
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;

    if space.recv_pkt_num_need_ack.is_empty()
      || !(space.need_send_ack
        || (space.ack_timer.is_some() && has_sendable_data))
      || is_closing
      || pkt_type == PacketType::ZeroRTT
      || !self.paths.get(path_id)?.active()
    {
      return Ok(());
    }

    self.write_ack_frame(out, st, space_id)
  }

  fn write_ack_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    space_id: SpaceId,
  ) -> Result<()> {
    let ack_delay_exp = self.local_transport_params.ack_delay_exponent as u32;
    let space = self.spaces.get_mut(space_id).ok_or(Error::InternalError)?;
    let ack_delay = space.largest_rx_pkt_time.elapsed();
    let ack_delay = ack_delay.as_micros() as u64 / 2_u64.pow(ack_delay_exp);
    let frame = Frame::Ack {
      ack_delay,
      ack_ranges: space.recv_pkt_num_need_ack.clone(),
      ecn_counts: space.ecn_counts.clone(),
    };
    let free_length = out.len().saturating_sub(st.written);
    let frame = if st.frames.is_empty() && frame.wire_len() > free_length {
      let truncated_frame = frame::truncate_ack_frame(
        ack_delay,
        &space.recv_pkt_num_need_ack,
        space.ecn_counts.clone(),
        free_length,
      )
      .ok_or(Error::Done)?;
      st.is_full = true;
      truncated_frame
    } else {
      frame
    };
    Connection::write_frame_to_packet(frame, out, st)?;
    space.need_send_ack = false;
    space.ack_timer = None;
    space.ack_eliciting_pkts_since_last_sent_ack = 0;
    space.last_sent_largest_acknowledged = Some(space.largest_rx_pkt_num);

    Ok(())
  }

  /// Populate Connection ID control frames to packet payload buffer.
  fn try_write_cid_control_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    if pkt_type != PacketType::OneRTT || self.is_closing() {
      return Ok(());
    }

    // Create NEW_CONNECTION_ID frames as needed.
    while let Some(seq) = self.cids.next_scid_to_advertise() {
      let frame = self.cids.create_new_connection_id_frame(seq)?;

      Connection::write_frame_to_packet(frame, out, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;
      self.cids.mark_scid_to_advertise(seq, false);
    }

    if !self.paths.get(path_id)?.active() {
      return Ok(());
    }

    while let Some(sequence) = self.cids.next_path_abandon() {
      let frame = Frame::PathAbandon {
        dcid_seq_num: sequence,
        error_code: 0,
        reason: Vec::new(),
      };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;
      self.cids.pop_path_abandon();
    }

    // Create RETIRE_CONNECTION_ID frames as needed.
    while let Some(seq) = self.cids.next_dcid_to_retire() {
      // The sequence number specified in a RETIRE_CONNECTION_ID frame
      // MUST NOT refer to the Destination Connection ID field of the
      // packet in which the frame is contained.
      let dcid_seq = self
        .paths
        .get(path_id)?
        .dcid_seq
        .ok_or(Error::InternalError)?;
      if seq == dcid_seq {
        break;
      }

      let frame = Frame::RetireConnectionId { seq_num: seq };
      Connection::write_frame_to_packet(frame, out, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;
      self.cids.pop_retirement();
    }

    Ok(())
  }

  /// Populate Stream control frames to packet payload buffer.
  fn try_write_stream_control_frames(
    &mut self,
    buf: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    // STREAM control frames can only be sent in 1-RTT packet.
    if pkt_type != PacketType::OneRTT || self.is_closing() {
      return Ok(());
    }

    let path = self.paths.get(path_id)?;
    if !path.active() {
      return Ok(());
    }

    let now = time::Instant::now();

    // Create MAX_STREAMS frame if needed.
    for bidi in &[true, false] {
      if self.streams.check_local_stream_limit_update(*bidi) {
        let frame = frame::Frame::MaxStreams {
          bidi: *bidi,
          max: self.streams.max_streams_next(*bidi),
        };

        Connection::write_frame_to_packet(frame, buf, st)?;
        st.ack_eliciting = true;
        st.in_flight = true;

        // Apply the new max_streams limit.
        self.streams.update_local_max_streams(*bidi);
      }
    }

    // Create DATA_BLOCKED frame if needed.
    if let Some(blocked_at) = self.streams.data_blocked_at() {
      let frame = frame::Frame::DataBlocked { max: blocked_at };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      // Clear the data_blocked state.
      self.streams.update_data_blocked_at(None);
    }

    // Create MAX_STREAM_DATA frames if needed.
    for stream_id in self.streams.almost_full() {
      let stream = match self.streams.get_mut(stream_id) {
        Some(v) => v,

        None => {
          // The stream closed, remove it from the almost full set.
          self.streams.mark_almost_full(stream_id, false);
          continue;
        }
      };

      // Adjust the stream window size automatically.
      let next = stream
        .recv
        .preview_window(now, path.recovery.rtt.smoothed_rtt());

      let frame = frame::Frame::MaxStreamData {
        stream_id,
        max: next.max_data(),
      };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      // Apply the new flow control limit.
      stream.recv.update_max_data(next);
      let recv_win = stream.recv.window();
      self.streams.mark_almost_full(stream_id, false);

      // Ensure that the connection window always has some room
      // compared to the stream window.
      self.streams.ensure_window_lower_bound(
        (recv_win as f64 * crate::CONNECTION_WINDOW_FACTOR) as u64,
      );

      // When MAX_STREAM_DATA is sent, trigger MAX_DATA as well to avoid a
      // potential race condition.
      self.streams.rx_almost_full = true
    }

    // Create MAX_DATA frame if needed.
    if self.streams.check_max_data_pending() {
      // Adjust the connection window size automatically.
      let next = self
        .streams
        .preview_window(now, path.recovery.rtt.smoothed_rtt());

      let frame = frame::Frame::MaxData {
        max: next.max_data(),
      };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      self.streams.rx_almost_full = false;
      // Apply the new flow control limit.
      self.streams.update_max_rx_data(next);
    }

    // Create STOP_SENDING frames if needed.
    for (stream_id, error_code) in self
      .streams
      .stopped()
      .take(buf.len().saturating_sub(st.written) / 3 + 1)
      .map(|(&identifier, &value)| (identifier, value))
      .collect::<Vec<(u64, u64)>>()
    {
      let frame = frame::Frame::StopSending {
        stream_id,
        error_code,
      };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      self.streams.mark_stopped(stream_id, false, 0);
    }

    // Create RESET_STREAM frames if needed.
    for (stream_id, (error_code, final_size)) in self
      .streams
      .reset()
      .take(buf.len().saturating_sub(st.written) / 3 + 1)
      .map(|(&identifier, &value)| (identifier, value))
      .collect::<Vec<(u64, (u64, u64))>>()
    {
      let frame = frame::Frame::ResetStream {
        stream_id,
        error_code,
        final_size,
      };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      self.streams.mark_reset(stream_id, false, 0, 0);
    }

    // Create STREAM_DATA_BLOCKED frames if needed.
    for (stream_id, limit) in self
      .streams
      .blocked()
      .take(buf.len().saturating_sub(st.written) / 3 + 1)
      .map(|(&identifier, &value)| (identifier, value))
      .collect::<Vec<(u64, u64)>>()
    {
      let frame = frame::Frame::StreamDataBlocked {
        stream_id,
        max: limit,
      };

      Connection::write_frame_to_packet(frame, buf, st)?;
      st.ack_eliciting = true;
      st.in_flight = true;

      self.streams.mark_blocked(stream_id, false, 0);
    }

    // Create STREAMS_BLOCKED frames if needed.
    for bidi in &[true, false] {
      if let Some(streams_blocked_at) = self.streams.streams_blocked_at(*bidi) {
        let frame = frame::Frame::StreamsBlocked {
          bidi: *bidi,
          max: streams_blocked_at,
        };

        Connection::write_frame_to_packet(frame, buf, st)?;
        st.ack_eliciting = true;
        st.in_flight = true;

        // Clear the streams_blocked state.
        self.streams.update_streams_blocked_at(*bidi, None);
      }
    }

    Ok(())
  }

  /// Populate ConnectionClose frame to packet payload buffer.
  fn try_write_close_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    path_id: usize,
    packet_type: PacketType,
  ) -> Result<()> {
    // CONNECTION_CLOSE should be sent on the active path or the last available path.
    if !self.paths.get(path_id)?.active() && self.paths.len() > 1 {
      return Err(Error::Done);
    }

    if let Some(ref e) = self.local_error {
      let reason = || e.reason.clone();
      let mut frame = if e.is_app
        && matches!(packet_type, PacketType::Initial | PacketType::Handshake)
      {
        Frame::ConnectionClose {
          error_code: Error::ApplicationError.to_wire(),
          frame_type: 0,
          reason: Vec::new(),
        }
      } else if e.is_app {
        Frame::ApplicationClose {
          error_code: e.error_code,
          reason: reason(),
        }
      } else {
        Frame::ConnectionClose {
          error_code: e.error_code,
          frame_type: 0,
          reason: reason(),
        }
      };
      if st.frames.is_empty() {
        let excess = frame
          .wire_len()
          .saturating_sub(out.len().saturating_sub(st.written));
        if excess > 0
          && let Frame::ConnectionClose { reason, .. }
          | Frame::ApplicationClose { reason, .. } = &mut frame
        {
          let limit = reason.len().saturating_sub(excess);
          reason.truncate(limit);
          if let Err(error) = std::str::from_utf8(reason) {
            reason.truncate(error.valid_up_to());
          }
        }
      }
      Connection::write_frame_to_packet(frame, out, st)?;
    }

    Ok(())
  }

  pub(crate) fn list_close_packet_types(&self) -> VecDeque<PacketType> {
    [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::ZeroRTT,
      PacketType::OneRTT,
    ]
    .into_iter()
    .filter(|pkt_type| {
      pkt_type
        .to_level()
        .is_ok_and(|level| self.tls_session.get_keys(level).seal.is_some())
    })
    .collect()
  }

  /// Populate Crypto frame to packet payload buffer.
  fn try_write_crypto_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    // The CRYPTO frame is used to transmit cryptographic handshake messages
    // and can be sent in all packet types except 0-RTT.
    if pkt_type == PacketType::ZeroRTT
      || (pkt_type == PacketType::Handshake
        && self.check_handshake_finished_held())
    {
      return Ok(());
    }

    let level = pkt_type.to_level()?;
    let mut crypto_streams = self.crypto_streams.borrow_mut();
    let stream = crypto_streams.get_mut(level)?;
    let out = &mut out[st.written..];

    if !(stream.check_sendable()
      && out.len() > frame::MAX_CRYPTO_OVERHEAD
      && !self.is_closing()
      && self.paths.get(path_id)?.active())
    {
      return Ok(());
    }

    let crypto_off = stream.send.send_off();
    let frame_hdr_len =
      frame::crypto_header_wire_len(crypto_off, out.len() as u64);
    if out.len() <= frame_hdr_len {
      return Ok(());
    }

    let (frame_data_len, _) = stream.send.read(&mut out[frame_hdr_len..])?;
    let written =
      frame::encode_crypto_header(crypto_off, frame_data_len as u64, out)?;
    out.copy_within(frame_hdr_len..frame_hdr_len + frame_data_len, written);
    st.written += written + frame_data_len;
    st.frames.push(Frame::Crypto {
      offset: crypto_off,
      length: frame_data_len,
      data: Bytes::default(),
    });
    st.ack_eliciting = true;
    st.in_flight = true;
    st.has_data = true;

    Ok(())
  }

  fn read_initial_crypto_frames(
    send: &mut SendBuf,
    available: usize,
    capacity: usize,
    random: &mut impl rand::RngCore,
  ) -> Result<Vec<Frame>> {
    let unsent = send.unsent_range();
    if unsent.start == 0
      && let Some((first_length, last_length)) = chaos::split_first_flight(
        unsent.end,
        available as u64,
        capacity as u64,
        random,
      )
    {
      let mut first = vec![0; first_length as usize];
      let (first_length, _) = send.read(&mut first)?;
      first.truncate(first_length);
      let last_offset = unsent.end - last_length;
      let mut last = vec![0; last_length as usize];
      let last_length = send.read_tail(&mut last);
      last.truncate(last_length);
      return Ok(vec![
        Frame::Crypto {
          offset: 0,
          length: first_length,
          data: Bytes::from(first),
        },
        Frame::Crypto {
          offset: last_offset,
          length: last_length,
          data: Bytes::from(last),
        },
      ]);
    }
    let offset = send.send_off();
    let mut data =
      vec![
        0;
        available - frame::crypto_header_wire_len(offset, available as u64)
      ];
    let (length, _) = send.read(&mut data)?;
    data.truncate(length);
    Ok(vec![Frame::Crypto {
      offset,
      length,
      data: Bytes::from(data),
    }])
  }

  fn try_write_initial_crypto_frames(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    path_id: usize,
  ) -> Result<()> {
    let mut crypto_streams = self.crypto_streams.borrow_mut();
    let stream = crypto_streams.get_mut(Level::Initial)?;
    let available = out.len() - st.written;
    if !(stream.check_sendable()
      && available > frame::MAX_CRYPTO_OVERHEAD
      && !self.is_closing()
      && self.paths.get(path_id)?.active())
    {
      return Ok(());
    }

    let mut random = rand::rng();
    let crypto_frames = Connection::read_initial_crypto_frames(
      &mut stream.send,
      available,
      out.len(),
      &mut random,
    )?;
    let padding =
      available - crypto_frames.iter().map(Frame::wire_len).sum::<usize>();
    let is_crypto_alone = st.frames.is_empty();
    let mut frames = mem::take(&mut st.frames);
    frames.extend(crypto_frames);
    if is_crypto_alone && padding > 0 {
      frames = chaos::protect(frames, padding, &mut random);
    }
    st.written = 0;
    for frame in frames {
      st.written += frame.to_bytes(&mut out[st.written..])?;
      st.frames.push(match frame {
        Frame::Crypto { offset, length, .. } => Frame::Crypto {
          offset,
          length,
          data: Bytes::default(),
        },
        frame => frame,
      });
    }
    st.ack_eliciting = true;
    st.in_flight = true;
    st.has_data = true;

    Ok(())
  }

  /// Populate Stream frame to packet payload buffer.
  fn try_write_stream_frames(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    let out = &mut out[st.written..];
    if (pkt_type != PacketType::OneRTT && pkt_type != PacketType::ZeroRTT)
      || self.is_closing()
      || out.len() <= frame::MAX_STREAM_OVERHEAD
      || !self.paths.get(path_id)?.active()
    {
      return Ok(());
    }

    let mut len = 0;
    let mut cap: usize = out.len();

    while let Some(stream_id) = self.streams.peek_sendable() {
      let stream = match self.streams.get_mut(stream_id) {
        // We should not send frames for streams that were already stopped.
        Some(s) if !s.send.check_stopped() && s.check_sendable() => s,
        _ => {
          self.streams.remove_sendable();
          continue;
        }
      };

      // Get the lowest offset of data to be sent.
      let stream_off = stream.send.send_off();

      // Encode stream frame, instead of create a `frame::Frame::Stream`,
      // encode the data into the packet buffer directly.
      //
      // 1. Reserve some space in the output buffer for writing
      // the frame header.
      // 2. Read the data from the stream's SendBuf.
      // 3. encode the frame header with the updated frame header segments.
      let frame_hdr_len =
        frame::stream_header_wire_len(stream_id, stream_off, Some(cap as u64));

      // Read stream data and write into the packet buffer directly.
      let (frame_data_len, fin) =
        stream.send.read(&mut out[len + frame_hdr_len..])?;

      // Retain stream data if needed.
      let data = if self.flags.contains(EnableMultipath)
        && check_buffer_required(self.multipath_conf.multipath_algorithm)
      {
        let start = len + frame_hdr_len;
        Bytes::copy_from_slice(&out[start..start + frame_data_len])
      } else {
        Bytes::new()
      };

      let written = frame::encode_stream_header(
        stream_id,
        stream_off,
        Some(frame_data_len as u64),
        fin,
        &mut out[len..len + frame_hdr_len],
      )?;
      out.copy_within(
        len + frame_hdr_len..len + frame_hdr_len + frame_data_len,
        len + written,
      );

      let frame_len = written + frame_data_len;
      st.written += frame_len;
      len += frame_len;
      cap -= frame_len;

      st.ack_eliciting = true;
      st.in_flight = true;
      st.has_data = true;
      st.frames.push(Frame::Stream {
        stream_id,
        offset: stream_off,
        length: frame_data_len,
        fin,
        data,
      });

      // If the stream is no longer sendable, remove it from the queue
      if !stream.check_sendable() {
        self.streams.remove_sendable();
      }

      // If the buffer is too short, we won't attempt to write any more stream frames into it.
      if cap <= frame::MAX_STREAM_OVERHEAD {
        break;
      }
    }

    Ok(())
  }

  /// Populate NewToken frame to packet payload buffer.
  fn try_write_new_token_frame(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    if !(pkt_type == PacketType::OneRTT
      && self.token.is_some()
      && !self.is_closing()
      && self.paths.get(path_id)?.active()
      && self.flags.contains(NeedSendNewToken))
    {
      return Ok(());
    }

    let frame = Frame::NewToken {
      token: self.token.clone().unwrap(), // always success
    };

    Connection::write_frame_to_packet(frame, out, st)?;
    st.ack_eliciting = true;
    st.in_flight = true;
    self.flags.remove(NeedSendNewToken);

    Ok(())
  }

  /// Populate buffered frame to packet payload buffer.
  fn try_write_buffered_frames(
    &mut self,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<()> {
    if !self.flags.contains(EnableMultipath) {
      return Ok(());
    }

    let path = self.paths.get(path_id)?;
    if pkt_type != PacketType::OneRTT
      || self.is_closing()
      || out.len() - st.written <= frame::MAX_STREAM_OVERHEAD
      || !path.active()
    {
      return Ok(());
    }

    // Get buffered frames on the path.
    let space = self
      .spaces
      .get_mut(path.space_id)
      .ok_or(Error::InternalError)?;
    if space.buffered.is_empty() {
      return Ok(());
    }
    debug!(
      "{} try to write buffered frames: path_id={} frames={}",
      self.trace_id,
      path_id,
      space.buffered.len()
    );

    while out.len() - st.written > frame::MAX_STREAM_OVERHEAD {
      let Some((frame, buffer_type)) = space.buffered.pop_front() else {
        break;
      };
      match frame {
        Frame::Stream {
          stream_id,
          offset,
          length,
          fin,
          data,
        } => {
          let stream = match self.streams.get_mut(stream_id) {
            Some(v) => v,
            _ => continue,
          };

          // Check acked range and write the first non-acked subrange
          let range = offset..offset + length as u64;
          if let Some(r) = stream.send.filter_acked(range, fin) {
            let data_len = Self::write_buffered_stream_frame_to_packet(
              stream_id,
              r.start,
              fin && r.end == offset + length as u64,
              data
                .slice((r.start - offset) as usize..(r.end - offset) as usize),
              out,
              buffer_type,
              st,
            )?;

            // Processing the following subrange.
            if r.start + (data_len as u64) < offset + length as u64 {
              let tail_len =
                (offset + length as u64 - r.start - data_len as u64) as usize;
              let frame = Frame::Stream {
                stream_id,
                offset: r.start + data_len as u64,
                length: tail_len,
                fin,
                data: data.slice(length - tail_len..),
              };
              space.buffered.push_front(frame, buffer_type);
            }

            if data_len == 0 && !r.is_empty() {
              break;
            }
          }
        }

        // Ignore other buffered frames.
        _ => continue,
      }
    }

    Ok(())
  }

  fn write_buffered_stream_frame_to_packet(
    stream_id: u64,
    offset: u64,
    mut fin: bool,
    mut data: Bytes,
    out: &mut [u8],
    buffer_type: BufferType,
    st: &mut FrameWriteStatus,
  ) -> Result<usize> {
    let out = &mut out[st.written..];
    if out.len() <= frame::MAX_STREAM_OVERHEAD {
      return Ok(0);
    }

    let hdr_len =
      frame::stream_header_wire_len(stream_id, offset, Some(out.len() as u64));
    let data_len = cmp::min(data.len(), out.len() - hdr_len);
    if data_len < data.len() {
      data.truncate(data_len);
      fin = false;
    }

    let hdr_len = frame::encode_stream_header(
      stream_id,
      offset,
      Some(data_len as u64),
      fin,
      out,
    )?;
    out[hdr_len..hdr_len + data.len()].copy_from_slice(&data);

    st.written += hdr_len + data_len;
    st.ack_eliciting = true;
    st.in_flight = true;
    st.has_data = true;
    st.buffer_flags.mark(buffer_type);
    st.frames.push(Frame::Stream {
      stream_id,
      offset,
      length: data.len(),
      fin,
      data,
    });
    Ok(data_len)
  }

  fn finish_packet_frames(
    out: &mut [u8],
    left: usize,
    st: &mut FrameWriteStatus,
  ) -> Result<()> {
    if st.frames.iter().any(|frame| {
      matches!(
        frame,
        Frame::PathResponse { .. } | Frame::PathChallenge { .. }
      )
    }) {
      if st.written < left {
        let frame = Frame::Paddings {
          len: left - st.written,
        };
        Self::write_frame_to_packet(frame, out, st)?;
        st.in_flight = true;
      }
      return Ok(());
    }

    let Some(&Frame::Stream {
      stream_id,
      offset,
      length,
      fin,
      ..
    }) = st.frames.last()
    else {
      return Ok(());
    };
    let hdr_len =
      frame::stream_header_wire_len(stream_id, offset, Some(length as u64));
    let omitted_hdr_len =
      frame::stream_header_wire_len(stream_id, offset, None);
    let written = st.written - hdr_len + omitted_hdr_len;
    if written < crate::MIN_PAYLOAD_LEN {
      return Ok(());
    }

    let start = st.written - length - hdr_len;
    frame::encode_stream_header(
      stream_id,
      offset,
      None,
      fin,
      &mut out[start..],
    )?;
    out.copy_within(start + hdr_len..st.written, start + omitted_hdr_len);
    st.written = written;
    Ok(())
  }

  /// Populate a QUIC frame to the give buffer.
  fn write_frame_to_packet(
    frame: Frame,
    out: &mut [u8],
    st: &mut FrameWriteStatus,
  ) -> Result<()> {
    // Check whether there is enough room to write the frame.
    if st.written + frame.wire_len() > out.len() {
      return Err(Error::Done);
    }

    st.written += frame.to_bytes(&mut out[st.written..])?;
    st.frames.push(frame);
    Ok(())
  }

  /// Process lost frames in all packet number spaces and prepare for retransmitting
  ///
  /// QUIC packets that are determined to be lost are not retransmitted whole.
  /// The same applies to the frames that are contained within lost packets.
  /// Instead, the information that might be carried in frames is sent again
  /// in new frames as needed.
  /// See RFC 9000 Section 13.3
  fn process_all_lost_frames(&mut self) {
    let mut failure = None;
    for (_, space) in self.spaces.iter_mut() {
      for lost_frame in space.lost.drain(..) {
        match lost_frame {
          // The HANDSHAKE_DONE frame MUST be retransmitted until it
          // is acknowledged.
          Frame::HandshakeDone if !self.flags.contains(HandshakeDoneAcked) => {
            self.flags.insert(NeedSendHandshakeDone);
          }

          // New connection IDs are sent in NEW_CONNECTION_ID frames
          // and retransmitted if the packet containing them is lost.
          Frame::NewConnectionId { seq_num, .. } => {
            self.cids.mark_scid_to_advertise(seq_num, true);
          }

          Frame::PathAbandon { dcid_seq_num, .. } => {
            self.cids.queue_path_abandon(dcid_seq_num);
          }

          // Retired connection IDs are sent in RETIRE_CONNECTION_ID
          // frames and retransmitted if the packet containing them is
          // lost.
          Frame::RetireConnectionId { seq_num } => {
            if let Err(error) = self.cids.queue_retirement(seq_num) {
              failure = Some(error);
            }
          }

          // NEW_TOKEN frames are retransmitted if the packet
          // containing them is lost.
          Frame::NewToken { .. } => {
            self.flags.insert(NeedSendNewToken);
          }

          // Data sent in CRYPTO frames is retransmitted according to
          // the rules in [QUIC-RECOVERY], until all data has been
          // acknowledged.
          Frame::Crypto { offset, length, .. } => {
            let level = space.id.to_level();
            let mut crypto_streams = self.crypto_streams.borrow_mut();
            if let Ok(stream) = crypto_streams.get_mut(level) {
              stream.send.retransmit(offset, length);
            }
          }

          // Application data sent in STREAM frames is retransmitted
          // in new STREAM frames unless the endpoint has sent a
          // RESET_STREAM for that stream.
          Frame::Stream {
            stream_id,
            offset,
            length,
            fin,
            ..
          } => {
            self
              .streams
              .on_stream_frame_lost(stream_id, offset, length, fin);
          }

          // Cancellation of stream transmission, as carried in a
          // RESET_STREAM frame, is sent until acknowledged or until
          // all stream data is acknowledged by the peer.
          Frame::ResetStream {
            stream_id,
            error_code,
            final_size,
          } => {
            self
              .streams
              .on_reset_stream_frame_lost(stream_id, error_code, final_size);
          }

          // An updated value is sent when the packet containing the
          // most recent MAX_STREAM_DATA frame for a stream is lost.
          Frame::MaxStreamData { stream_id, max } => {
            self.streams.on_max_stream_data_frame_lost(stream_id, max);
          }

          // An updated value is sent in a MAX_DATA frame if the packet
          // containing the most recently sent MAX_DATA frame is
          // declared lost.
          Frame::MaxData { max } => {
            self.streams.on_max_data_frame_lost(max);
          }

          // Request that a peer cease transmission of data on a stream,
          // as carried in a STOP_SENDING frame, is sent until acknowledged
          // or until receive-side of the stream is finished.
          Frame::StopSending {
            stream_id,
            error_code,
          } => {
            self
              .streams
              .on_stop_sending_frame_lost(stream_id, error_code);
          }

          // Request that a peer update its max_streams limit, is sent until
          // acknowledged or receive MAX_STREAMS frame from peer.
          Frame::StreamsBlocked { bidi, max } => {
            self.streams.on_streams_blocked_frame_lost(bidi, max);
          }

          // A new frame is sent if a packet containing the most recent
          // frame for a stream scope is lost, but only while the
          // endpoint is blocked on the corresponding limit.
          Frame::StreamDataBlocked { stream_id, max } => {
            self
              .streams
              .on_stream_data_blocked_frame_lost(stream_id, max);
          }

          // A new frame is sent if a packet containing the most recent
          // frame for a connection scope is lost, but only while the
          // endpoint is blocked on the corresponding limit.
          Frame::DataBlocked { max } => {
            self.streams.on_data_blocked_frame_lost(max);
          }

          // An updated value is sent when a packet containing the
          // most recent MAX_STREAMS for a stream type frame is
          // declared lost.
          Frame::MaxStreams { bidi, max } => {
            self.streams.on_max_streams_frame_lost(bidi, max);
          }

          // A PING frame contain no information, so lost PING frames
          // do not require repair. However, if it indicates the loss
          // of a PMTU probe, we will try to schedule a new probe.
          Frame::Ping {
            pmtu_probe: Some((path_id, probe_size)),
          } => {
            if let Ok(path) = self.paths.get_mut(path_id) {
              let peer_mds =
                self.peer_transport_params.max_udp_payload_size.min(65527)
                  as usize;
              path.dplpmtud.on_pmtu_probe_lost(probe_size, peer_mds);
              debug!(
                "{} lost MTU probe on path {:?} size={}",
                self.trace_id, path, probe_size
              );
            }
          }

          _ => (),
        }
      }
    }
    if let Some(error) = failure {
      let _ = self.close(false, error.to_wire(), b"");
    }
  }

  /// Select an available path for sending packet
  ///
  /// The selected path should have a packet that can be sent out, unless none
  /// of the paths are feasible.
  fn select_send_path(&mut self) -> Result<usize> {
    if !self.is_confirmed() || self.local_error.is_some() {
      return self.paths.get_active_path_id();
    }
    // Select an unvalidated path with path probing packets to send
    if self.is_established() {
      for (pid, path) in self.paths.iter_mut() {
        if path.dcid_seq.is_none()
          || path.is_abandon
          || !path.check_pending_validation_frames()
        {
          continue;
        }

        let has_probe = self
          .spaces
          .get(path.space_id)
          .is_some_and(|space| space.loss_probes > 0);
        if has_probe || path.recovery.check_can_send() {
          return Ok(pid);
        }
      }
    }

    // Multipath scheduling for Multipath QUIC
    if self.flags.contains(EnableMultipath) {
      // Select a validated path with sufficient congestion window by the
      // multipath scheduler.
      if self.check_pending_path_unaware_frames() {
        let s = match self.multipath_scheduler {
          Some(ref mut scheduler) => scheduler,
          None => return Err(Error::InternalError),
        };
        if let Ok(pid) =
          s.on_select(&mut self.paths, &mut self.spaces, &mut self.streams)
        {
          return Ok(pid);
        }
      }

      // Select a validated path with ACK/PTO/Buffered packets to send.
      let has_preferred = self.paths.check_has_preferred_path();
      for (pid, path) in self.paths.iter_mut() {
        if !path.active() {
          continue;
        }
        match self.spaces.get(path.space_id) {
          Some(space) => {
            if !space.recv_pkt_num_need_ack.is_empty() && space.need_send_ack {
              return Ok(pid);
            }
            if space.loss_probes > 0 {
              return Ok(pid);
            }
            if space.check_pending_buffered_frames()
              && path.check_sendable(has_preferred)
            {
              return Ok(pid);
            }
            if path.need_send_ping && path.recovery.check_can_send() {
              return Ok(pid);
            }
            continue;
          }
          None => continue,
        }
      }
    }

    // Select the active path
    self.paths.get_active_path_id().map_err(|error| {
      if self.is_multipath()
        && (self.check_pending_path_validation()
          || self.paths.iter().any(|(_, path)| {
            path.validated() && !path.is_abandon && path.dcid_seq.is_none()
          }))
      {
        Error::Done
      } else {
        error
      }
    })
  }

  fn check_zero_rtt_writable(&self) -> bool {
    !self.check_early_data_rejected()
      && self.tls_session.get_keys(Level::ZeroRTT).seal.is_some()
      && self.tls_session.get_keys(Level::OneRTT).seal.is_none()
  }

  fn check_handshake_finished_held(&self) -> bool {
    !self.flags.contains(SentHandshakePacket)
      && !self.tls_session.is_resumed()
      && self.tls_session.get_keys(Level::Handshake).seal.is_some()
  }

  fn check_sendable_data(
    &self,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<bool> {
    match pkt_type {
      PacketType::Initial => {
        let mut crypto_streams = self.crypto_streams.borrow_mut();
        Ok(crypto_streams.get_mut(Level::Initial)?.check_sendable())
      }
      PacketType::Handshake => {
        if self.check_handshake_finished_held() {
          return Ok(false);
        }
        let mut crypto_streams = self.crypto_streams.borrow_mut();
        Ok(crypto_streams.get_mut(Level::Handshake)?.check_sendable())
      }
      PacketType::OneRTT => {
        let path = self.paths.get(path_id)?;
        Ok(
          self.streams.check_pending_stream_frames()
            || self.spaces.check_pending_buffered_frames()
            || self.cids.check_pending_connection_id_frames()
            || path.need_send_ping
            || path.check_pending_validation_frames(),
        )
      }
      _ => Ok(false),
    }
  }

  fn check_keep_alive_wanted(&self) -> bool {
    self.is_established()
      && !self.is_closing()
      && self.streams.check_local_bidirectional_stream_open()
  }

  fn pad_initial_packet(
    &mut self,
    out: &mut [u8],
    initial_offset: usize,
    done: usize,
    plaintext: InitialPlaintext,
    padding_length: usize,
  ) -> Result<()> {
    let InitialPlaintext {
      #[cfg(feature = "qlog")]
      following_packets,
      mut transmission,
      mut bytes,
      header_offset,
      packet_number,
      packet_number_length,
      payload_offset,
      payload_length,
    } = plaintext;
    let crypto_overhead = self
      .tls_session
      .get_overhead(Level::Initial)
      .ok_or(Error::InternalError)?;
    let encrypted_length = payload_offset + payload_length + crypto_overhead;
    let padded_payload_length = payload_length + padding_length;
    bytes.resize(payload_offset + padded_payload_length + crypto_overhead, 0);
    let length = packet_number_length + padded_payload_length + crypto_overhead;
    let mut length_field = &mut bytes[header_offset..];
    length_field
      .write_varint_with_len(length as u64, crate::LENGTH_FIELD_LEN)?;

    let key = self.tls_session.reserve_packet_key(Level::Initial)?;
    let padded_length = packet::encrypt_packet(
      &mut bytes,
      None,
      packet_number,
      packet_number_length,
      padded_payload_length,
      payload_offset,
      key,
    )?;

    let coalesced_start = initial_offset + encrypted_length;
    out.copy_within(coalesced_start..done, coalesced_start + padding_length);
    out[initial_offset..initial_offset + padded_length]
      .copy_from_slice(&bytes[..padded_length]);
    if padding_length > 0 {
      let status = &mut transmission.write_status;
      status.in_flight = true;
      status.written += padding_length;
      status.frames.push(Frame::Paddings {
        len: padding_length,
      });
    }
    self.record_transmission(transmission, padded_length)?;
    #[cfg(feature = "qlog")]
    if let Some(qlog) = self.qlog.as_mut() {
      for event in following_packets {
        qlog.record(time::Instant::now(), event);
      }
    }
    Ok(())
  }

  /// Select packet type for outgoing packets
  fn select_send_packet_type(&mut self, pid: usize) -> Result<PacketType> {
    // Coalescing packets in order of increasing encryption levels
    // (Initial, 0-RTT, Handshake, 1-RTT) makes it more likely that the
    // receiver will be able to process all the packets in a single pass.
    let pkt_types = [
      PacketType::Initial,
      PacketType::Handshake,
      PacketType::OneRTT,
    ];
    let is_finished_held = self.check_handshake_finished_held();
    for pkt_type in pkt_types.iter() {
      // Only send packets in a space when we have the send keys for it.
      let level = pkt_type.to_level()?;
      if self.tls_session.get_keys(level).seal.is_none()
        || (*pkt_type == PacketType::Initial
          && self.flags.contains(SentHandshakePacket))
      {
        continue;
      }

      // We are ready to send data for this packet number space.
      let mut crypto_streams = self.crypto_streams.borrow_mut();
      if crypto_streams.get_mut(level)?.check_sendable()
        && !(is_finished_held && *pkt_type == PacketType::Handshake)
      {
        return Ok(*pkt_type);
      }

      // We are ready to send ack for this packet number space.
      let space_id = self.get_space_id(*pkt_type, pid)?;
      let space = self.spaces.get(space_id).ok_or(Error::InternalError)?;
      if *pkt_type == PacketType::Initial
        && self.tls_session.is_resumed()
        && self.tls_session.get_keys(Level::Handshake).seal.is_some()
        && crypto_streams.get_mut(Level::Handshake)?.check_sendable()
        && space.loss_probes == 0
        && space.lost.is_empty()
      {
        continue;
      }
      if space.need_send_ack {
        return Ok(*pkt_type);
      }

      // There are lost frames in this packet number space.
      if !space.lost.is_empty() {
        return Ok(*pkt_type);
      }

      // We need to send PTO probe packets.
      if space.loss_probes > 0 {
        return Ok(*pkt_type);
      }
    }

    if is_finished_held {
      return Err(Error::Done);
    }

    // If there are sendable, reset, stopped, almost full, blocked streams,
    // or need to update concurrency limits, use the 0RTT/1RTT packet.
    let path = self.paths.get(pid)?;
    if (self.is_established()
            // Note: The server's use of 1-RTT keys before the handshake is
            // complete is limited to sending data. BoringSSL will provide 1-RTT
            // write secret until the handshake is complete.
            // See RFC 9001 Section 5.7
            || self.tls_session.get_keys(Level::OneRTT).seal.is_some()
            || self.check_zero_rtt_writable())
      && (path.check_pending_validation_frames()
        || path.dplpmtud.check_probe_required()
        || path.need_send_ping
        || self.cids.check_pending_connection_id_frames()
        || self.streams.check_pending_stream_frames()
        || self.spaces.check_pending_buffered_frames())
    {
      if self.check_zero_rtt_writable() {
        return Ok(PacketType::ZeroRTT);
      }
      return Ok(PacketType::OneRTT);
    }

    Err(Error::Done)
  }

  /// Check whether there are any unsent frames that can be sent on any path.
  fn check_pending_path_unaware_frames(&self) -> bool {
    self.local_error.as_ref().is_some_and(|e| e.is_app)
      || self.cids.check_pending_connection_id_frames()
      || self.streams.check_pending_stream_frames()
  }

  /// Find space id for the specified packet type and path id.
  fn get_space_id(
    &self,
    pkt_type: PacketType,
    path_id: usize,
  ) -> Result<SpaceId> {
    if !self.flags.contains(EnableMultipath) {
      return pkt_type.to_space();
    }

    if pkt_type != PacketType::OneRTT {
      return pkt_type.to_space();
    }

    match self.paths.get(path_id) {
      Ok(path) => Ok(path.space_id),
      Err(e) => Err(e),
    }
  }

  /// Select the path that the incoming packet belongs to, or creates a new
  /// one if no existing path matches.
  fn get_or_create_path(
    &mut self,
    recv_pid: Option<usize>,
    dcid: &ConnectionId,
    info: &PacketInfo,
    _buf_len: usize,
  ) -> Result<usize> {
    // Note: If the incoming packet carrys an unknown dcid, just ignore and drop it.
    let (cid_seq, mut cid_pid) =
      self.cids.find_scid(dcid).ok_or(Error::Done)?;

    // The incoming packet arrived on the existing path (for Client/Server).
    if let Some(recv_pid) = recv_pid {
      let recv_path = self.paths.get_mut(recv_pid)?;
      let cid_item =
        recv_path.scid_seq.and_then(|v| self.cids.get_scid(v).ok());

      if cid_item.map(|c| &c.cid) != Some(dcid) {
        self.cids.mark_scid_used(cid_seq, recv_pid)?;
        recv_path.scid_seq = Some(cid_seq);
      }
      return Ok(recv_pid);
    }

    // The incoming packet arrived on a new path (for Server).
    if self.cids.zero_length_scid() {
      cid_pid = None;
    }
    let mut path = path::Path::new(
      info.dst,
      info.src,
      false,
      &self.recovery_conf,
      &self.trace_id,
    );

    path.scid_seq = Some(cid_seq);
    path.initiate_path_chal();

    // Try to create a packet number space for the new path in MPQUIC mode.
    if self.flags.contains(EnableMultipath) {
      match cid_pid {
        None => {
          // Found a new path initiated by client
          let space_id = self.spaces.add();
          path.space_id = space_id;
        }
        Some(cid_pid) => {
          // Found NAT rebinding: If path migration occurs, the new path
          // will simply share the same packet number space with the
          // original path.
          path.space_id = self.paths.get(cid_pid)?.space_id;
        }
      }
    }

    let pid = self.paths.insert_path(path)?;
    self.paths.get_mut(pid)?.update_trace_id(pid);
    if cid_pid.is_none() {
      self.cids.mark_scid_used(cid_seq, pid)?;
    }
    Ok(pid)
  }

  /// Return the amount of time until the next timeout event.
  pub(crate) fn timeout(&mut self) -> Option<time::Duration> {
    if self.is_closed() {
      return None;
    }

    let time = if self.is_draining() {
      // Draining timer takes precedence over all other timers. If it is
      // set, it means the connection is in draining state and there's
      // no need to process the other timers.
      self.timers.get(Timer::Draining)
    } else {
      // Use the lowest timer among all the other timers
      match self.paths.min_loss_detection_timer() {
        Some(time) => self.timers.set(Timer::LossDetection, time),
        None => self.timers.stop(Timer::LossDetection),
      }
      match self.paths.min_pacer_timer() {
        Some(time) => self.timers.set(Timer::Pacer, time),
        None => self.timers.stop(Timer::Pacer),
      }
      match self.paths.min_path_chal_timer() {
        Some(time) => self.timers.set(Timer::PathChallenge, time),
        None => self.timers.stop(Timer::PathChallenge),
      }
      match self.spaces.min_ack_timer() {
        Some(time) => self.timers.set(Timer::Ack, time),
        None => self.timers.stop(Timer::Ack),
      }
      if self.check_keep_alive_wanted() {
        self.timers.set(
          Timer::KeepAlive,
          self.last_activity_time + crate::KEEP_ALIVE_TIMEOUT,
        );
      } else {
        self.timers.stop(Timer::KeepAlive);
      }

      self.timers.next_timeout()
    };

    // Calculate duration since now.
    let d = time.map(|v| {
      let now = time::Instant::now();
      if v <= now {
        time::Duration::ZERO
      } else {
        v.duration_since(now)
      }
    });
    trace!("{} next timeout duration {:?}", self.trace_id(), d);
    d
  }

  /// Process timeout event on the connection.
  pub(crate) fn on_timeout(&mut self, now: time::Instant) {
    if self.is_closed() {
      return;
    }
    if self.is_draining() {
      if self.timers.check_expired(Timer::Draining, now) {
        self.timers.stop(Timer::Draining);
        self.flags.insert(Closed);
      }
      return;
    }
    for timer in Timer::iter() {
      if !self.timers.check_expired(timer, now) {
        continue;
      }
      trace!("{} timer {:?} timeout", self.trace_id, timer);

      let handshake_status = self.handshake_status();
      self.timers.stop(timer);
      match timer {
        Timer::LossDetection => {
          for (_, path) in self.paths.iter_mut() {
            if let Some(timer) = path.recovery.loss_detection_timer() {
              if timer > now {
                continue;
              }
              let (lost_pkts, lost_bytes) =
                path.recovery.on_loss_detection_timeout(
                  path.space_id,
                  &mut self.spaces,
                  handshake_status,
                  #[cfg(feature = "qlog")]
                  self.qlog.as_mut().filter(|writer| writer.check_ready()),
                  now,
                );
              self.stats.lost_count += lost_pkts;
              self.stats.lost_bytes += lost_bytes;

              // Write RecoveryMetricsUpdate event to qlog.
              #[cfg(feature = "qlog")]
              if let Some(qlog) =
                self.qlog.as_mut().filter(|writer| writer.check_ready())
              {
                path.recovery.qlog_recovery_metrics_updated(qlog, false);
              }
            }
          }
        }

        Timer::Ack => {
          for (_, space) in self.spaces.iter_mut() {
            if let Some(timer) = space.ack_timer {
              if timer > now {
                continue;
              }
              debug!("{} ack timeout for space {:?}", self.trace_id, space.id);
              space.need_send_ack = true;
              space.ack_timer = None;
            }
          }
        }

        Timer::Pacer => {
          for (_, path) in self.paths.iter_mut() {
            if let Some(timer) = path.recovery.pacer_timer
              && timer > now
            {
              continue;
            }
            path.recovery.pacer_timer = None;
          }
          self.mark_tickable(true);
        }

        Timer::Idle => {
          info!("{} idle timeout", self.trace_id);
          self.flags.insert(Closed);
          self.flags.insert(IdleTimeout);
        }

        Timer::Draining => self.flags.insert(Closed),

        Timer::KeyDiscard => self.tls_session.discard_prev_key(),

        Timer::KeepAlive => {
          if let Ok(path) = self.paths.get_active_mut() {
            path.need_send_ping = true;
          }
          self.last_activity_time = now;
        }

        Timer::PathChallenge => {
          self.paths.on_path_chal_timeout(now);
          if let Err(error) = self.remove_inactive_paths() {
            let _ = self.close(false, error.to_wire(), b"");
          }
        }

        Timer::Handshake => {
          info!("{} handshake timeout", self.trace_id);
          self.flags.insert(Closed);
          self.flags.insert(HandshakeTimeout);
        }
      }
    }
  }

  /// Return the idle timeout of the connection.
  fn idle_timeout(&mut self) -> Option<time::Duration> {
    if let Some(timeout) = self.network_idle_timeout {
      return (!timeout.is_zero())
        .then(|| self.with_minimum_idle_timeout(timeout));
    }

    // The idle timeout is disabled.
    if self.local_transport_params.max_idle_timeout == 0
      && self.peer_transport_params.max_idle_timeout == 0
    {
      return None;
    }

    // The effective value at an endpoint is computed as the minimum of
    // the two advertised values.
    let idle_timeout = if self.local_transport_params.max_idle_timeout == 0 {
      self.peer_transport_params.max_idle_timeout
    } else if self.peer_transport_params.max_idle_timeout == 0 {
      self.local_transport_params.max_idle_timeout
    } else {
      cmp::min(
        self.local_transport_params.max_idle_timeout,
        self.peer_transport_params.max_idle_timeout,
      )
    };
    Some(
      self.with_minimum_idle_timeout(time::Duration::from_millis(idle_timeout)),
    )
  }

  fn with_minimum_idle_timeout(
    &mut self,
    idle_timeout: time::Duration,
  ) -> time::Duration {
    // To avoid excessively small idle timeout periods, endpoints MUST
    // increase the idle timeout period to be at least three times the
    // current Probe Timeout (PTO).
    // See RFC 9000 Section 10.1
    let is_confirmed = self.handshake_status().is_confirmed;
    let path_pto = match self.paths.get_active_mut() {
      Ok(path) => path.recovery.current_probe_timeout(is_confirmed),
      Err(_) => time::Duration::ZERO,
    };
    cmp::max(idle_timeout, path_pto.saturating_mul(3))
  }

  fn restart_idle_timer(&mut self, now: time::Instant) {
    self.idle_activity_time = Some(now);
    self.update_idle_deadline();
  }

  fn update_idle_deadline(&mut self) {
    if let Some(now) = self.idle_activity_time
      && let Some(idle_timeout) = self.idle_timeout()
      && let Some(deadline) = now.checked_add(idle_timeout)
    {
      self.timers.set(Timer::Idle, deadline);
    } else {
      self.timers.stop(Timer::Idle);
    }
  }

  fn update_network_timeouts(&mut self) {
    if self.network_idle_timeout.is_none() {
      return;
    }
    let local = self.local_transport_params.max_idle_timeout;
    let peer = self.peer_transport_params.max_idle_timeout;
    let negotiated = if peer > 0 && (local == 0 || peer < local) {
      peer
    } else {
      local
    };
    self.network_idle_timeout = Some(adjust_client_idle_timeout(
      time::Duration::from_millis(negotiated),
    ));
    self.update_idle_deadline();
  }

  /// Whether encryption on the specified packet type should be disabled
  fn check_encryption_disabled(&self, pkt_type: PacketType) -> bool {
    pkt_type == PacketType::OneRTT && self.flags.contains(DisableEncryption)
  }

  /// Check whether the connection handshake is complete.
  pub fn is_established(&self) -> bool {
    self.flags.contains(HandshakeCompleted)
  }

  /// Check whether the connection handshake is confirmed.
  pub fn is_confirmed(&self) -> bool {
    self.flags.contains(HandshakeConfirmed)
  }

  /// Check whether the connection is resumed.
  pub fn is_resumed(&self) -> bool {
    self.tls_session.is_resumed()
  }

  /// Check whether the connection has a pending handshake that has progressed
  /// enough to send or receive early data.
  pub fn is_in_early_data(&self) -> bool {
    self.tls_session.is_in_early_data()
  }

  /// Check whether the multipath have been negotiated.
  pub fn is_multipath(&self) -> bool {
    self.flags.contains(EnableMultipath)
  }

  /// Return the negotiated application level protocol.
  pub fn application_proto(&self) -> &[u8] {
    self.tls_session.alpn_protocol()
  }

  /// Return the server name in the TLS SNI extension.
  pub fn server_name(&self) -> Option<&str> {
    self.tls_session.server_name()
  }

  /// Return the session data used by resumption.
  pub fn session(&self) -> Option<&[u8]> {
    self.tls_session.session()
  }

  pub fn take_received_sessions(&mut self) -> Vec<Vec<u8>> {
    self.tls_session.take_received_sessions()
  }

  pub fn check_handshake_flight_sent(&self) -> bool {
    self.is_established()
      && self.flags.contains(SentHandshakePacket)
      && !self
        .crypto_streams
        .borrow_mut()
        .get_mut(Level::Handshake)
        .is_ok_and(|stream| stream.check_sendable())
  }

  /// Return details why 0-RTT was accepted or rejected.
  pub fn early_data_reason(&self) -> tls::SslEarlyDataReason {
    self.tls_session.early_data_reason()
  }

  pub fn check_early_data_accepted(&self) -> bool {
    self.tls_session.early_data_reason()
      == tls::SslEarlyDataReason::ssl_early_data_accepted
  }

  pub fn check_early_data_rejected(&self) -> bool {
    self.tls_session.check_early_data_rejected()
  }

  pub fn copy_session_without_early_data(&self, buf: &[u8]) -> Result<Vec<u8>> {
    copy_session_without_early_data(buf, |session| {
      self.tls_session.copy_session_without_early_data(session)
    })
  }

  /// Return a string representation for reason why 0-RTT was accepted or rejected.
  pub fn early_data_reason_string(&self) -> Result<Option<&str>> {
    self.tls_session.early_data_reason_string()
  }

  /// Check whether the connection is draining.
  ///
  /// If true, the connection object can not yet be dropped, but no data can
  /// be sent or received.
  pub fn is_draining(&self) -> bool {
    self.timers.get(Timer::Draining).is_some()
  }

  /// Check whether the connection is closing.
  pub fn is_closing(&self) -> bool {
    self.local_error.is_some()
  }

  /// Check whether the connection is closed.
  ///
  /// If true, the connection object can be dropped.
  pub fn is_closed(&self) -> bool {
    self.flags.contains(Closed)
  }

  /// Check whether the connection was closed due to idle timeout.
  pub fn is_idle_timeout(&self) -> bool {
    self.flags.contains(IdleTimeout)
  }

  /// Check whether the connection was closed due to handshake timeout.
  pub fn is_handshake_timeout(&self) -> bool {
    self.flags.contains(HandshakeTimeout)
  }

  /// Check whether the connection was closed due to stateless reset.
  pub fn is_reset(&self) -> bool {
    self.flags.contains(GotReset)
  }

  fn start_draining(&mut self, now: time::Instant) {
    let deadline = self.paths.get_active().ok().and_then(|path| {
      let timeout = path.recovery.current_probe_timeout(self.is_confirmed());
      now.checked_add(timeout.saturating_mul(3))
    });
    if let Some(deadline) = deadline {
      self.timers.set(Timer::Draining, deadline);
    } else {
      self.flags.insert(Closed);
    }
  }

  pub(crate) fn abort(&mut self) {
    self.flags.insert(Closed);
    self.mark_tickable(true);
  }

  /// Close the connection.
  pub fn close(&mut self, app: bool, err: u64, reason: &[u8]) -> Result<()> {
    if self.is_closed() || self.is_draining() {
      return Err(Error::Done);
    }

    if self.local_error.is_some() {
      return Err(Error::Done);
    }

    if err > crate::codec::VINT_MAX {
      return Err(Error::InvalidOperation("close code out of range".into()));
    }
    self.local_error = Some(ConnectionError {
      is_app: app,
      error_code: err,
      frame: None,
      reason: {
        let bytes = &reason[..reason.len().min(crate::MAX_CLOSE_REASON_LEN)];
        let length = std::str::from_utf8(bytes)
          .map_or_else(|error| error.valid_up_to(), str::len);
        bytes[..length].to_vec()
      },
    });
    self.mark_tickable(true);
    Ok(())
  }

  /// Mark the connection as stateless reset by the peer.
  pub(crate) fn reset(&mut self) {
    if self.is_closed() || self.is_draining() {
      return;
    }

    // The connection is reset by the peer and it MUST enter the draining
    // period and not send any further packets on this connection.
    self.flags.insert(GotReset);
    self.start_draining(time::Instant::now());
  }

  /// Returns the error from the peer, if any.
  pub fn peer_error(&self) -> Option<&ConnectionError> {
    self.peer_error.as_ref()
  }

  /// Returns the local error, if any.
  pub fn local_error(&self) -> Option<&ConnectionError> {
    self.local_error.as_ref()
  }

  /// Return statistics about the connection.
  pub fn stats(&self) -> &ConnectionStats {
    &self.stats
  }

  /// Discard packet number space and related secrets.
  ///
  /// After QUIC has completed a move to a new encryption level, packet
  /// protection keys for previous encryption levels can be discarded.
  /// This occurs several times during the handshake, as well as when keys
  /// are updated.
  /// See RFC 9001 Section 4.9
  fn drop_space_state(&mut self, sid: SpaceId, now: time::Instant) {
    let level = match sid {
      SpaceId::Initial => Level::Initial,
      SpaceId::Handshake => Level::Handshake,
      _ => return,
    };

    // Discard unused keys for given level
    if self.tls_session.get_keys(level).open.is_none() {
      return;
    }
    self.tls_session.drop_keys(level);
    self.crypto_streams.borrow_mut().clear(level);

    self.discard_recovery_state(sid, now);
  }

  fn discard_recovery_state(&mut self, sid: SpaceId, now: time::Instant) {
    // When Initial and Handshake packet protection keys are discarded, all
    // packets that were sent with those keys can no longer be acknowledged
    // because their acknowledgments cannot be processed.
    // The sender MUST discard all recovery state associated with those
    // packets and MUST remove them from the count of bytes in flight.
    let handshake_status = self.handshake_status();
    if let Ok(path) = self.paths.get_active_mut() {
      path.recovery.on_pkt_num_space_discarded(
        sid,
        &mut self.spaces,
        handshake_status,
        now,
      );
    }
  }

  /// Return the handshake status
  fn handshake_status(&self) -> HandshakeStatus {
    let keys = self.tls_session.get_keys(Level::Handshake);

    HandshakeStatus {
      derived_handshake_keys: keys.seal.is_some() && keys.open.is_some(),
      peer_verified_address: self.flags.contains(PeerVerifiedInitialAddress),
      is_confirmed: self.is_confirmed(),
    }
  }

  /// Return scid of the active path
  pub fn scid(&self) -> Result<ConnectionId> {
    let seq = self
      .paths
      .get_active()?
      .scid_seq
      .ok_or(Error::InternalError)?;
    let item = self.cids.get_scid(seq)?;
    Ok(item.cid)
  }

  /// Return an iterator over source ConnectionIdItem
  pub fn scid_iter(&self) -> impl Iterator<Item = &ConnectionIdItem> {
    self.cids.scid_iter()
  }

  /// Provide additional source CID and trigger sending NEW_CONNECTION_ID
  /// frames.
  pub(crate) fn add_scid(
    &mut self,
    scid: ConnectionId,
    reset_token: u128,
    retire_if_needed: bool,
  ) -> Result<u64> {
    self
      .cids
      .add_scid(scid, Some(reset_token), true, None, retire_if_needed)
  }

  /// Return true if the source CID is zero length
  pub fn zero_length_scid(&self) -> bool {
    self.cids.zero_length_scid()
  }

  /// Return dcid of the active path
  pub fn dcid(&self) -> Result<ConnectionId> {
    let seq = self
      .paths
      .get_active()?
      .dcid_seq
      .ok_or(Error::InternalError)?;
    let item = self.cids.get_dcid(seq)?;
    Ok(item.cid)
  }

  /// Return an iterator over destination ConnectionIdItem
  pub fn dcid_iter(&self) -> impl Iterator<Item = &ConnectionIdItem> {
    self.cids.dcid_iter()
  }

  /// Return true if the destination CID is zero length
  pub fn zero_length_dcid(&self) -> bool {
    self.cids.zero_length_dcid()
  }

  /// Return original destination cid
  pub(crate) fn odcid(&self) -> Option<ConnectionId> {
    self.odcid
  }

  /// Return the unique trace id.
  pub fn trace_id(&self) -> &str {
    &self.trace_id
  }

  /// Set dcid provided by peer
  fn try_set_dcid_for_initial_path(
    &mut self,
    pid: usize,
    hdr: &PacketHeader,
  ) -> Result<()> {
    if self.flags.contains(GotPeerCid) {
      return Ok(());
    }

    if self.odcid.is_none() {
      self.odcid = Some(self.dcid()?);
    }
    self.set_initial_dcid(
      hdr.scid,
      self.peer_transport_params.stateless_reset_token,
      pid,
    )?;

    self.initial_peer_id = Some(hdr.scid);
    self.flags.insert(GotPeerCid);
    Ok(())
  }

  /// Set dcid for initial path of the connection
  fn set_initial_dcid(
    &mut self,
    cid: ConnectionId,
    reset_token: Option<u128>,
    path_id: usize,
  ) -> Result<()> {
    self.cids.set_initial_dcid(cid, reset_token, Some(path_id));
    self.paths.get_mut(path_id)?.dcid_seq = Some(0);

    Ok(())
  }

  /// Configure tls session to send transport parameters in the
  /// quic_transport_parameters extension in either the ClientHello or
  /// EncryptedExtensions handshake message.
  fn set_transport_params(&mut self) -> Result<()> {
    // Ensure desired wire values regardless of global defaults.
    let parameters = &self.local_transport_params;
    let mut capacity = 512;
    if let Some(information) = &parameters.version_information {
      if information.chosen_version != self.version
        || information.other_versions.len() >= usize::from(u16::MAX) / 4
      {
        return Err(Error::TransportParameterError);
      }
      capacity += information.other_versions.len() * 4;
    }
    let mut raw_params = vec![0; capacity];
    let len = TransportParams::encode(parameters, &mut raw_params)?;
    if len > usize::from(u16::MAX) {
      return Err(Error::TransportParameterError);
    }
    self.tls_session.set_transport_params(&raw_params[..len])?;

    Ok(())
  }

  /// Return a func for writing crypto data from the TLS session to the crypto stream.
  fn get_write_method(&mut self) -> tls::WriteMethod {
    let crypto_streams = self.crypto_streams.clone();
    Box::new(move |level, data| {
      let mut crypto_streams = crypto_streams.borrow_mut();
      let stream = crypto_streams.get_mut(level)?;
      stream.send.write(Bytes::copy_from_slice(data), false)?;
      Ok(())
    })
  }

  /// Send a Ping frame for keep-alive.
  ///
  /// If `path_addr` is `None`, a Ping frame will be sent on each active path.
  /// Otherwise, a Ping frame will be on the specified path.
  pub fn ping(&mut self, path_addr: Option<FourTuple>) -> Result<()> {
    self.paths.mark_ping(path_addr)?;
    self.mark_tickable(true);
    Ok(())
  }

  fn release_path(&mut self, index: usize) -> Result<()> {
    let path = self.paths.get(index)?;
    let space = path.space_id;
    if let Some(token) = self.cids.release_path(index, path.dcid_seq)? {
      self
        .events
        .add(Event::DcidRetired(ResetToken::from_u128(token)));
    }
    let path = self.paths.remove_path(index).ok_or(Error::InternalError)?;
    if path.recovery.stats.sent_count > 0
      && let (Some(owner), Some(queues)) = (self.index, &self.queues)
    {
      let addresses = FourTuple {
        local: path.local_addr(),
        remote: path.remote_addr(),
      };
      queues
        .borrow_mut()
        .released_paths
        .insert((owner, addresses));
    }
    if let Some(scheduler) = &mut self.multipath_scheduler {
      scheduler.on_path_updated(&mut self.paths, PathEvent::Abandoned(index));
    }
    if !self.paths.iter().any(|(_, path)| path.space_id == space)
      && let Some(state) = self.spaces.get_mut(space)
    {
      for packet in &mut state.sent {
        if packet.time_acked.is_none() && packet.time_lost.is_none() {
          state.lost.append(&mut packet.frames);
        }
      }
      self.process_all_lost_frames();
      if matches!(space, SpaceId::DataExt(_)) {
        self.spaces.drop(space);
      } else {
        *self.spaces.get_mut(space).ok_or(Error::InternalError)? =
          space::PacketNumSpace::new(space);
      }
    }
    self.mark_tickable(true);
    Ok(())
  }

  fn check_pending_path_validation(&self) -> bool {
    self.paths.iter().any(|(_, path)| {
      !path.is_abandon
        && path.dcid_seq.is_some()
        && !path.validated()
        && path.state() != path::PathState::Failed
    })
  }

  fn remove_inactive_paths(&mut self) -> Result<()> {
    let inactive: Vec<_> = self
      .paths
      .iter()
      .filter_map(|(index, path)| {
        (path.is_abandon || path.state() == path::PathState::Failed)
          .then_some(index)
      })
      .collect();
    if !inactive.is_empty()
      && self.paths.get_active().is_err()
      && !self.check_pending_path_validation()
    {
      let _ = self.close(false, Error::NoViablePath.to_wire(), b"");
      self.abort();
      return Err(Error::NoViablePath);
    }
    for index in inactive {
      self.release_path(index)?;
    }
    Ok(())
  }

  /// Client add a new path on the connection.
  pub fn add_path(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
  ) -> Result<u64> {
    if !self.flags.contains(HandshakeCompleted)
      || !self.is_multipath()
      || self.peer_transport_params.disable_active_migration
      || self.cids.zero_length_scid()
      || self.cids.zero_length_dcid()
    {
      return Err(Error::InvalidOperation("disallowed".into()));
    }

    if self.paths.get_path_id(&(local_addr, remote_addr)).is_some() {
      return Err(Error::Done);
    }

    if let Some(index) = self.paths.unused_path_at_capacity() {
      self.release_path(index)?;
    }
    let dcid_seq = self.cids.lowest_unused_dcid_seq();

    let mut path = path::Path::new(
      local_addr,
      remote_addr,
      false,
      &self.recovery_conf,
      &self.trace_id,
    );
    path.dcid_seq = dcid_seq;
    path.recovery.max_ack_delay =
      time::Duration::from_millis(self.peer_transport_params.max_ack_delay);
    let limit =
      self.peer_transport_params.max_udp_payload_size.min(65527) as usize;
    path.dplpmtud.apply_peer_limit(limit);
    path.recovery.update_max_datagram_size(limit, true);
    let pid = self.paths.insert_path(path)?;
    self.paths.get_mut(pid)?.update_trace_id(pid);

    if let Some(dcid_seq) = dcid_seq {
      self.cids.mark_dcid_used(dcid_seq, pid)?;
    }

    let path = self.paths.get_mut(pid)?;
    path.initiate_path_chal();

    // Create packet number space for the path when Multipath QUIC is enabled.
    path.space_id = self.spaces.add();

    self.mark_tickable(true);
    Ok(pid as u64)
  }

  /// Abandon a path for a Multipath QUIC connection.
  #[doc(hidden)]
  pub fn abandon_path(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
  ) -> Result<()> {
    if !self.flags.contains(EnableMultipath) {
      return Err(Error::InvalidOperation("disallowed".into()));
    }

    let pid = match self.paths.get_path_id(&(local_addr, remote_addr)) {
      Some(pid) => pid,
      None => return Ok(()),
    };

    // TODO: check number of active path
    if !self
      .paths
      .iter()
      .any(|(index, path)| index != pid && path.active())
    {
      return Err(Error::InvalidOperation(
        "cannot abandon the last active path".into(),
      ));
    }

    // Mark the path as abandoned.
    let sequence = self.paths.get(pid)?.scid_seq;
    self.release_path(pid)?;
    if let Some(sequence) = sequence {
      self.cids.queue_path_abandon(sequence);
    }
    Ok(())
  }

  /// Return an immutable reference to the specified path
  pub fn get_path(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
  ) -> Result<&path::Path> {
    let pid = self
      .paths
      .get_path_id(&(local_addr, remote_addr))
      .ok_or(Error::InvalidOperation("not found".into()))?;
    self.paths.get(pid)
  }

  /// Return an immutable reference to the active path
  pub fn get_active_path(&self) -> Result<&path::Path> {
    self.paths.get_active()
  }

  /// Return an mutable reference to the specified path
  pub fn get_path_stats(
    &mut self,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
  ) -> Result<&crate::PathStats> {
    let pid = self
      .paths
      .get_path_id(&(local_addr, remote_addr))
      .ok_or(Error::InvalidOperation("not found".into()))?;
    Ok(self.paths.get_mut(pid)?.stats())
  }

  /// Migrates the connection to the specified path.
  #[doc(hidden)]
  pub fn migrate_path(
    &mut self,
    _local_addr: SocketAddr,
    _remote_addr: SocketAddr,
  ) -> Result<()> {
    // TODO: support migration
    Err(Error::InvalidOperation("migration is unavailable".into()))
  }

  /// Return an iterator over path addresses.
  pub fn paths_iter(&self) -> FourTupleIter {
    // Instead of trying to identify whether packets will be sent on the
    // given 4-tuple, simply filter paths that cannot be used.
    FourTupleIter {
      addrs: self
        .paths
        .iter()
        .map(|(_, p)| FourTuple {
          local: p.local_addr(),
          remote: p.remote_addr(),
        })
        .collect(),
    }
  }

  /// Return an iterator over streams that have data to read or an error to collect.
  pub fn stream_readable_iter(&self) -> StreamIter {
    self.streams.readable_iter()
  }

  /// Return an iterator over streams that can be written
  pub fn stream_writable_iter(&self) -> StreamIter {
    self.streams.writable_iter()
  }

  /// Return an iterator over all the existing streams on the connection.
  pub fn stream_iter(&self) -> StreamIter {
    self.streams.iter()
  }

  /// Return true if the stream has enough flow control capacity to send data
  /// and application wants to send more data.
  pub(crate) fn check_stream_writable(&self, stream_id: u64) -> bool {
    self.streams.check_writable(stream_id)
  }

  /// Return true if application wants to read more data from the stream.
  pub(crate) fn check_stream_readable(&self, stream_id: u64) -> bool {
    self.streams.check_readable(stream_id)
  }

  pub(crate) fn notify_stream_stop(&mut self, stream_id: u64) {
    if let Some(stream) = self.streams.get_mut(stream_id) {
      stream.notify_on_stop();
    }
  }

  pub(crate) fn defer_stream_read(&mut self, stream_id: u64, deferred: bool) {
    if let Some(stream) = self.streams.get_mut(stream_id) {
      stream.defer_read(deferred);
    }
  }

  /// Set want write flag for a stream.
  pub fn stream_want_write(
    &mut self,
    stream_id: u64,
    want: bool,
  ) -> Result<()> {
    self.mark_tickable(true);
    self.streams.want_write(stream_id, want)
  }

  /// Set want read flag for a stream.
  pub fn stream_want_read(&mut self, stream_id: u64, want: bool) -> Result<()> {
    self.mark_tickable(true);
    self.streams.want_read(stream_id, want)
  }

  /// Read data from a stream
  pub fn stream_read(
    &mut self,
    stream_id: u64,
    out: &mut [u8],
  ) -> Result<(usize, bool)> {
    self.mark_tickable(true);
    #[cfg(feature = "qlog")]
    let read_off = self
      .qlog
      .as_ref()
      .is_some_and(qlog::QlogWriter::check_ready)
      .then(|| self.streams.stream_read_offset(stream_id).unwrap_or(0));

    match self.streams.stream_read(stream_id, out) {
      Ok((read, fin)) => {
        // Write QuicStreamDataMoved event to qlog
        #[cfg(feature = "qlog")]
        if let (Some(qlog), Some(offset)) = (&mut self.qlog, read_off) {
          Self::qlog_transport_data_read(qlog, stream_id, offset, read);
        }

        Ok((read, fin))
      }
      Err(e) => Err(e),
    }
  }

  /// Write data to a stream.
  pub fn stream_write(
    &mut self,
    stream_id: u64,
    buf: Bytes,
    fin: bool,
  ) -> Result<usize> {
    self.mark_tickable(true);
    #[cfg(feature = "qlog")]
    let write_off = self
      .qlog
      .as_ref()
      .is_some_and(qlog::QlogWriter::check_ready)
      .then(|| self.streams.stream_write_offset(stream_id).unwrap_or(0));

    match self.streams.stream_write(stream_id, buf, fin) {
      Ok(written) => {
        if !self.is_established()
          && self.early_stream_protocol.is_none()
          && !self.flags.contains(ApplicationReplaysEarlyData)
          && self.is_in_early_data()
        {
          self.early_stream_protocol = Some(self.application_proto().into());
        }

        // Write QuicStreamDataMoved event to qlog
        #[cfg(feature = "qlog")]
        if let (Some(qlog), Some(offset)) = (&mut self.qlog, write_off) {
          Self::qlog_transport_data_write(qlog, stream_id, offset, written);
        }
        Ok(written)
      }
      Err(e) => Err(e),
    }
  }

  /// Create a new stream with given stream id and priority.
  /// This is a low-level API for stream creation. It is recommended to use
  /// `stream_bidi_new` for bidirectional streams or `stream_uni_new` for
  /// undirectional streams.
  pub fn stream_new(
    &mut self,
    stream_id: u64,
    urgency: u8,
    incremental: bool,
  ) -> Result<()> {
    self.stream_set_priority(stream_id, urgency, incremental)
  }

  /// Create a new bidirectional stream with given stream priority.
  /// Return id of the created stream upon success.
  pub fn stream_bidi_new(
    &mut self,
    urgency: u8,
    incremental: bool,
  ) -> Result<u64> {
    self.mark_tickable(true);
    self.streams.stream_bidi_new(urgency, incremental)
  }

  /// Create a new undirectional stream with given stream priority.
  /// Return id of the created stream upon success.
  pub fn stream_uni_new(
    &mut self,
    urgency: u8,
    incremental: bool,
  ) -> Result<u64> {
    self.mark_tickable(true);
    self.streams.stream_uni_new(urgency, incremental)
  }

  /// Shutdown stream reading or writing.
  pub fn stream_shutdown(
    &mut self,
    stream_id: u64,
    direction: Shutdown,
    err: u64,
  ) -> Result<()> {
    self.mark_tickable(true);
    self.streams.stream_shutdown(stream_id, direction, err)
  }

  /// Set priority for a stream.
  pub fn stream_set_priority(
    &mut self,
    stream_id: u64,
    urgency: u8,
    incremental: bool,
  ) -> Result<()> {
    self.mark_tickable(true);
    self
      .streams
      .stream_set_priority(stream_id, urgency, incremental)
  }

  /// Return the stream's send capacity in bytes.
  pub fn stream_capacity(&self, stream_id: u64) -> Result<usize> {
    self.streams.stream_capacity(stream_id)
  }

  pub fn stream_buffered_len(&self, stream_id: u64) -> Result<u64> {
    self.streams.stream_buffered_len(stream_id)
  }

  /// Return true if the stream has enough send capacity.
  pub fn stream_writable(
    &mut self,
    stream_id: u64,
    len: usize,
  ) -> Result<bool> {
    let is_writable = self.streams.stream_writable(stream_id, len)?;
    if !is_writable {
      self.mark_tickable(true);
    }
    Ok(is_writable)
  }

  /// Return true if the stream has data to be read or an error to be collected.
  pub fn stream_readable(&self, stream_id: u64) -> bool {
    self.streams.stream_readable(stream_id)
  }

  /// Return true if the stream's receive-side final size is known,
  /// and the application has read all data from the stream.
  pub fn stream_finished(&self, stream_id: u64) -> bool {
    self.streams.stream_finished(stream_id)
  }

  /// Set user context for a stream.
  pub fn stream_set_context<T: Any + Send + Sync>(
    &mut self,
    stream_id: u64,
    ctx: T,
  ) -> Result<()> {
    self.streams.stream_set_context(stream_id, ctx)
  }

  /// Return the stream's user context.
  pub fn stream_context(&mut self, stream_id: u64) -> Option<&mut dyn Any> {
    self.streams.stream_context(stream_id)
  }

  pub fn peer_max_streams(&self, bidi: bool) -> u64 {
    self.streams.peer_max_streams(bidi)
  }

  /// Return immutable reference to streams
  pub(crate) fn get_streams(&self) -> &stream::StreamMap {
    &self.streams
  }

  /// Destroy the closed stream. It's only used by the Endpoint.
  pub(crate) fn stream_destroy(&mut self, stream_id: u64) {
    self.streams.stream_destroy(stream_id);
  }

  /// Return the internal identifier of the connection on the Endpoint. The
  /// internal identifier is not the same as the Connection ID as described
  /// in RFC 9000.
  pub fn index(&self) -> Option<u64> {
    self.index
  }

  /// Set the connection index on the Endpoint. It also enable generating
  /// endpoint-facing events.
  pub(crate) fn set_index(&mut self, v: u64) {
    self.index = Some(v);
    self.events.enable();
    self.streams.events.enable();
  }

  /// Set the queues shared by the endpoint and the connection.
  pub(crate) fn set_queues(&mut self, queues: Rc<RefCell<ConnectionQueues>>) {
    self.queues = Some(queues);
  }

  pub(crate) fn resume_verified_handshake(&mut self) {
    if !self.tls_session.check_certificate_verification_settled()
      || self.is_closing()
      || self.is_draining()
      || self.is_closed()
    {
      return;
    }

    let handshake = self.tls_session.process();

    if let Err(error) =
      self.process_tls_session(handshake, time::Instant::now())
    {
      self.close(false, error.to_wire(), b"").ok();
    } else if !self.is_established() {
      self.try_process_undecryptable_packets();
    }

    self.mark_tickable(true);
  }

  fn apply_early_limits(&mut self, parameters: &TransportParams) {
    self.streams.update_peer_stream_transport_params(
      stream::StreamTransportParams::from(parameters),
    );
    self.peer_transport_params.active_conn_id_limit =
      parameters.active_conn_id_limit;
    self.peer_transport_params.max_datagram_frame_size =
      parameters.max_datagram_frame_size;
    self.early_datagram_limit =
      Some(parameters.max_udp_payload_size.min(65527) as usize);
  }

  fn check_and_apply_session_parameters(&mut self) -> bool {
    if self.tls_session.is_completed()
      || self.tls_session.check_early_data_rejected()
      || self.flags.contains(AppliedPeerTransportParams)
    {
      self.session_parameters = None;
      return false;
    }
    if self.tls_session.is_in_early_data()
      && let Some(parameters) = self.session_parameters.take()
    {
      self.apply_early_limits(&parameters);
      return true;
    }
    false
  }

  /// Client start handshake.
  pub(crate) fn start_handshake(&mut self) -> Result<()> {
    if self.flags.contains(InitiatedClientHandshake) {
      return Ok(());
    }
    match self.tls_session.process() {
      Ok(()) | Err(Error::Done) => {
        self.flags.insert(InitiatedClientHandshake);
        self.check_and_apply_session_parameters();
        Ok(())
      }
      Err(error) => Err(error),
    }
  }

  /// Return an endpoint-facing event.
  pub(crate) fn poll(&mut self) -> Option<Event> {
    if let Some(event) = self.events.poll() {
      return Some(event);
    }
    if let Some(event) = self.streams.events.poll() {
      return Some(event);
    }
    None
  }

  /// Check whether internal events should be processed.
  pub(crate) fn check_ready(&mut self) -> bool {
    !self.events.is_empty()
      || !self.streams.events.is_empty()
      || self.streams.check_any_readable()
      || self.streams.check_any_writable()
      || self.is_closed()
  }

  /// Check whether the connection is tickable (i.e. on the tickable queue
  /// of the endpoint)
  pub(crate) fn check_tickable(&self) -> bool {
    self.flags.contains(Tickable)
  }

  /// Mark the connection as tickable.
  pub(crate) fn mark_tickable(&mut self, tickable: bool) {
    if tickable == self.check_tickable() {
      return;
    }

    if let Some(idx) = self.index {
      let mut queues = match &self.queues {
        Some(v) => v.borrow_mut(),
        None => unreachable!(),
      };
      if tickable {
        queues.tickable.insert(idx);
        self.flags.insert(Tickable);
      } else {
        queues.tickable.remove(&idx);
        self.flags.remove(Tickable);
      }
      trace!("{} marked tickable {}", self.trace_id, tickable);
    }
  }

  /// Check whether the connection is sendable (i.e. on the sendable queue
  /// of the endpoint)
  pub(crate) fn check_sendable(&self) -> bool {
    self.flags.contains(Sendable)
  }

  /// Mark the connection as sendable.
  pub(crate) fn mark_sendable(&mut self, sendable: bool) {
    if sendable == self.check_sendable() {
      return;
    }

    if let Some(idx) = self.index {
      let mut queues = match &self.queues {
        Some(v) => v.borrow_mut(),
        None => unreachable!(),
      };
      if sendable {
        queues.sendable.push(idx);
        self.flags.insert(Sendable);
      } else {
        queues.sendable.check_remove(idx);
        self.flags.remove(Sendable);
      }
      trace!("{} marked sendable {}", self.trace_id, sendable);
    }
  }

  /// Get user context for the connection.
  pub fn context(&mut self) -> Option<&mut dyn Any> {
    match self.context {
      Some(ref mut data) => Some(data.as_mut()),
      None => None,
    }
  }

  /// Set user context for the connection.
  pub fn set_context<T: Any + Send + Sync>(&mut self, data: T) {
    self.context = Some(Box::new(data))
  }

  /// Write a QuicParametersSet event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_quic_params_set(
    qlog: &mut qlog::QlogWriter,
    params: &TransportParams,
    owner: events::Owner,
    cipher: Option<tls::Algorithm>,
  ) {
    let ev_data = params.to_qlog(owner, cipher);
    qlog.record(time::Instant::now(), ev_data);
  }

  /// Write a QuicPacketReceived event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_quic_packet_received(
    qlog: &mut qlog::QlogWriter,
    hdr: &PacketHeader,
    pkt_num: u64,
    pkt_len: usize,
    payload_len: usize,
    qlog_frames: Vec<qlog::events::QuicFrame>,
  ) {
    let qlog_pkt_hdr = events::PacketHeader::new_with_type(
      hdr.pkt_type.to_qlog(),
      pkt_num,
      Some(hdr.version),
      Some(&hdr.scid),
      Some(&hdr.dcid),
    );
    let qlog_raw_info = events::RawInfo {
      length: Some(pkt_len as u64),
      payload_length: Some(payload_len as u64),
      data: None,
    };
    let ev_data = events::EventData::QuicPacketReceived {
      header: qlog_pkt_hdr,
      frames: Some(qlog_frames.into()),
      is_coalesced: None,
      retry_token: None,
      stateless_reset_token: None,
      supported_versions: None,
      raw: Some(qlog_raw_info),
      datagram_id: None,
      trigger: None,
    };
    qlog.record(time::Instant::now(), ev_data);
  }

  /// Write a QuicPacketSent event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_quic_packet_sent(
    hdr: &PacketHeader,
    pkt_num: u64,
    pkt_len: usize,
    payload_len: usize,
    qlog_frames: Vec<qlog::events::QuicFrame>,
  ) -> events::EventData {
    let qlog_pkt_hdr = events::PacketHeader::new_with_type(
      hdr.pkt_type.to_qlog(),
      pkt_num,
      Some(hdr.version),
      Some(&hdr.scid),
      Some(&hdr.dcid),
    );
    let qlog_raw_info = events::RawInfo {
      length: Some(pkt_len as u64),
      payload_length: Some(payload_len as u64),
      data: None,
    };
    events::EventData::QuicPacketSent {
      header: qlog_pkt_hdr,
      frames: Some(qlog_frames.into()),
      is_coalesced: None,
      retry_token: None,
      stateless_reset_token: None,
      supported_versions: None,
      raw: Some(qlog_raw_info),
      datagram_id: None,
      is_mtu_probe_packet: None,
      send_at_time: None,
      trigger: None,
    }
  }

  /// Write a QuicStreamDataMoved event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_quic_data_acked(
    qlog: &mut qlog::QlogWriter,
    stream_id: u64,
    offset: u64,
    length: usize,
  ) {
    let ev_data = events::EventData::QuicStreamDataMoved {
      stream_id: Some(stream_id),
      offset: Some(offset),
      length: Some(length as u64),
      from: Some(events::DataRecipient::Transport),
      to: Some(events::DataRecipient::Dropped),
      raw: None,
    };
    qlog.record(time::Instant::now(), ev_data);
  }

  /// Write a QuicStreamDataMoved event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_transport_data_read(
    qlog: &mut qlog::QlogWriter,
    stream_id: u64,
    read_off: u64,
    read: usize,
  ) {
    let ev_data = qlog::events::EventData::QuicStreamDataMoved {
      stream_id: Some(stream_id),
      offset: Some(read_off),
      length: Some(read as u64),
      from: Some(qlog::events::DataRecipient::Transport),
      to: Some(qlog::events::DataRecipient::Application),
      raw: None,
    };
    qlog.record(time::Instant::now(), ev_data);
  }

  /// Write a QuicStreamDataMoved event to the qlog.
  #[cfg(feature = "qlog")]
  fn qlog_transport_data_write(
    qlog: &mut qlog::QlogWriter,
    stream_id: u64,
    write_off: u64,
    written: usize,
  ) {
    let ev_data = qlog::events::EventData::QuicStreamDataMoved {
      stream_id: Some(stream_id),
      offset: Some(write_off),
      length: Some(written as u64),
      from: Some(qlog::events::DataRecipient::Application),
      to: Some(qlog::events::DataRecipient::Transport),
      raw: None,
    };
    qlog.record(time::Instant::now(), ev_data);
  }
}

/// A set of crypto streams for Initial/Handshake/1RTT level.
struct CryptoStreams {
  streams: [Stream; 3],
}

impl CryptoStreams {
  /// Create crypto streams for Initial/Handshake/1RTT level.
  pub fn new() -> Self {
    CryptoStreams {
      streams: [
        CryptoStreams::new_stream(),
        CryptoStreams::new_stream(),
        CryptoStreams::new_stream(),
      ],
    }
  }

  /// Get crypto stream for the given encryption level.
  pub fn get_mut(&mut self, level: Level) -> Result<&mut Stream> {
    match level {
      Level::Initial => Ok(&mut self.streams[0]),
      Level::Handshake => Ok(&mut self.streams[1]),
      Level::OneRTT => Ok(&mut self.streams[2]),
      _ => Err(Error::InternalError),
    }
  }

  /// Clear a crypto stream when dropping the corresponding keys.
  pub fn clear(&mut self, level: Level) {
    match level {
      Level::Initial => {
        self.streams[0] = CryptoStreams::new_stream();
      }
      Level::Handshake => {
        self.streams[1] = CryptoStreams::new_stream();
      }
      _ => (),
    }
  }

  /// Create a crypto stream.
  ///
  /// Data sent in CRYPTO frames is not flow controlled in the same way as
  /// stream data. QUIC relies on the implementation to avoid excessive
  /// buffering of data
  fn new_stream() -> Stream {
    Stream::new(true, true, u64::MAX, u64::MAX, stream::MAX_STREAM_WINDOW)
  }
}

/// Collection of packets which were received before decryption keys are available.
struct UndecryptablePackets {
  handshake_pkts: VecDeque<(Vec<u8>, PacketInfo)>,
  onertt_pkts: VecDeque<(Vec<u8>, PacketInfo)>,
  capacity: usize,
}

impl UndecryptablePackets {
  fn new(capacity: usize) -> Self {
    Self {
      handshake_pkts: VecDeque::new(),
      onertt_pkts: VecDeque::new(),
      capacity,
    }
  }

  fn push(
    &mut self,
    pkt_type: &PacketType,
    pkt: Vec<u8>,
    info: &PacketInfo,
  ) -> bool {
    if self.handshake_pkts.len() + self.onertt_pkts.len() >= self.capacity {
      return false;
    }
    let queue = match pkt_type {
      PacketType::Handshake => &mut self.handshake_pkts,
      PacketType::OneRTT => &mut self.onertt_pkts,
      _ => return false,
    };
    queue.push_back((pkt, *info));
    true
  }

  fn pop(&mut self, pkt_type: &PacketType) -> Option<(Vec<u8>, PacketInfo)> {
    match pkt_type {
      PacketType::Handshake => self.handshake_pkts.pop_front(),
      PacketType::OneRTT => self.onertt_pkts.pop_front(),
      _ => None,
    }
  }

  fn is_empty(&self, pkt_type: &PacketType) -> bool {
    match pkt_type {
      PacketType::Handshake => self.handshake_pkts.is_empty(),
      PacketType::OneRTT => self.onertt_pkts.is_empty(),
      _ => true,
    }
  }

  fn check_all_empty(&self) -> bool {
    self.handshake_pkts.is_empty() && self.onertt_pkts.is_empty()
  }
}

/// Various flags of QUIC connection
#[bitflags]
#[repr(u32)]
#[derive(Clone, Copy)]
enum ConnectionFlags {
  /// The version negotiation has been performed.
  DidVersionNegotiation = 1 << 0,

  /// The stateless retry has been performed.
  DidRetry = 1 << 1,

  /// The initial secrets have been derived.
  DerivedInitialSecrets = 1 << 2,

  /// The client's session has been started to handshake.
  InitiatedClientHandshake = 1 << 3,

  /// The peer's cid has been saved.
  GotPeerCid = 1 << 4,

  /// The peer's transport parameters have been processed.
  AppliedPeerTransportParams = 1 << 5,

  /// The peer has verified local initial address.
  PeerVerifiedInitialAddress = 1 << 6,

  /// The handshake has been completed.
  HandshakeCompleted = 1 << 7,

  /// The connection has been confirmed.
  HandshakeConfirmed = 1 << 8,

  /// The connection has been closed.
  Closed = 1 << 9,

  /// The connection was closed due to the idle timeout.
  IdleTimeout = 1 << 10,

  /// The connection was closed due to handshake timeout.
  HandshakeTimeout = 1 << 11,

  /// The connection was closed due to stateless reset.
  GotReset = 1 << 12,

  /// An ack-eliciting packet should be sent.
  NeedSendAckEliciting = 1 << 13,

  /// A NewToken frame should be sent.
  NeedSendNewToken = 1 << 14,

  /// A HandshakeDone frame should be sent.
  NeedSendHandshakeDone = 1 << 15,

  /// The client has acknowledged the server's HandshakeDone.
  HandshakeDoneAcked = 1 << 16,

  /// The connection has sent an ack-eliciting packet since receiving a packet.
  /// It is used for resetting Idle timer.
  SentAckElicitingSinceRecvPkt = 1 << 17,

  /// The connection is in the tickable queue of the endpoint.
  Tickable = 1 << 18,

  /// The connection is in the sendable queue of the endpoint.
  Sendable = 1 << 19,

  /// The multipath extension is successfully negotiated.
  EnableMultipath = 1 << 20,

  /// The disable_1rtt_encryption is successfully negotiated.
  DisableEncryption = 1 << 21,

  SentHandshakePacket = 1 << 22,

  RetransmittedZeroRttData = 1 << 23,
  ProcessingBufferedPackets = 1 << 24,
  ApplicationReplaysEarlyData = 1 << 25,
}

/// Statistics about a QUIC connection.
#[repr(C)]
#[derive(Default)]
pub struct ConnectionStats {
  /// Total number of received packets.
  pub recv_count: u64,

  /// Total number of bytes received on the connection.
  pub recv_bytes: u64,

  /// Total number of sent packets.
  pub sent_count: u64,

  /// Total number of bytes sent on the connection.
  pub sent_bytes: u64,

  /// Total number of lost packets.
  pub lost_count: u64,

  /// Total number of bytes lost on the connection.
  pub lost_bytes: u64,
}

struct Transmission {
  hdr: PacketHeader,
  pkt_num: u64,
  now: time::Instant,
  path_id: usize,
  write_status: FrameWriteStatus,
}

struct InitialPlaintext {
  transmission: Transmission,
  #[cfg(feature = "qlog")]
  following_packets: Vec<events::EventData>,
  bytes: Vec<u8>,
  header_offset: usize,
  packet_number: u64,
  packet_number_length: usize,
  payload_offset: usize,
  payload_length: usize,
}

/// FrameWriteStatus is used to collect various states during writing frames
/// to a QUIC packet.
#[derive(Clone, Debug, Default)]
struct FrameWriteStatus {
  /// Number of bytes written to the packet payload
  written: usize,

  /// Frames written to the packet payload
  frames: Vec<Frame>,

  /// Whether it contains frames other than ACK, PADDING, and CONNECTION_CLOSE
  ack_eliciting: bool,

  /// Whether it is an in-flight packet (ack-eliciting packet or contain a
  /// PADDING frame)
  in_flight: bool,

  /// Whether it contains CRYPTO or STREAM frame
  has_data: bool,

  /// Whether it contains a PATH_CHALLENGE frame
  challenge: Option<[u8; 8]>,

  /// Whether a PING frame should be added to elicit an ACK from the peer.
  ack_elicit_required: bool,

  /// Whether the congestion window should be ignored.
  is_probe: bool,

  /// Whether it is a PMTU probe packet
  is_pmtu_probe: bool,

  /// Whether it consumes the pacer's tokens
  pacing: bool,

  /// Packet overhead (i.e. packet header and crypto overhead) in bytes
  overhead: usize,

  /// Status about buffered frames written to the packet.
  buffer_flags: BufferFlags,

  is_full: bool,
}

/// Handshake status for loss recovery
#[derive(Clone, Copy, Debug)]
struct HandshakeStatus {
  /// Whether the Handshake keys have been derived.
  derived_handshake_keys: bool,

  /// Whether the peer has verified local initial address.
  peer_verified_address: bool,

  /// whether the connection handshake is complete.
  is_confirmed: bool,
}

mod chaos;
mod cid;
mod flowcontrol;
pub mod path;
mod pmtu;
mod recovery;
pub(crate) mod rtt;
pub(crate) mod space;
pub(crate) mod stream;
pub(crate) mod timer;

#[cfg(test)]
pub(crate) mod tests {
  use super::*;
  use crate::h3::connection::Http3Connection;
  use crate::h3::{Http3Config, Http3Error, Http3Event};
  use crate::ranges::RangeSet;
  use crate::tls::Algorithm;
  use crate::tls::Open;
  use crate::tls::TlsConfig;
  use crate::tls::key;
  use core::ops::Range;

  fn create_client() -> Connection {
    create_client_with_limit(crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE)
  }
  fn create_client_with_limit(limit: usize) -> Connection {
    create_client_with_sizes(limit, 8)
  }

  fn create_client_with_sizes(
    limit: usize,
    connection_id_length: usize,
  ) -> Connection {
    let mut config = Config::new().unwrap();
    config.set_cid_len(connection_id_length);
    config.set_send_udp_payload_size(limit);
    config.set_omit_client_initial_scid(true);
    config.set_tls_config(
      TlsConfig::new_client_config(vec![b"h3".to_vec()], false).unwrap(),
    );
    Connection::new_client(
      &ConnectionId::default(),
      "127.0.0.1:50000".parse().unwrap(),
      "127.0.0.1:443".parse().unwrap(),
      Some("example.com"),
      &config,
    )
    .unwrap()
  }

  #[test]
  fn only_matching_protocols_can_replay_early_stream_bytes() {
    let mut client = create_client();
    assert!(client.validate_replay_protocol(b"http/0.9").is_ok());
    client.early_stream_protocol = Some(b"h3".as_slice().into());
    assert!(client.validate_replay_protocol(b"h3").is_ok());
    assert!(matches!(
      client.validate_replay_protocol(b"http/0.9"),
      Err(Error::TlsFail(_))
    ));
    assert!(client.validate_replay_protocol(b"").is_err());
    client.enable_application_replay();
    assert!(client.validate_replay_protocol(b"http/0.9").is_ok());
  }

  #[test]
  fn draining_preserves_the_reason_when_an_earlier_timer_expires() {
    let mut client = create_client();
    let now = time::Instant::now();
    client.timers.set(Timer::Idle, now);
    client.timers.set(Timer::Handshake, now);
    client.reset();
    let deadline = client.timers.get(Timer::Draining).unwrap();
    client.on_timeout(now);
    assert!(!client.is_closed());
    client.on_timeout(deadline);
    assert!(client.is_closed());
    assert!(client.is_reset());
    assert!(!client.is_idle_timeout());
    assert!(!client.is_handshake_timeout());
  }

  #[test]
  fn initial_datagram_accounts_for_pending_and_active_peer_limits() {
    let parameters = TransportParams {
      max_udp_payload_size: 1200,
      ..TransportParams::default()
    };
    let mut client = create_client_with_limit(1250);
    client.session_parameters = Some(Box::new(parameters.clone()));
    assert_eq!(client.set_token(vec![1; 1170]), Err(Error::InvalidToken));
    client.session_parameters = None;
    client.apply_early_limits(&parameters);
    assert_eq!(client.set_token(vec![1; 1170]), Err(Error::InvalidToken));
    client.set_token(vec![1; 1100]).unwrap();
    assert_eq!(client.send(&mut [0; 1500]).unwrap().0, 1200);
  }

  #[test]
  fn initial_datagram_rechecks_the_limit_when_parameters_arrive_last() {
    let mut client = create_client_with_limit(1250);
    client.set_token(vec![1; 1170]).unwrap();
    let mut encoded = [0; 512];
    let length = TransportParams::encode(
      &TransportParams {
        max_udp_payload_size: 1200,
        ..TransportParams::default()
      },
      &mut encoded,
    )
    .unwrap();
    let mut input = vec![0; 8];
    input.extend_from_slice(&(length as u64).to_be_bytes());
    input.extend_from_slice(&encoded[..length]);
    assert_eq!(client.set_session(&input), Err(Error::InvalidToken));
    assert!(client.session_parameters.is_none());
    assert_eq!(client.send(&mut [0; 1500]).unwrap().0, 1250);
  }

  #[test]
  fn early_datagrams_observe_the_previous_peer_and_local_limits() {
    for (local, remote, expected) in
      [(1250, 1200, 1200), (1200, 1250, 1200), (1400, 1300, 1250)]
    {
      let mut client = create_client_with_limit(local);
      client.apply_early_limits(&TransportParams {
        max_udp_payload_size: remote,
        ..TransportParams::default()
      });
      assert_eq!(client.max_datagram_size(0), expected);
      let mut output = [0; 1500];
      assert_eq!(client.send(&mut output).unwrap().0, expected);
    }
  }

  #[test]
  fn pending_handshakes_retain_the_previous_limits_until_early_data() {
    let mut client = create_client();
    client.session_parameters = Some(Box::new(TransportParams::default()));
    assert!(!client.check_and_apply_session_parameters());
    assert!(client.session_parameters.is_some());
    client.flags.insert(AppliedPeerTransportParams);
    assert!(!client.check_and_apply_session_parameters());
    assert!(client.session_parameters.is_none());
  }

  #[test]
  fn handshake_start_freezes_the_session_and_rejects_oversized_close_codes() {
    let mut client = create_client();
    client.start_handshake().unwrap();
    client.start_handshake().unwrap();
    assert!(client.flags.contains(InitiatedClientHandshake));
    assert!(matches!(
      client.set_token(vec![1]),
      Err(Error::InvalidOperation(_))
    ));
    assert!(
      client
        .close(false, crate::codec::VINT_MAX + 1, b"")
        .is_err()
    );
    assert!(client.local_error.is_none());
    client.close(false, crate::codec::VINT_MAX, b"").unwrap();
  }

  fn client_with_second_path() -> (Connection, usize) {
    client_with_candidate(true)
  }

  fn client_with_candidate(validated: bool) -> (Connection, usize) {
    let mut client = create_client();
    client.flags.insert(HandshakeCompleted);
    client.flags.insert(HandshakeConfirmed);
    client.flags.insert(EnableMultipath);
    client.paths.enable_multipath();
    client.multipath_scheduler =
      Some(build_multipath_scheduler(&client.multipath_conf));

    let mut candidate = path::Path::new(
      "127.0.0.1:50001".parse().unwrap(),
      "127.0.0.1:443".parse().unwrap(),
      validated,
      &client.recovery_conf,
      "",
    );
    candidate.set_active(validated);
    candidate.dcid_seq = Some(1);
    candidate.space_id = client.spaces.add();
    let index = client.paths.insert_path(candidate).unwrap();
    (client, index)
  }

  pub(crate) fn abandon_last_path(client: &mut Connection) -> Result<()> {
    client.flags.insert(EnableMultipath);
    client.paths.enable_multipath();
    let primary = client.paths.get_active_path_id()?;
    let header = PacketHeader {
      pkt_type: PacketType::OneRTT,
      version: client.version,
      dcid: ConnectionId::default(),
      scid: ConnectionId::default(),
      pkt_num: 1,
      pkt_num_len: 1,
      token: None,
      key_phase: false,
    };
    client.recv_frame(
      Frame::PathAbandon {
        dcid_seq_num: 0,
        error_code: 0,
        reason: Vec::new(),
      },
      &header,
      primary,
      SpaceId::Data,
      time::Instant::now(),
    )?;
    client.remove_inactive_paths()
  }

  #[test]
  fn retirement_waits_for_validation_of_the_remaining_path() {
    for succeeds in [false, true] {
      let (mut client, index) = client_with_candidate(false);
      let primary = client.paths.get_active_path_id().unwrap();
      let header = PacketHeader {
        pkt_type: PacketType::OneRTT,
        version: client.version,
        dcid: ConnectionId::default(),
        scid: ConnectionId::default(),
        pkt_num: 1,
        pkt_num_len: 1,
        token: None,
        key_phase: false,
      };
      client
        .spaces
        .get_mut(SpaceId::Data)
        .unwrap()
        .least_received_packet_number = Some(0);
      let now = time::Instant::now();
      for retire_prior_to in [0, 1] {
        client
          .recv_frame(
            Frame::NewConnectionId {
              seq_num: 1,
              retire_prior_to,
              conn_id: ConnectionId::new(&[1; 8]),
              reset_token: ResetToken::from_u128(1),
            },
            &header,
            primary,
            SpaceId::Data,
            now,
          )
          .unwrap();
        if retire_prior_to == 0 {
          client.cids.mark_dcid_used(1, index).unwrap();
          client
            .paths
            .on_path_chal_sent(index, [7; 8], 1200, now)
            .unwrap();
        }
      }
      client.try_allocate_cids_from_peer();
      assert_eq!(client.paths.get(primary).unwrap().dcid_seq, None);
      assert!(
        client
          .read_max_ack_delay(
            SpaceId::Data,
            crate::ACK_DECIMATION_RECEIVED_PACKETS
          )
          .is_ok()
      );
      assert_eq!(client.select_send_path(), Err(Error::Done));
      if succeeds {
        assert_eq!(client.paths.on_path_resp_received([7; 8]), Some(index));
        assert_eq!(client.select_send_path(), Ok(index));
      } else {
        for attempt in 0..path::MAX_PROBING_TIMEOUTS {
          if attempt > 0 {
            client
              .paths
              .on_path_chal_sent(index, [7; 8], 1200, now)
              .unwrap();
          }
          client
            .paths
            .on_path_chal_timeout(now + time::Duration::from_secs(10));
        }
        assert_eq!(client.remove_inactive_paths(), Err(Error::NoViablePath));
      }
    }
  }

  #[test]
  fn a_retired_path_id_does_not_close_a_path_awaiting_a_replacement() {
    let (mut client, index) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    let header = PacketHeader {
      pkt_type: PacketType::OneRTT,
      version: client.version,
      dcid: ConnectionId::default(),
      scid: ConnectionId::default(),
      pkt_num: 1,
      pkt_num_len: 1,
      token: None,
      key_phase: false,
    };
    for (seq_num, retire_prior_to) in [(1, 0), (1, 1), (2, 1)] {
      client
        .recv_frame(
          Frame::NewConnectionId {
            seq_num,
            retire_prior_to,
            conn_id: ConnectionId::new(&[seq_num as u8; 8]),
            reset_token: ResetToken::from_u128(u128::from(seq_num)),
          },
          &header,
          primary,
          SpaceId::Data,
          time::Instant::now(),
        )
        .unwrap();
      client.try_allocate_cids_from_peer();
      if retire_prior_to == 0 {
        client.cids.mark_dcid_used(1, index).unwrap();
        let candidate = client.paths.get(index).unwrap();
        let addresses = (candidate.local_addr(), candidate.remote_addr());
        client.abandon_path(addresses.0, addresses.1).unwrap();
      } else if seq_num == 1 {
        assert_eq!(client.paths.get(primary).unwrap().dcid_seq, None);
        assert_eq!(client.select_send_path(), Err(Error::Done));
        assert!(matches!(client.send(&mut [0; 1500]), Err(Error::Done)));
      } else {
        assert_eq!(client.paths.get(primary).unwrap().dcid_seq, Some(2));
        assert_eq!(client.select_send_path(), Ok(primary));
      }
    }
  }

  #[test]
  fn small_packets_keep_unsent_stream_control_frames() {
    let mut client = create_client();
    let primary = client.paths.get_active_path_id().unwrap();
    for identifier in 0..32 {
      client.streams.mark_stopped(identifier, true, 0);
      client.streams.mark_reset(identifier, true, 0, 0);
      client.streams.mark_blocked(identifier, true, 0);
    }

    let mut total = 0;
    for _ in 0..96 {
      let mut status = FrameWriteStatus::default();
      let result = client.try_write_stream_control_frames(
        &mut [0; 12],
        &mut status,
        PacketType::OneRTT,
        primary,
      );
      assert!(status.written <= 12);
      total += status.frames.len();
      if result.is_ok() {
        break;
      }
      assert!(matches!(result, Err(Error::Done)));
      assert!(!status.frames.is_empty());
    }
    assert_eq!(total, 96);
    assert_eq!(client.streams.stopped().len(), 0);
    assert_eq!(client.streams.reset().len(), 0);
    assert_eq!(client.streams.blocked().len(), 0);
  }

  #[test]
  fn the_active_path_gets_the_only_replacement_destination_id() {
    let (mut client, index) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    client.paths.get_mut(index).unwrap().set_active(false);
    let hdr = PacketHeader {
      pkt_type: PacketType::OneRTT,
      version: client.version,
      dcid: ConnectionId::default(),
      scid: ConnectionId::default(),
      pkt_num: 1,
      pkt_num_len: 1,
      token: None,
      key_phase: false,
    };
    for (seq_num, retire_prior_to) in [(1, 0), (2, 1), (3, 3)] {
      client
        .recv_frame(
          Frame::NewConnectionId {
            seq_num,
            retire_prior_to,
            conn_id: ConnectionId::new(&[seq_num as u8; 8]),
            reset_token: ResetToken::from_u128(u128::from(seq_num)),
          },
          &hdr,
          primary,
          SpaceId::Data,
          time::Instant::now(),
        )
        .unwrap();
      if seq_num == 1 {
        client.cids.mark_dcid_used(1, index).unwrap();
      }
    }
    assert_eq!(client.paths.get_active_path_id().unwrap(), primary);
    assert_eq!(client.paths.get(primary).unwrap().dcid_seq, Some(3));
    assert_eq!(client.paths.get(index).unwrap().dcid_seq, None);
  }

  #[test]
  fn path_abandon_follows_the_peer_destination_id_and_repeats_on_loss() {
    let (mut client, index) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    client.cids = cid::ConnectionIdMgr::new(
      4,
      &ConnectionId::new(&[11; 8]),
      primary,
      Some(11),
    );
    let sequence = client
      .cids
      .add_scid(
        ConnectionId::new(&[12; 8]),
        Some(12),
        false,
        Some(index),
        false,
      )
      .unwrap();
    let path = client.paths.get_mut(index).unwrap();
    path.scid_seq = Some(sequence);
    path.dcid_seq = None;
    let addresses = (path.local_addr(), path.remote_addr());
    client.abandon_path(addresses.0, addresses.1).unwrap();
    assert_eq!(client.cids.next_path_abandon(), Some(sequence));
    let mut status = FrameWriteStatus::default();
    let mut buffer = [0; 128];
    client
      .try_write_cid_control_frame(
        &mut buffer,
        &mut status,
        PacketType::OneRTT,
        primary,
      )
      .unwrap();
    assert!(
      matches!(status.frames.first(), Some(Frame::PathAbandon { dcid_seq_num, .. }) if *dcid_seq_num == sequence)
    );
    assert!(client.cids.next_path_abandon().is_none());
    client
      .spaces
      .get_mut(SpaceId::Data)
      .unwrap()
      .lost
      .extend(status.frames);
    client.process_all_lost_frames();
    assert_eq!(client.cids.next_path_abandon(), Some(sequence));
    client.cids.mark_scid_used(sequence, primary).unwrap();
    assert!(client.cids.next_path_abandon().is_none());
  }

  #[test]
  fn path_validation_waits_for_handshake_confirmation() {
    let (mut client, index) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    client.flags.remove(HandshakeConfirmed);
    client
      .paths
      .get_mut(index)
      .unwrap()
      .on_path_chal_received([1; 8]);
    assert_eq!(client.select_send_path().unwrap(), primary);
    client.flags.insert(HandshakeConfirmed);
    assert_eq!(client.select_send_path().unwrap(), index);
  }

  #[test]
  fn blocked_validation_does_not_delay_another_paths_ack() {
    let (mut client, index) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    let space = client.spaces.get_mut(SpaceId::Data).unwrap();
    space.recv_pkt_num_need_ack.add_elem(1);
    space.need_send_ack = true;

    let candidate = client.paths.get_mut(index).unwrap();
    candidate.on_path_chal_received([1; 8]);
    candidate.recovery.bytes_in_flight = candidate.recovery.remaining_window();
    assert_eq!(client.select_send_path().unwrap(), primary);

    let candidate = client.paths.get_mut(index).unwrap();
    assert!(candidate.check_pending_validation_frames());
    candidate.recovery.bytes_in_flight = 0;
    assert_eq!(client.select_send_path().unwrap(), index);
  }

  #[test]
  fn a_full_stream_keeps_the_path_response_datagram_at_the_limit() {
    let (mut client, _) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    client.streams.update_peer_stream_transport_params(
      stream::StreamTransportParams::from(&client.local_transport_params),
    );
    let stream_id = client.stream_bidi_new(0, false).unwrap();
    client
      .stream_write(stream_id, Bytes::from(vec![7; 1400]), true)
      .unwrap();
    client.paths.on_path_chal_received(primary, [1; 8]);
    let mut status = FrameWriteStatus {
      overhead: 32,
      ..Default::default()
    };
    let mut out = [0; 1168];
    client
      .send_frames(
        &mut out,
        1168,
        &mut status,
        PacketType::OneRTT,
        primary,
        false,
      )
      .unwrap();
    Connection::finish_packet_frames(&mut out, 1168, &mut status).unwrap();
    assert!(matches!(
      status.frames.first(),
      Some(Frame::PathResponse { .. })
    ));
    assert!(matches!(status.frames.last(), Some(Frame::Stream { .. })));
    assert_eq!(status.written + status.overhead, 1200);
    assert_ne!(out[status.frames[0].wire_len()] & 2, 0);
  }

  #[test]
  fn a_deferred_response_does_not_skip_padding_the_first_one() {
    let (mut client, _) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    client.paths.on_path_chal_received(primary, [1; 8]);
    client.paths.on_path_chal_received(primary, [2; 8]);
    let mut status = FrameWriteStatus::default();
    let mut out = [0; 13];
    let result = client.send_frames(
      &mut out,
      13,
      &mut status,
      PacketType::OneRTT,
      primary,
      false,
    );
    assert_eq!(result, Err(Error::Done));
    Connection::finish_packet_frames(&mut out, 13, &mut status).unwrap();
    assert_eq!(status.written, out.len());
    assert!(matches!(
      status.frames.as_slice(),
      [Frame::PathResponse { .. }, Frame::Paddings { len: 4 }]
    ));
    assert_eq!(
      client.paths.get(primary).unwrap().read_challenge(),
      Some([2; 8])
    );
  }

  #[test]
  fn a_pending_path_response_does_not_pad_a_blocked_ack() {
    let (mut client, _) = client_with_second_path();
    let primary = client.paths.get_active_path_id().unwrap();
    let path = client.paths.get_mut(primary).unwrap();
    path.on_path_chal_received([1; 8]);
    path.recovery.bytes_in_flight = path.recovery.remaining_window();
    let space = client.spaces.get_mut(path.space_id).unwrap();
    space.recv_pkt_num_need_ack.add_elem(1);
    space.need_send_ack = true;

    let mut status = FrameWriteStatus::default();
    let mut out = [0; 1200];
    let result = client.send_frames(
      &mut out,
      1200,
      &mut status,
      PacketType::OneRTT,
      primary,
      false,
    );
    assert_eq!(result, Err(Error::Done));
    Connection::finish_packet_frames(&mut out, 1200, &mut status).unwrap();
    assert!(matches!(status.frames.as_slice(), [Frame::Ack { .. }]));
    assert!(!status.in_flight);
    assert_eq!(
      client.paths.get(primary).unwrap().read_challenge(),
      Some([1; 8])
    );
  }

  #[test]
  fn redundant_copies_follow_the_same_standby_rule_as_selection() {
    let (mut client, index) = client_with_second_path();
    client.multipath_conf.multipath_algorithm = MultipathAlgorithm::Redundant;
    let mut scheduler = build_multipath_scheduler(&client.multipath_conf);
    let primary = client.paths.get_active_path_id().unwrap();
    let candidate = client.paths.get_mut(index).unwrap();
    candidate.update_status(1, 1, true);
    let space_id = candidate.space_id;
    let packet = space::SentPacket {
      frames: vec![Frame::Stream {
        stream_id: 0,
        offset: 0,
        length: 1,
        fin: true,
        data: Bytes::from_static(b"x"),
      }],
      ..Default::default()
    };
    for all_standby in [false, true] {
      if all_standby {
        client
          .paths
          .get_mut(primary)
          .unwrap()
          .update_status(0, 1, true);
      }
      scheduler.on_sent(
        &packet,
        time::Instant::now(),
        primary,
        &mut client.paths,
        &mut client.spaces,
        &mut client.streams,
      );
      assert_eq!(
        client
          .spaces
          .get(space_id)
          .unwrap()
          .check_pending_buffered_frames(),
        all_standby
      );
    }
  }

  #[test]
  fn a_standby_path_replies_without_consuming_stream_data() {
    let (mut client, index) = client_with_second_path();
    client.streams.update_peer_stream_transport_params(
      stream::StreamTransportParams::from(&client.local_transport_params),
    );
    let stream_id = client.stream_bidi_new(0, false).unwrap();
    let data = Bytes::from_static(b"sample");
    client.stream_write(stream_id, data.clone(), true).unwrap();
    let candidate = client.paths.get_mut(index).unwrap();
    candidate.update_status(1, 1, true);
    candidate.on_path_chal_received([1; 8]);
    let space_id = candidate.space_id;
    client.spaces.get_mut(space_id).unwrap().buffered.push_back(
      Frame::Stream {
        stream_id,
        offset: 0,
        length: data.len(),
        fin: true,
        data,
      },
      BufferType::High,
    );

    let mut status = FrameWriteStatus::default();
    client
      .send_frames(
        &mut [0; 1200],
        1200,
        &mut status,
        PacketType::OneRTT,
        index,
        false,
      )
      .unwrap();
    assert!(
      status
        .frames
        .iter()
        .any(|frame| matches!(frame, Frame::PathResponse { .. }))
    );
    assert!(
      !status
        .frames
        .iter()
        .any(|frame| matches!(frame, Frame::Stream { .. }))
    );
    assert!(client.streams.check_pending_stream_frames());
    assert!(
      client
        .spaces
        .get(space_id)
        .unwrap()
        .check_pending_buffered_frames()
    );
  }

  #[test]
  fn path_validation_matches_the_challenge_and_releases_unused_spaces() {
    let mut client = create_client();
    let local = "127.0.0.1:50001".parse().unwrap();
    let remote = "127.0.0.1:443".parse().unwrap();
    client.flags.insert(HandshakeCompleted);
    assert!(client.add_path(local, remote).is_err());
    let queues = Rc::new(RefCell::new(ConnectionQueues::new()));
    client.set_index(7);
    client.set_queues(queues.clone());
    client.flags.insert(EnableMultipath);
    client.paths.enable_multipath();
    let mut candidate =
      path::Path::new(local, remote, false, &client.recovery_conf, "");
    let space = client.spaces.add();
    candidate.space_id = space;
    candidate.on_path_chal_sent([4; 8], 1200, time::Instant::now());
    candidate.recovery.stat_sent_event(1, 1200);
    let index = client.paths.insert_path(candidate).unwrap();
    assert_eq!(client.paths.on_path_resp_received([5; 8]), None);
    let path = client.paths.get(index).unwrap();
    assert!(!path.verified_peer_address);
    assert_eq!(path.state(), path::PathState::Validating);
    assert_eq!(client.paths.on_path_resp_received([4; 8]), Some(index));
    let path = client.paths.get_mut(index).unwrap();
    path.dcid_seq = Some(1);
    path.update_status(1, 3, true);
    path.update_status(1, 2, false);
    assert!(path.check_standby());
    path.update_status(1, 4, false);
    assert!(!path.check_standby());
    client.abandon_path(local, remote).unwrap();
    assert!(
      queues
        .borrow()
        .released_paths
        .contains(&(7, FourTuple { local, remote }))
    );
    assert!(client.get_path(local, remote).is_err());
    assert!(client.spaces.get(space).is_none());
    assert!(client.paths.get_active().is_ok());
  }

  #[test]
  fn initial_destination_and_token_fit_the_first_datagram() {
    for length in [0, 1, 7, 8, 20] {
      let mut client = create_client_with_sizes(1200, length);
      assert_eq!(client.dcid().unwrap().len(), length.max(8));
      assert!(client.scid().unwrap().is_empty());
      client.set_token(vec![1; 32]).unwrap();
      assert_eq!(client.set_token(vec![1; 1200]), Err(Error::InvalidToken));
      assert_eq!(client.token, Some(vec![1; 32]));
      assert_eq!(client.send(&mut [0; 1200]).unwrap().0, 1200);
      assert!(matches!(
        client.set_token(vec![2]),
        Err(Error::InvalidOperation(_))
      ));
    }
  }

  fn create_http3_request() -> (Connection, Http3Connection, u64) {
    let mut transport = create_client();
    transport.flags.insert(HandshakeCompleted);
    transport.streams.update_peer_stream_transport_params(
      stream::StreamTransportParams::from(&transport.local_transport_params),
    );
    let mut config = Http3Config::new().unwrap();
    config.set_max_field_section_size(64);
    config.set_qpack_max_table_capacity(128);
    config.set_qpack_blocked_streams(1);
    let mut client =
      Http3Connection::new_with_quic_conn(&mut transport, &config).unwrap();
    let identifier = client.stream_new(&mut transport).unwrap();
    transport.streams.record_local_stream(identifier);
    (transport, client, identifier)
  }

  #[cfg(feature = "ffi")]
  #[test]
  fn c_body_reader_drains_large_data_before_waiting_for_another_event() {
    let (mut transport, mut client, identifier) = create_http3_request();
    let mut response = vec![1, 3, 0, 0, 0xd9, 0, 0x80, 1, 0x40, 0];
    response.resize(response.len() + 80 * 1024, b'x');
    transport
      .streams
      .on_stream_frame_received(
        identifier,
        0,
        response.len(),
        true,
        response.into(),
      )
      .unwrap();

    assert!(matches!(
      client.poll(&mut transport),
      Ok((_, Http3Event::Headers { .. }))
    ));
    assert_eq!(
      client.poll(&mut transport),
      Ok((identifier, Http3Event::Data))
    );
    let mut bytes = vec![0; 128 * 1024];
    for expected in [64 * 1024, 16 * 1024, -1] {
      bytes.fill(0);
      let read = crate::ffi::http3_recv_body(
        &mut client,
        &mut transport,
        identifier,
        bytes.as_mut_ptr(),
        bytes.len(),
      );
      assert_eq!(read, expected);
      let end = read.max(0) as usize;
      assert!(bytes[..end].iter().all(|&byte| byte == b'x'));
      assert_eq!(bytes[end], 0);
    }
    assert_eq!(
      client.poll(&mut transport),
      Ok((identifier, Http3Event::Finished))
    );
  }

  #[cfg(feature = "ffi")]
  #[test]
  fn data_callback_reads_the_body_during_dispatch() {
    use crate::ffi::{
      Http3Context, Http3Methods, http3_conn_process_streams,
      http3_conn_set_events_handler, http3_recv_body,
    };
    use std::ffi::c_void;

    struct Reader {
      client: *mut Http3Connection,
      transport: *mut Connection,
      bytes: [u8; 4],
      length: isize,
      is_finished: bool,
    }

    extern "C" fn read(context: *mut c_void, stream_id: u64) {
      let reader = unsafe { &mut *context.cast::<Reader>() };
      reader.length = http3_recv_body(
        unsafe { &mut *reader.client },
        unsafe { &mut *reader.transport },
        stream_id,
        reader.bytes.as_mut_ptr(),
        reader.bytes.len(),
      );
    }

    extern "C" fn finish(context: *mut c_void, _: u64) {
      let reader = unsafe { &mut *context.cast::<Reader>() };
      reader.is_finished = true;
    }

    let (mut transport, mut client, identifier) = create_http3_request();
    let response = bytes::Bytes::from_static(&[1, 3, 0, 0, 0xd9, 0, 1, b'x']);
    transport
      .streams
      .on_stream_frame_received(identifier, 0, response.len(), true, response)
      .unwrap();
    let methods = Http3Methods {
      on_stream_headers: None,
      on_stream_data: Some(read),
      on_stream_reset: None,
      on_stream_finished: Some(finish),
      on_stream_priority_update: None,
      on_conn_goaway: None,
    };
    let mut reader = Reader {
      client: &raw mut client,
      transport: &raw mut transport,
      bytes: [42; 4],
      length: 0,
      is_finished: false,
    };
    let context = Http3Context((&raw mut reader).cast());
    http3_conn_set_events_handler(
      unsafe { &mut *reader.client },
      &methods,
      context,
    );
    let result = http3_conn_process_streams(reader.client, reader.transport);
    assert_eq!(result, 0);
    assert_eq!(reader.length, 1);
    assert_eq!(reader.bytes, [b'x', 42, 42, 42]);
    assert!(reader.is_finished);
  }

  pub(crate) fn create_stopped_upload() -> (Connection, Http3Connection, u64) {
    let (mut transport, mut client, identifier) = create_http3_request();
    let headers = [crate::h3::HeaderRef::new(b":method", b"POST")];
    client
      .send_headers(&mut transport, identifier, &headers, false)
      .unwrap();
    let stream = transport.streams.get_mut(identifier).unwrap();
    stream.send.read(&mut [0; 32]).unwrap();
    transport
      .streams
      .on_stop_sending_frame_received(identifier, Http3Error::NoError.to_wire())
      .unwrap();
    let response = Bytes::from_static(&[1, 3, 0, 0, 0xdb]);
    transport
      .streams
      .on_stream_frame_received(identifier, 0, response.len(), true, response)
      .unwrap();
    (transport, client, identifier)
  }

  #[test]
  fn blocked_headers_resume_from_the_saved_offset() {
    for credit in [0, 1, 3] {
      let (mut transport, mut client, _) = create_http3_request();
      let mut limits = transport.local_transport_params.clone();
      limits.initial_max_stream_data_bidi_remote = credit;
      transport.streams.update_peer_stream_transport_params(
        stream::StreamTransportParams::from(&limits),
      );
      let identifier = client.stream_new(&mut transport).unwrap();
      let headers = [crate::h3::HeaderRef::new(b":method", b"GET")];
      assert_eq!(
        client.send_headers(&mut transport, identifier, &headers, true),
        Err(Http3Error::StreamBlocked)
      );
      transport.streams.record_local_stream(identifier);
      transport
        .streams
        .on_max_stream_data_frame_received(identifier, 5)
        .unwrap();
      let other = [crate::h3::HeaderRef::new(b":method", b"POST")];
      assert_eq!(
        client.send_headers(&mut transport, identifier, &other, true),
        Err(Http3Error::StreamBlocked)
      );
      assert_eq!(
        client.send_headers(&mut transport, identifier, &headers, false),
        Err(Http3Error::StreamBlocked)
      );
      client
        .send_headers(&mut transport, identifier, &headers, true)
        .unwrap();
      let stream = transport.streams.get_mut(identifier).unwrap();
      let mut bytes = [0; 5];
      assert_eq!(stream.send.read(&mut bytes), Ok((5, true)));
      assert_eq!(bytes, [1, 3, 0, 0, 0xd1]);
      assert_eq!(
        client.send_headers(&mut transport, identifier, &headers, true),
        Err(Http3Error::FrameUnexpected)
      );
    }
  }

  #[test]
  fn empty_final_frames_end_an_acknowledged_request() {
    for frame_type in [0, 0x21] {
      let (mut transport, mut client, id) = create_http3_request();
      let headers = [crate::h3::HeaderRef::new(b":method", b"GET")];
      client
        .send_headers(&mut transport, id, &headers, true)
        .unwrap();
      let stream = transport.streams.get_mut(id).unwrap();
      let (length, fin) = stream.send.read(&mut [0; 64]).unwrap();
      assert!(fin);
      assert_eq!(
        transport
          .streams
          .on_stream_frame_acked(id, 1, length - 1, true),
        (0, 0)
      );
      assert_eq!(
        transport.streams.on_stream_frame_acked(id, 0, 1, false),
        (0, length)
      );
      assert_eq!(
        transport
          .streams
          .on_stream_frame_acked(id, 0, length, true)
          .1,
        0
      );
      let response = Bytes::from(vec![1, 3, 0, 0, 0xd9, frame_type, 0]);
      transport
        .streams
        .on_stream_frame_received(id, 0, response.len(), true, response)
        .unwrap();
      assert!(matches!(
        client.poll(&mut transport),
        Ok((_, Http3Event::Headers { .. }))
      ));
      assert_eq!(client.poll(&mut transport), Ok((id, Http3Event::Finished)));
    }
  }

  #[test]
  fn a_finished_response_can_cancel_a_buffered_upload() {
    let (mut transport, mut client, id) = create_http3_request();
    let headers = [crate::h3::HeaderRef::new(b":method", b"POST")];
    client
      .send_headers(&mut transport, id, &headers, false)
      .unwrap();
    client
      .send_body(&mut transport, id, Bytes::from_static(b"body"), true)
      .unwrap();
    let response = Bytes::from_static(&[1, 3, 0, 0, 0xd9]);
    transport
      .streams
      .on_stream_frame_received(id, 0, response.len(), true, response)
      .unwrap();
    assert!(matches!(
      client.poll(&mut transport),
      Ok((_, Http3Event::Headers { .. }))
    ));
    assert_eq!(client.poll(&mut transport), Ok((id, Http3Event::Finished)));
    assert!(transport.stream_buffered_len(id).unwrap() > 0);
    client.stream_cancel(&mut transport, id).unwrap();
    assert_eq!(transport.stream_buffered_len(id), Ok(0));
    assert!(transport.streams.reset().any(|(&key, _)| key == id));
  }

  #[test]
  fn cancelled_requests_do_not_retransmit_unacknowledged_bytes() {
    for should_cancel in [false, true] {
      let (mut transport, mut client, id) = create_http3_request();
      let headers = [crate::h3::HeaderRef::new(b":method", b"GET")];
      client
        .send_headers(&mut transport, id, &headers, true)
        .unwrap();
      let stream = transport.streams.get_mut(id).unwrap();
      let (length, fin) = stream.send.read(&mut [0; 64]).unwrap();
      assert!(fin);
      assert_eq!(transport.stream_buffered_len(id), Ok(0));
      if should_cancel {
        client.stream_cancel(&mut transport, id).unwrap();
      } else {
        client.stream_close(&mut transport, id).unwrap();
      }
      transport.streams.on_stream_frame_lost(id, 0, length, fin);
      assert_eq!(
        transport.streams.reset().any(|(&key, _)| key == id),
        should_cancel
      );
      assert_eq!(
        transport
          .streams
          .get_mut(id)
          .is_some_and(|stream| stream.check_sendable()),
        !should_cancel
      );
    }
  }

  #[test]
  fn cancelling_an_unsent_request_releases_its_final_bytes() {
    for cancel in [true, false] {
      let (mut transport, mut client, identifier) = create_http3_request();
      let headers = [crate::h3::HeaderRef::new(b":method", b"GET")];
      client
        .send_headers(&mut transport, identifier, &headers, true)
        .unwrap();
      assert_eq!(transport.stream_buffered_len(identifier), Ok(5));
      if cancel {
        client.stream_cancel(&mut transport, identifier).unwrap();
      } else {
        transport
          .streams
          .on_reset_stream_frame_received(identifier, 19, 0)
          .unwrap();
        assert_eq!(
          client.poll(&mut transport),
          Ok((identifier, Http3Event::Reset(19)))
        );
      }
      assert_eq!(transport.stream_buffered_len(identifier), Ok(0));
      assert!(transport.streams.reset().any(|(&id, _)| id == identifier));
    }
  }

  #[test]
  fn goaway_preserves_blocked_application_priorities() {
    for should_cancel in [false, true] {
      let mut transport = create_client();
      transport.flags.insert(HandshakeCompleted);
      let mut limits = transport.local_transport_params.clone();
      limits.initial_max_stream_data_uni = 256;
      transport.streams.update_peer_stream_transport_params(
        stream::StreamTransportParams::from(&limits),
      );
      let config = Http3Config::new().unwrap();
      let mut client =
        Http3Connection::new_with_quic_conn(&mut transport, &config).unwrap();
      let first = client.stream_new(&mut transport).unwrap();
      let second = client.stream_new(&mut transport).unwrap();
      let remaining = transport.stream_capacity(2).unwrap();
      transport
        .stream_write(2, Bytes::from(vec![0; remaining - 3]), false)
        .unwrap();
      for id in [first, second] {
        assert_eq!(
          client.send_priority_update_for_request(
            &mut transport,
            id,
            &Default::default()
          ),
          Err(Http3Error::StreamBlocked),
        );
      }
      client.send_goaway(&mut transport, 0).unwrap();
      transport.streams.record_local_stream(2);
      transport
        .streams
        .on_max_stream_data_frame_received(2, 512)
        .unwrap();
      client.flush_qpack_streams(&mut transport).unwrap();
      assert!(transport.check_stream_writable(2));
      client
        .send_priority_update_for_request(
          &mut transport,
          first,
          &Default::default(),
        )
        .unwrap();
      assert!(transport.check_stream_writable(2));
      if should_cancel {
        client.stream_cancel(&mut transport, second).unwrap();
      } else {
        client
          .send_priority_update_for_request(
            &mut transport,
            second,
            &Default::default(),
          )
          .unwrap();
      }
      assert!(!transport.check_stream_writable(2));
    }
  }

  #[test]
  fn cancelled_priority_releases_only_its_write_interest() {
    for goaway in [false, true] {
      let mut transport = create_client();
      transport.flags.insert(HandshakeCompleted);
      let mut limits = transport.local_transport_params.clone();
      limits.initial_max_stream_data_uni = 256;
      transport.streams.update_peer_stream_transport_params(
        stream::StreamTransportParams::from(&limits),
      );
      let config = Http3Config::new().unwrap();
      let mut client =
        Http3Connection::new_with_quic_conn(&mut transport, &config).unwrap();
      let identifier = client.stream_new(&mut transport).unwrap();
      for id in [2, 6, 10] {
        assert!(!transport.streams.get(id).unwrap().check_write_interest());
      }
      let remaining = transport.stream_capacity(2).unwrap();
      transport
        .stream_write(2, Bytes::from(vec![0; remaining]), false)
        .unwrap();
      client
        .queue_priority_update(&mut transport, identifier, &Default::default())
        .unwrap();
      assert!(transport.streams.get(2).unwrap().check_write_interest());
      if goaway {
        assert_eq!(
          client.send_goaway(&mut transport, 0),
          Err(Http3Error::StreamBlocked)
        );
      }
      client.stream_cancel(&mut transport, identifier).unwrap();
      transport.streams.record_local_stream(2);
      transport
        .streams
        .on_max_stream_data_frame_received(2, 512)
        .unwrap();
      client.flush_qpack_streams(&mut transport).unwrap();
      assert_eq!(transport.check_stream_writable(2), goaway);
      if goaway {
        client.send_goaway(&mut transport, 0).unwrap();
        assert!(!transport.check_stream_writable(2));
      }
    }
  }

  #[test]
  fn blocked_headers_defer_data_until_an_insertion_or_reset() {
    for reset in [false, true] {
      let (mut transport, mut client, identifier) = create_http3_request();
      let response = Bytes::from_static(&[1, 3, 2, 0, 0x80, 0, 1, b'x']);
      let size = response.len();
      transport
        .streams
        .on_stream_frame_received(identifier, 0, size, false, response)
        .unwrap();
      assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
      assert!(transport.stream_readable(identifier));
      assert!(!transport.check_stream_readable(identifier));
      if reset {
        transport
          .streams
          .on_reset_stream_frame_received(identifier, 19, size as u64)
          .unwrap();
        assert!(transport.check_stream_readable(identifier));
        assert_eq!(
          client.poll(&mut transport),
          Ok((identifier, Http3Event::Reset(19)))
        );
      } else {
        let instructions =
          Bytes::from_static(&[2, 0x3f, 0x61, 0xd9, 3, b'2', b'0', b'0']);
        transport
          .streams
          .on_stream_frame_received(
            3,
            0,
            instructions.len(),
            false,
            instructions,
          )
          .unwrap();
        assert!(matches!(
          client.poll(&mut transport),
          Ok((_, Http3Event::Headers { .. }))
        ));
        assert!(transport.check_stream_readable(identifier));
        assert_eq!(
          client.poll(&mut transport),
          Ok((identifier, Http3Event::Data))
        );
        let mut body = [0; 1];
        assert_eq!(
          client.recv_body(&mut transport, identifier, &mut body),
          Ok(1)
        );
        assert_eq!(body, [b'x']);
      }
    }
  }

  #[test]
  fn stopped_local_critical_stream_notifies_even_without_pending_writes() {
    for identifier in [2, 6, 10] {
      let (mut transport, mut client, _) = create_http3_request();
      assert!(!transport.check_stream_writable(identifier));
      transport.streams.record_local_stream(identifier);
      transport
        .streams
        .on_stop_sending_frame_received(identifier, 0x100)
        .unwrap();
      assert!(transport.check_stream_writable(identifier));
      assert_eq!(
        client.flush_qpack_streams(&mut transport),
        Err(Http3Error::ClosedCriticalStream)
      );
      assert_eq!(
        transport.local_error().unwrap().error_code,
        Http3Error::ClosedCriticalStream.to_wire()
      );
    }
  }

  #[test]
  fn reading_a_body_early_keeps_blocked_headers_pending() {
    let (mut transport, mut client, identifier) = create_http3_request();
    let response = Bytes::from_static(&[1, 3, 2, 0, 0x80]);
    transport
      .streams
      .on_stream_frame_received(identifier, 0, response.len(), true, response)
      .unwrap();
    assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
    assert_eq!(
      client.recv_body(&mut transport, identifier, &mut [0; 4]),
      Err(Http3Error::Done)
    );
    assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
    assert!(transport.local_error().is_none());
  }

  #[test]
  fn empty_body_fin_needs_no_stream_credit() {
    let (mut transport, mut client, _) = create_http3_request();
    let mut limits = transport.local_transport_params.clone();
    limits.initial_max_stream_data_bidi_remote = 5;
    transport.streams.update_peer_stream_transport_params(
      stream::StreamTransportParams::from(&limits),
    );
    let identifier = client.stream_new(&mut transport).unwrap();
    let headers = [crate::h3::HeaderRef::new(b":method", b"GET")];
    client
      .send_headers(&mut transport, identifier, &headers, false)
      .unwrap();
    assert_eq!(transport.stream_capacity(identifier), Ok(0));
    let stream = transport.streams.get_mut(identifier).unwrap();
    assert_eq!(stream.send.read(&mut [0; 5]), Ok((5, false)));
    assert_eq!(
      client.send_body(&mut transport, identifier, Bytes::new(), true),
      Ok(0)
    );
    let stream = transport.streams.get_mut(identifier).unwrap();
    assert!(stream.check_sendable());
    assert_eq!(stream.send.read(&mut [0; 1]), Ok((0, true)));
    assert_eq!(
      client.send_body(&mut transport, identifier, Bytes::new(), true),
      Err(Http3Error::FrameUnexpected)
    );
  }

  #[test]
  fn peer_reset_stops_only_the_affected_upload() {
    for prefix in [
      &[1, 3, 0][..],
      &[1, 3, 0, 0, 0xd9, 0, 2, b'x'],
      &[1, 3, 2, 0, 0x80],
    ] {
      let (mut transport, mut client, identifier) = create_http3_request();
      let next = client.stream_new(&mut transport).unwrap();
      transport.streams.record_local_stream(next);
      transport
        .streams
        .on_stream_frame_received(
          identifier,
          0,
          prefix.len(),
          false,
          bytes::Bytes::copy_from_slice(prefix),
        )
        .unwrap();
      if prefix.len() == 8 {
        assert!(matches!(
          client.poll(&mut transport),
          Ok((_, Http3Event::Headers { .. }))
        ));
        assert_eq!(
          client.poll(&mut transport),
          Ok((identifier, Http3Event::Data))
        );
      } else {
        assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
      }
      transport
        .streams
        .on_reset_stream_frame_received(identifier, 19, prefix.len() as u64)
        .unwrap();
      assert_eq!(
        client.poll(&mut transport),
        Ok((identifier, Http3Event::Reset(19)))
      );
      assert!(
        transport
          .streams
          .reset()
          .any(|(&stream, _)| stream == identifier)
      );
      assert!(transport.local_error().is_none());
      let response = bytes::Bytes::from_static(&[1, 3, 0, 0, 0xd9]);
      transport
        .streams
        .on_stream_frame_received(next, 0, response.len(), true, response)
        .unwrap();
      assert!(
        matches!(client.poll(&mut transport), Ok((stream, Http3Event::Headers {..})) if stream == next)
      );
      assert_eq!(
        client.poll(&mut transport),
        Ok((next, Http3Event::Finished))
      );
      assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
    }
  }

  #[test]
  fn premature_response_end_resets_the_request() {
    for response in [&[][..], &[1, 3, 0, 0, 0xd8]] {
      let (mut transport, mut client, identifier) = create_http3_request();
      transport
        .streams
        .on_stream_frame_received(
          identifier,
          0,
          response.len(),
          true,
          bytes::Bytes::copy_from_slice(response),
        )
        .unwrap();
      if !response.is_empty() {
        assert!(matches!(
          client.poll(&mut transport),
          Ok((_, Http3Event::Headers { .. }))
        ));
      }
      let reset = Http3Event::Reset(Http3Error::MessageError.to_wire());
      assert_eq!(client.poll(&mut transport), Ok((identifier, reset)));
      assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
      assert!(transport.local_error().is_none());
    }
  }

  #[test]
  fn newly_identified_critical_stream_cannot_finish() {
    for kind in [0, 2, 3] {
      let (mut transport, mut client, _) = create_http3_request();
      transport
        .streams
        .on_stream_frame_received(3, 0, 1, true, bytes::Bytes::from(vec![kind]))
        .unwrap();
      assert_eq!(
        client.poll(&mut transport),
        Err(Http3Error::ClosedCriticalStream)
      );
    }
  }

  #[test]
  fn oversized_trailers_reset_after_delivering_the_body() {
    let (mut transport, mut client, identifier) = create_http3_request();
    let response =
      bytes::Bytes::from_static(&[1, 3, 0, 0, 0xd9, 0, 1, b'x', 1, 0x41, 33]);
    transport
      .streams
      .on_stream_frame_received(identifier, 0, response.len(), false, response)
      .unwrap();
    assert!(matches!(
      client.poll(&mut transport),
      Ok((_, Http3Event::Headers { .. }))
    ));
    assert_eq!(
      client.poll(&mut transport),
      Ok((identifier, Http3Event::Data))
    );
    let mut output = [0; 8];
    assert_eq!(
      client.recv_body(&mut transport, identifier, &mut output),
      Ok(1)
    );
    assert_eq!(output[0], b'x');
    let reset = Http3Event::Reset(Http3Error::ExcessiveLoad.to_wire());
    assert_eq!(client.poll(&mut transport), Ok((identifier, reset)));
    assert_eq!(client.poll(&mut transport), Err(Http3Error::Done));
    assert!(transport.local_error().is_none());
  }

  fn open_initial_packet(datagram: &mut [u8]) -> (u64, Vec<Frame>) {
    let (mut hdr, read) = PacketHeader::from_bytes(datagram, 0).unwrap();
    let mut cursor = &datagram[read..];
    let length = cursor.read_varint().unwrap() as usize;
    let pkt_num_offset = datagram.len() - cursor.len();
    let mut secret = [0; 32];
    key::derive_client_initial_secret(
      &key::derive_initial_secret(&hdr.dcid, hdr.version),
      &mut secret,
    )
    .unwrap();
    let open =
      Open::new_with_secret(Algorithm::Aes128Gcm, secret.to_vec()).unwrap();
    packet::decrypt_header(datagram, pkt_num_offset, &mut hdr, &open, false)
      .unwrap();
    let pkt_num = packet::decode_packet_num(0, hdr.pkt_num, hdr.pkt_num_len);
    let payload_offset = pkt_num_offset + hdr.pkt_num_len;
    let mut payload = packet::decrypt_payload(
      datagram,
      payload_offset,
      length - hdr.pkt_num_len,
      None,
      pkt_num,
      &open,
    )
    .unwrap();
    let mut frames = Vec::new();
    while !payload.is_empty() {
      let (frame, length) =
        Frame::from_bytes(&mut payload, PacketType::Initial).unwrap();
      frames.push(frame);
      let _ = payload.split_to(length);
    }
    (pkt_num, frames)
  }

  fn collect_client_hello(client: &mut Connection) -> (u64, Vec<u8>) {
    let mut hello = Vec::new();
    let mut packet = 0;
    for _ in 0..2 {
      let mut datagram = [0; 1500];
      let (written, _) = client.send(&mut datagram).unwrap();
      let (number, frames) = open_initial_packet(&mut datagram[..written]);
      packet = number;
      for frame in frames {
        if let Frame::Crypto { offset, data, .. } = frame {
          let start = offset as usize;
          let end = start + data.len();
          hello.resize(hello.len().max(end), 0);
          hello[start..end].copy_from_slice(&data);
        }
      }
    }
    (packet, hello)
  }

  #[test]
  fn retry_replays_the_original_client_hello() {
    let mut client = create_client();
    let queues = Rc::new(RefCell::new(ConnectionQueues::new()));
    client.set_index(7);
    client.set_queues(queues.clone());
    let (before, original) = collect_client_hello(&mut client);
    assert!(!original.is_empty());
    let mut datagram = [0; 1200];
    let length = packet::retry(
      &[7; 8],
      &client.scid().unwrap(),
      &client.dcid().unwrap(),
      &[4],
      client.version,
      &mut datagram,
    )
    .unwrap();
    let (header, _) = PacketHeader::from_bytes(&datagram[..length], 0).unwrap();
    assert_eq!(
      client.process_retry(
        &header,
        &mut datagram[..length],
        time::Instant::now()
      ),
      Err(Error::Done)
    );
    assert!(client.flags.contains(DidRetry));
    assert!(queues.borrow().retried_connections.contains(&7));
    let (after, replay) = collect_client_hello(&mut client);
    assert!(after > before);
    assert!(original == replay);
  }

  fn merge_crypto_ranges(frames: &[Frame]) -> Vec<Range<u64>> {
    let mut ranges: Vec<Range<u64>> = frames
      .iter()
      .filter_map(|frame| match frame {
        Frame::Crypto { offset, length, .. } => {
          Some(*offset..*offset + *length as u64)
        }
        _ => None,
      })
      .collect();
    ranges.sort_by_key(|range| range.start);
    ranges.into_iter().fold(Vec::new(), |mut merged, range| {
      match merged.last_mut() {
        Some(last) if last.end == range.start => last.end = range.end,
        _ => merged.push(range),
      }
      merged
    })
  }

  #[test]
  fn a_client_hello_longer_than_a_packet_leaves_in_two_initial_packets_laid_out_as_chrome_lays_them_out()
   {
    let mut client = create_client();
    let mut packets = Vec::new();
    for _ in 0..2 {
      let mut datagram = [0; 1500];
      let (written, _) = client.send(&mut datagram).unwrap();
      assert_eq!(written, crate::MIN_CLIENT_INITIAL_LEN);
      packets.push(open_initial_packet(&mut datagram[..written]));
    }

    let (first_pkt_num, first_frames) = &packets[0];
    let (second_pkt_num, second_frames) = &packets[1];
    assert_eq!((*first_pkt_num, *second_pkt_num), (1, 2));
    for frames in [first_frames, second_frames] {
      assert!(
        frames
          .iter()
          .any(|frame| matches!(frame, Frame::Ping { .. }))
      );
      assert!(
        frames
          .iter()
          .any(|frame| matches!(frame, Frame::Paddings { .. }))
      );
    }

    let first_ranges = merge_crypto_ranges(first_frames);
    let second_ranges = merge_crypto_ranges(second_frames);
    assert_eq!(first_ranges.len(), 2);
    assert_eq!(first_ranges[0].start, 0);
    assert!((55..87).contains(&first_ranges[0].end));
    assert_eq!(
      second_ranges,
      vec![first_ranges[0].end..first_ranges[1].start]
    );
    assert!(first_ranges[1].end > crate::MIN_CLIENT_INITIAL_LEN as u64);
    assert!(
      client
        .crypto_streams
        .borrow_mut()
        .get_mut(Level::Initial)
        .unwrap()
        .send
        .unsent_range()
        .is_empty()
    );
  }

  #[test]
  fn close_reason_ends_at_a_valid_character() {
    let mut connection = create_client();
    let reason = format!("{}é", "a".repeat(crate::MAX_CLOSE_REASON_LEN - 1));
    connection.close(true, 0, reason.as_bytes()).unwrap();
    assert_eq!(
      connection.local_error().unwrap().reason,
      vec![b'a'; crate::MAX_CLOSE_REASON_LEN - 1]
    );
  }
  #[test]
  fn blocked_padded_initial_keeps_the_pending_ack() {
    let mut client = create_client_with_limit(1200);
    let primary = client.paths.get_active_path_id().unwrap();
    let recovery = &mut client.paths.get_mut(primary).unwrap().recovery;
    recovery.bytes_in_flight = recovery.remaining_window();
    let space = client.spaces.get_mut(SpaceId::Initial).unwrap();
    space.recv_pkt_num_need_ack.add_elem(0);
    space.need_send_ack = true;

    let mut status = FrameWriteStatus::default();
    let result = client.send_frames(
      &mut [0; 1200],
      1200,
      &mut status,
      PacketType::Initial,
      primary,
      true,
    );
    assert!(matches!(result, Err(Error::Done)));
    assert!(status.frames.is_empty());
    assert!(client.spaces.get(SpaceId::Initial).unwrap().need_send_ack);
  }

  #[test]
  fn initial_flight_waits_for_credit_unless_probing() {
    let mut client = create_client_with_limit(1200);
    let recovery = &mut client.paths.get_active_mut().unwrap().recovery;
    let window = recovery.remaining_window();
    recovery.bytes_in_flight = window - 1;
    let mut datagram = [0; 1200];
    assert!(matches!(client.send(&mut datagram), Err(Error::Done)));
    assert_eq!(client.stats.sent_count, 0);

    client.spaces.get_mut(SpaceId::Initial).unwrap().loss_probes = 1;
    assert_eq!(client.send(&mut datagram).unwrap().0, 1200);
    let recovery = &mut client.paths.get_active_mut().unwrap().recovery;
    assert_eq!(recovery.remaining_window(), 0);
    recovery.bytes_in_flight = window - 1200;
    assert_eq!(client.send(&mut datagram).unwrap().0, 1200);
  }

  #[test]
  fn initial_datagrams_respect_a_smaller_configured_limit() {
    let mut client = create_client_with_limit(1200);
    for _ in 0..2 {
      let mut out = [0; 1500];
      let (written, _) = client.send(&mut out).unwrap();
      assert_eq!(written, 1200);
      let (_, frames) = open_initial_packet(&mut out[..written]);
      assert!(!frames.is_empty());
    }
  }
  #[test]
  fn an_initial_packet_with_only_an_ack_carries_its_padding_inside_as_chrome_does()
   {
    let mut client = create_client();
    for _ in 0..2 {
      let mut datagram = [0; 1500];
      client.send(&mut datagram).unwrap();
    }
    let space = client.spaces.get_mut(SpaceId::Initial).unwrap();
    space.recv_pkt_num_need_ack.add_elem(0);
    space.need_send_ack = true;

    let mut datagram = [0; 1500];
    let (written, _) = client.send(&mut datagram).unwrap();
    let (hdr, read) =
      PacketHeader::from_bytes(&datagram[..written], 0).unwrap();
    let mut cursor = &datagram[read..written];
    let length = cursor.read_varint().unwrap() as usize;
    let packet_end = written - cursor.len() + length;
    let (_, frames) = open_initial_packet(&mut datagram[..written]);

    assert_eq!(hdr.pkt_type, PacketType::Initial);
    assert_eq!(written, crate::MIN_CLIENT_INITIAL_LEN);
    assert_eq!(packet_end, written);
    let space = client.spaces.get(SpaceId::Initial).unwrap();
    let sent = space.sent.back().unwrap();
    assert_eq!(sent.sent_size, written);
    assert!(sent.in_flight);
    assert_eq!(space.bytes_in_flight, client.stats.sent_bytes as usize);
    assert!(matches!(sent.frames.last(), Some(Frame::Paddings { .. })));
    assert!(matches!(frames[0], Frame::Ack { .. }));
    assert!(
      frames[1..]
        .iter()
        .all(|frame| matches!(frame, Frame::Paddings { .. }))
    );
  }

  fn receive_marked_packet(
    client: &mut Connection,
    space_id: SpaceId,
    pkt_num: u64,
    is_ack_eliciting: bool,
    ecn_codepoint: EcnCodepoint,
    time: time::Instant,
  ) -> (bool, Option<time::Instant>) {
    let info = PacketInfo {
      src: "127.0.0.1:443".parse().unwrap(),
      dst: "127.0.0.1:50000".parse().unwrap(),
      time,
      ecn_codepoint,
    };
    client
      .record_received_packet(
        space_id,
        pkt_num,
        is_ack_eliciting,
        false,
        &info,
        time,
      )
      .unwrap();
    let space = client.spaces.get(space_id).unwrap();
    (space.need_send_ack, space.ack_timer)
  }

  fn receive_packet(
    client: &mut Connection,
    pkt_num: u64,
    is_ack_eliciting: bool,
    time: time::Instant,
  ) -> (bool, Option<time::Instant>) {
    receive_marked_packet(
      client,
      SpaceId::Data,
      pkt_num,
      is_ack_eliciting,
      EcnCodepoint::NotEct,
      time,
    )
  }

  fn write_ack(
    client: &mut Connection,
    space_id: SpaceId,
    free_length: usize,
  ) -> Result<(Vec<u8>, FrameWriteStatus)> {
    let mut out = vec![0; free_length];
    let mut st = FrameWriteStatus::default();
    client.write_ack_frame(&mut out, &mut st, space_id)?;
    out.truncate(st.written);
    Ok((out, st))
  }

  fn send_ack(client: &mut Connection) {
    write_ack(client, SpaceId::Data, 1500).unwrap();
  }

  fn read_ack(out: &[u8]) -> (RangeSet, Option<frame::EcnCounts>) {
    let (frame, read) = Frame::from_bytes(
      &mut bytes::Bytes::copy_from_slice(out),
      PacketType::OneRTT,
    )
    .unwrap();
    assert_eq!(read, out.len());
    let Frame::Ack {
      ack_ranges,
      ecn_counts,
      ..
    } = frame
    else {
      panic!("{frame:?}");
    };
    (ack_ranges, ecn_counts)
  }

  fn create_ecn_counts(ecn_codepoints: &[EcnCodepoint]) -> frame::EcnCounts {
    let mut ecn_counts = frame::EcnCounts::default();
    for ecn_codepoint in ecn_codepoints {
      ecn_counts.update(*ecn_codepoint);
    }
    ecn_counts
  }

  fn sample_rtt(client: &mut Connection, rtt: time::Duration) {
    client
      .paths
      .get_active_mut()
      .unwrap()
      .recovery
      .rtt
      .update(time::Duration::ZERO, rtt);
  }

  #[test]
  fn acknowledge_handshake_and_zero_delay_immediately() {
    let mut client = create_client();
    let now = time::Instant::now();
    for space in [SpaceId::Initial, SpaceId::Handshake] {
      assert_eq!(
        receive_marked_packet(
          &mut client,
          space,
          0,
          true,
          EcnCodepoint::NotEct,
          now
        ),
        (true, None)
      );
    }
    client.local_transport_params.max_ack_delay = 0;
    assert_eq!(receive_packet(&mut client, 0, true, now), (true, None));
    send_ack(&mut client);
    client.local_transport_params.max_ack_delay = 25;
    client.recovery_conf.ack_eliciting_threshold = 1;
    client
      .spaces
      .get_mut(SpaceId::Data)
      .unwrap()
      .is_ack_decimation_enabled = true;
    assert_eq!(receive_packet(&mut client, 1, true, now), (true, None));
  }
  #[test]
  fn acknowledgement_delays_respect_packet_space_limits() {
    let mut client = create_client();
    let space_ids = [SpaceId::Initial, SpaceId::Handshake, SpaceId::Data];
    let before_decimation =
      space_ids.map(|space_id| client.read_max_ack_delay(space_id, 0).unwrap());
    for space_id in space_ids {
      client
        .spaces
        .get_mut(space_id)
        .unwrap()
        .least_received_packet_number = Some(0);
    }
    let without_rtt_sample = space_ids.map(|space_id| {
      client
        .read_max_ack_delay(space_id, crate::ACK_DECIMATION_RECEIVED_PACKETS)
        .unwrap()
    });
    sample_rtt(&mut client, time::Duration::from_millis(40));
    let with_rtt_sample = space_ids.map(|space_id| {
      client
        .read_max_ack_delay(space_id, crate::ACK_DECIMATION_RECEIVED_PACKETS)
        .unwrap()
    });
    sample_rtt(&mut client, time::Duration::from_millis(30));
    let with_smaller_rtt_sample = client
      .read_max_ack_delay(SpaceId::Data, crate::ACK_DECIMATION_RECEIVED_PACKETS)
      .unwrap();
    let granularity = crate::TIMER_GRANULARITY;

    assert_eq!(
      (
        before_decimation,
        without_rtt_sample,
        with_rtt_sample,
        with_smaller_rtt_sample
      ),
      (
        [
          time::Duration::ZERO,
          time::Duration::ZERO,
          time::Duration::from_millis(25)
        ],
        [time::Duration::ZERO, time::Duration::ZERO, granularity],
        [
          time::Duration::ZERO,
          time::Duration::ZERO,
          time::Duration::from_millis(10)
        ],
        time::Duration::from_micros(7500)
      )
    );
  }

  #[test]
  fn ack_decimation_starts_a_hundred_packets_after_the_first_one_the_peer_sent()
  {
    let mut client = create_client();
    let start = time::Instant::now();
    let mut acknowledged_at_once = Vec::new();

    for pkt_num in 1000..1110 {
      let (need_send_ack, _) =
        receive_packet(&mut client, pkt_num, true, start);
      if need_send_ack {
        acknowledged_at_once.push(pkt_num);
        send_ack(&mut client);
      }
    }

    assert_eq!(
      acknowledged_at_once,
      (1001..1100).step_by(2).chain([1109]).collect::<Vec<u64>>()
    );
  }

  #[test]
  fn a_reordered_packet_is_acknowledged_at_once_only_below_the_largest_an_ack_reported()
   {
    let mut client = create_client();
    let start = time::Instant::now();
    let mut outcomes = Vec::new();

    for (pkt_num, is_ack_eliciting, should_send_ack) in [
      (0, true, false),
      (2, false, true),
      (1, true, true),
      (4, false, false),
      (3, true, true),
      (6, true, true),
      (5, false, true),
    ] {
      let (need_send_ack, ack_timer) =
        receive_packet(&mut client, pkt_num, is_ack_eliciting, start);
      outcomes.push((pkt_num, need_send_ack, ack_timer.is_some()));
      if should_send_ack {
        send_ack(&mut client);
      }
    }

    assert_eq!(
      outcomes,
      [
        (0, false, true),
        (2, false, true),
        (1, true, false),
        (4, false, false),
        (3, false, true),
        (6, true, false),
        (5, true, false),
      ]
    );
  }

  #[test]
  fn retiring_an_ack_preserves_a_gap_filled_while_it_was_in_flight() {
    let mut client = create_client();
    let now = time::Instant::now();
    for number in [0, 2] {
      receive_packet(&mut client, number, true, now);
    }
    let (_, sent) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    assert_eq!(receive_packet(&mut client, 1, true, now), (true, None));
    client
      .spaces
      .get_mut(SpaceId::Data)
      .unwrap()
      .acked
      .extend(sent.frames);
    client.try_process_acked_frames();
    receive_packet(&mut client, 3, false, now);
    let (ack, _) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    let (ranges, _) = read_ack(&ack);
    assert!(!ranges.contains(0));
    assert!(ranges.contains(1));
    assert!(!ranges.contains(2));
    assert!(ranges.contains(3));
  }

  #[test]
  fn retiring_ack_ranges_preserves_unseen_packet_numbers() {
    let mut client = create_client();
    let now = time::Instant::now();
    for number in [0, 2] {
      receive_packet(&mut client, number, true, now);
    }
    let (_, sent) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    let space = client.spaces.get_mut(SpaceId::Data).unwrap();
    space.acked.extend(sent.frames);
    client.try_process_acked_frames();
    let space = client.spaces.get_mut(SpaceId::Data).unwrap();
    assert!(space.recv_pkt_num_need_ack.is_empty());
    assert!(space.check_duplicate_packet_number(0));
    assert!(!space.check_duplicate_packet_number(1));
    assert!(space.check_duplicate_packet_number(2));
    assert_eq!(receive_packet(&mut client, 1, true, now), (true, None));
    let (ack, _) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    assert!(read_ack(&ack).0.contains(1));
    assert!(
      client
        .spaces
        .get_mut(SpaceId::Data)
        .unwrap()
        .check_duplicate_packet_number(1)
    );
  }

  #[test]
  fn a_gap_right_above_the_packets_the_peer_knows_were_acknowledged_is_missing()
  {
    let mut client = create_client();
    let start = time::Instant::now();
    for pkt_num in 0..3 {
      receive_packet(&mut client, pkt_num, false, start);
    }
    let mut ack_ranges = RangeSet::default();
    ack_ranges.insert(0..3);
    client
      .spaces
      .get_mut(SpaceId::Data)
      .unwrap()
      .acked
      .push(Frame::Ack {
        ack_delay: 0,
        ack_ranges,
        ecn_counts: None,
      });
    client.try_process_acked_frames();

    let after_gap = receive_packet(&mut client, 4, true, start);
    let space = client.spaces.get(SpaceId::Data).unwrap();

    assert_eq!(space.peer_least_packet_awaiting_ack, Some(3));
    assert_eq!(after_gap, (true, None));
  }

  #[test]
  fn an_armed_ack_timer_moves_earlier_when_a_later_packet_gives_an_earlier_deadline()
   {
    let mut client = create_client();
    sample_rtt(&mut client, time::Duration::from_millis(40));
    let start = time::Instant::now();
    for pkt_num in 0..99 {
      let (need_send_ack, ack_timer) =
        receive_packet(&mut client, pkt_num, true, start);
      if need_send_ack || ack_timer.is_some() {
        send_ack(&mut client);
      }
    }

    let first = receive_packet(&mut client, 99, true, start);
    let later = start + time::Duration::from_millis(5);
    let second = receive_packet(&mut client, 100, true, later);
    let third = receive_packet(&mut client, 101, true, later);

    assert_eq!(
      (first, second, third),
      (
        (false, Some(start + time::Duration::from_millis(25))),
        (false, Some(start + time::Duration::from_millis(15))),
        (false, Some(start + time::Duration::from_millis(15)))
      )
    );
  }

  #[test]
  fn a_lost_ack_frame_is_not_sent_again_as_quiche_does_not_repair_it() {
    let mut client = create_client();
    receive_packet(&mut client, 0, false, time::Instant::now());
    let mut ack_ranges = RangeSet::default();
    ack_ranges.insert(0..1);
    client
      .spaces
      .get_mut(SpaceId::Data)
      .unwrap()
      .lost
      .push(Frame::Ack {
        ack_delay: 0,
        ack_ranges,
        ecn_counts: None,
      });

    client.process_all_lost_frames();
    let space = client.spaces.get(SpaceId::Data).unwrap();

    assert!(!space.need_send_ack);
    assert!(space.ack_timer.is_none());
  }

  #[test]
  fn marked_packets_are_counted_per_space_and_reported_with_ack_ecn_from_the_first_mark()
   {
    let mut client = create_client();
    let now = time::Instant::now();
    let marks = [
      EcnCodepoint::Ect0,
      EcnCodepoint::Ect1,
      EcnCodepoint::Ce,
      EcnCodepoint::Ect0,
    ];

    receive_packet(&mut client, 0, true, now);
    let (unmarked, _) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    for (pkt_num, ecn_codepoint) in (1..).zip(marks) {
      receive_marked_packet(
        &mut client,
        SpaceId::Data,
        pkt_num,
        true,
        ecn_codepoint,
        now,
      );
    }
    receive_marked_packet(
      &mut client,
      SpaceId::Initial,
      0,
      true,
      EcnCodepoint::Ect1,
      now,
    );
    let (marked, _) = write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    receive_packet(&mut client, 5, true, now);
    let (unmarked_after_marks, _) =
      write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    let (initial, _) = write_ack(&mut client, SpaceId::Initial, 1500).unwrap();

    assert_eq!((unmarked[0], read_ack(&unmarked).1), (0x02, None));
    assert_eq!(
      (marked[0], read_ack(&marked).1),
      (0x03, Some(create_ecn_counts(&marks)))
    );
    assert_eq!(
      (unmarked_after_marks[0], read_ack(&unmarked_after_marks).1),
      (0x03, Some(create_ecn_counts(&marks)))
    );
    assert_eq!(
      (initial[0], read_ack(&initial).1),
      (0x03, Some(create_ecn_counts(&[EcnCodepoint::Ect1])))
    );
    assert_eq!(
      client.spaces.get(SpaceId::Handshake).unwrap().ecn_counts,
      None
    );
  }

  #[test]
  fn a_change_to_ce_marks_is_acknowledged_at_once_even_without_an_ack_eliciting_frame()
   {
    let mut client = create_client();
    let now = time::Instant::now();

    let ect0 = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      0,
      true,
      EcnCodepoint::Ect0,
      now,
    );
    let first_ce = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      1,
      false,
      EcnCodepoint::Ce,
      now,
    );
    send_ack(&mut client);
    let continued_ce = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      2,
      false,
      EcnCodepoint::Ce,
      now,
    );
    let ect0_after_ce = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      3,
      true,
      EcnCodepoint::Ect0,
      now,
    );
    let ce_after_ect0 = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      4,
      true,
      EcnCodepoint::Ce,
      now,
    );

    assert!(!ect0.0 && ect0.1.is_some());
    assert_eq!(first_ce, (true, None));
    assert_eq!(continued_ce, (false, None));
    assert!(!ect0_after_ce.0 && ect0_after_ce.1.is_some());
    assert_eq!(ce_after_ect0, (true, None));
  }

  #[test]
  fn a_reordered_ce_packet_consumes_the_change_once() {
    let mut client = create_client();
    let now = time::Instant::now();

    receive_packet(&mut client, 10, true, now);
    receive_packet(&mut client, 12, true, now);
    send_ack(&mut client);
    let reordered_ce = receive_marked_packet(
      &mut client,
      SpaceId::Data,
      11,
      false,
      EcnCodepoint::Ce,
      now,
    );
    let is_ce_change_pending = client
      .spaces
      .get(SpaceId::Data)
      .unwrap()
      .has_changed_to_ce_marked;
    send_ack(&mut client);
    let next_unmarked = receive_packet(&mut client, 13, false, now);

    assert_eq!(reordered_ce, (true, None));
    assert!(!is_ce_change_pending);
    assert_eq!(next_unmarked, (false, None));
    assert!(
      !client
        .spaces
        .get(SpaceId::Data)
        .unwrap()
        .has_changed_to_ce_marked
    );
  }

  #[test]
  fn the_ack_keeps_the_255_largest_ranges_and_drops_a_new_range_below_them() {
    let mut client = create_client();
    let now = time::Instant::now();
    let largest_pkt_num = 10 + 2 * crate::MAX_ACK_RANGES as u64;

    for pkt_num in (10..=largest_pkt_num).step_by(2) {
      receive_packet(&mut client, pkt_num, false, now);
    }
    let ranges_at_limit = client
      .spaces
      .get(SpaceId::Data)
      .unwrap()
      .recv_pkt_num_need_ack
      .clone();
    receive_packet(&mut client, 5, false, now);

    assert_eq!(crate::MAX_ACK_RANGES, 255);
    assert_eq!(
      (
        ranges_at_limit.len(),
        ranges_at_limit.min(),
        ranges_at_limit.max()
      ),
      (255, Some(12), Some(largest_pkt_num))
    );
    assert_eq!(
      client
        .spaces
        .get(SpaceId::Data)
        .unwrap()
        .recv_pkt_num_need_ack,
      ranges_at_limit
    );
  }

  #[test]
  fn an_ack_too_long_for_its_packet_keeps_its_largest_ranges_and_fills_the_packet()
   {
    let mut client = create_client();
    let received_time = time::Instant::now()
      .checked_sub(time::Duration::from_secs(10))
      .unwrap();

    for pkt_num in (0..200).step_by(2) {
      receive_marked_packet(
        &mut client,
        SpaceId::Data,
        pkt_num,
        false,
        EcnCodepoint::Ect0,
        received_time,
      );
    }
    let (full, full_status) =
      write_ack(&mut client, SpaceId::Data, 1500).unwrap();
    let (truncated, truncated_status) =
      write_ack(&mut client, SpaceId::Data, 154).unwrap();
    let shrunk_range_count = write_ack(&mut client, SpaceId::Data, 100);
    let below_minimum = write_ack(&mut client, SpaceId::Data, 12);
    let (truncated_ranges, truncated_ecn_counts) = read_ack(&truncated);

    assert_eq!((full.len(), full_status.is_full), (212, false));
    assert_eq!((truncated.len(), truncated_status.is_full), (154, true));
    assert_eq!(
      (
        truncated_ranges.len(),
        truncated_ranges.min(),
        truncated_ranges.max()
      ),
      (71, Some(58), Some(198))
    );
    assert_eq!(
      truncated_ecn_counts,
      Some(create_ecn_counts(&[EcnCodepoint::Ect0; 100]))
    );
    let (short, status) = shrunk_range_count.unwrap();
    let (ranges, counts) = read_ack(&short);
    assert!(short.len() <= 100 && status.is_full);
    assert_eq!((ranges.len(), ranges.max()), (44, Some(198)));
    assert_eq!(counts, truncated_ecn_counts);
    assert!(matches!(below_minimum, Err(Error::Done)));
  }

  #[test]
  fn a_fresh_connection_holds_no_finished_and_sends_no_keep_alive() {
    let client = create_client();

    assert!(!client.check_handshake_finished_held());
    assert!(!client.check_keep_alive_wanted());
    assert!(!client.check_handshake_flight_sent());
  }

  #[test]
  fn a_client_initial_that_carries_an_ack_keeps_its_frames_in_order() {
    let mut client = create_client();
    client.start_handshake().unwrap();
    let mut ack_ranges = RangeSet::default();
    ack_ranges.insert(0..1);
    let ack = Frame::Ack {
      ack_delay: 0,
      ack_ranges,
      ecn_counts: None,
    };
    let mut out = [0; crate::MIN_CLIENT_INITIAL_LEN];
    let mut st = FrameWriteStatus {
      written: ack.to_bytes(&mut out).unwrap(),
      frames: vec![ack],
      ..FrameWriteStatus::default()
    };

    client
      .try_write_initial_crypto_frames(&mut out, &mut st, 0)
      .unwrap();

    assert!(matches!(st.frames[0], Frame::Ack { .. }));
    assert!(st.frames.len() > 1);
    assert!(
      st.frames[1..]
        .iter()
        .all(|frame| matches!(frame, Frame::Crypto { .. }))
    );
  }

  fn send_client_hello(client: &mut Connection) {
    for _ in 0..2 {
      let mut datagram = [0; 1500];
      client.send(&mut datagram).unwrap();
    }
  }

  fn send_close(
    client: &mut Connection,
    reason: &[u8],
  ) -> (usize, usize, Vec<Frame>) {
    client.close(false, 0, reason).unwrap();

    let mut datagram = [0; 1500];
    let (written, _) = client.send(&mut datagram).unwrap();
    let (_, read) = PacketHeader::from_bytes(&datagram[..written], 0).unwrap();
    let mut cursor = &datagram[read..written];
    let length = cursor.read_varint().unwrap() as usize;
    let packet_end = written - cursor.len() + length;
    let (_, frames) = open_initial_packet(&mut datagram[..written]);

    (written, packet_end, frames)
  }

  #[test]
  fn a_close_before_the_handshake_keys_leaves_in_an_initial_packet_padded_inside_as_chrome_pads_it()
   {
    let mut client = create_client();

    send_client_hello(&mut client);
    client
      .spaces
      .get_mut(SpaceId::Initial)
      .unwrap()
      .recv_pkt_num_need_ack
      .add_elem(0);

    let close_packet_types = client.list_close_packet_types();
    let (written, packet_end, frames) =
      send_close(&mut client, b"70:net error");
    let mut next = [0; 1500];

    assert_eq!(close_packet_types, [PacketType::Initial]);
    assert_eq!(
      (written, packet_end),
      (crate::MIN_CLIENT_INITIAL_LEN, written)
    );
    assert!(matches!(frames[0], Frame::Ack { .. }));
    assert!(matches!(
        &frames[1],
        Frame::ConnectionClose { error_code: 0, frame_type: 0, reason } if reason == b"70:net error"
    ));
    assert!(
      frames[2..]
        .iter()
        .all(|frame| matches!(frame, Frame::Paddings { .. }))
    );
    assert!(matches!(client.send(&mut next), Err(Error::Done)));
    assert!(client.is_draining());
  }

  #[test]
  fn a_close_that_no_longer_fits_behind_a_truncated_ack_leaves_in_the_next_initial_packet()
   {
    let mut client = create_client();
    let range_count = crate::MAX_ACK_RANGES as u64;

    send_client_hello(&mut client);
    let space = client.spaces.get_mut(SpaceId::Initial).unwrap();
    space.largest_rx_pkt_time = time::Instant::now();
    for range in 0..range_count {
      space
        .recv_pkt_num_need_ack
        .add_elem(range * FOUR_BYTE_GAP_PACKET_SPACING);
    }
    client.close(false, 0, b"70:net error").unwrap();
    let mut ack_datagram = [0; 1500];
    let (ack_written, _) = client.send(&mut ack_datagram).unwrap();
    let (_, ack_frames) = open_initial_packet(&mut ack_datagram[..ack_written]);
    let mut close_datagram = [0; 1500];
    let (close_written, _) = client.send(&mut close_datagram).unwrap();
    let (_, close_frames) =
      open_initial_packet(&mut close_datagram[..close_written]);
    let mut next = [0; 1500];

    let [Frame::Ack { ack_ranges, .. }, padding @ ..] = &ack_frames[..] else {
      panic!("{ack_frames:?}");
    };
    assert!(
      padding
        .iter()
        .all(|frame| matches!(frame, Frame::Paddings { .. }))
    );
    let kept_count = ack_ranges.len() as u64;
    assert!(kept_count < range_count);
    assert_eq!(
      (ack_ranges.min(), ack_ranges.max()),
      (
        Some((range_count - kept_count) * FOUR_BYTE_GAP_PACKET_SPACING),
        Some((range_count - 1) * FOUR_BYTE_GAP_PACKET_SPACING)
      )
    );
    assert!(matches!(
        &close_frames[0],
        Frame::ConnectionClose { error_code: 0, frame_type: 0, reason } if reason == b"70:net error"
    ));
    assert!(
      close_frames[1..]
        .iter()
        .all(|frame| matches!(frame, Frame::Paddings { .. }))
    );
    assert!(matches!(client.send(&mut next), Err(Error::Done)));
    assert!(client.is_draining());
  }

  #[test]
  fn initial_close_preserves_a_valid_reason_with_a_long_token() {
    let mut client = create_client_with_limit(1250);
    client.set_token(vec![1; 1100]).unwrap();
    client.send(&mut [0; 1250]).unwrap();
    let message = "\u{20ac}".repeat(70);
    let (_, _, frames) = send_close(&mut client, message.as_bytes());
    let Frame::ConnectionClose { reason, .. } = &frames[0] else {
      panic!("missing close frame");
    };
    assert!(!reason.is_empty());
    assert!(reason.len() < message.len());
    assert!(message.starts_with(std::str::from_utf8(reason).unwrap()));
  }

  #[test]
  fn initial_close_hides_application_error() {
    let mut client = create_client();
    send_client_hello(&mut client);
    client.close(true, 42, b"private reason").unwrap();
    let mut datagram = [0; 1500];
    let (written, _) = client.send(&mut datagram).unwrap();
    let (_, frames) = open_initial_packet(&mut datagram[..written]);
    assert!(
      matches!(&frames[0],Frame::ConnectionClose {error_code:0x0c, reason,..} if reason.is_empty())
    );
  }

  #[test]
  fn a_close_without_a_received_packet_carries_no_ack_and_a_reason_cut_to_256_bytes()
   {
    let mut client = create_client();

    send_client_hello(&mut client);

    let (written, _, frames) = send_close(&mut client, &[b'x'; 300]);

    assert_eq!(written, crate::MIN_CLIENT_INITIAL_LEN);
    assert!(matches!(
        &frames[0],
        Frame::ConnectionClose { reason, .. } if reason.len() == crate::MAX_CLOSE_REASON_LEN
    ));
    assert!(
      frames[1..]
        .iter()
        .all(|frame| matches!(frame, Frame::Paddings { .. }))
    );
  }

  fn compute_initial_overhead(client: &Connection) -> usize {
    let dcid_seq = client.paths.get(0).unwrap().dcid_seq.unwrap();
    let hdr = PacketHeader {
      pkt_type: PacketType::Initial,
      version: client.version,
      dcid: client.cids.get_dcid(dcid_seq).unwrap().cid,
      scid: ConnectionId::default(),
      pkt_num: 0,
      pkt_num_len: packet::packet_num_len(
        client.spaces.get(SpaceId::Initial).unwrap().next_pkt_num,
        None,
      ),
      token: None,
      key_phase: false,
    };
    let mut out = [0; 64];
    hdr.to_bytes(&mut out).unwrap()
      + crate::LENGTH_FIELD_LEN
      + hdr.pkt_num_len
      + client
        .tls_session
        .get_overhead(PacketType::Initial.to_level().unwrap())
        .unwrap()
  }

  fn create_client_owing_ack(range_count: u64) -> Connection {
    let mut client = create_client();

    send_client_hello(&mut client);
    let space = client.spaces.get_mut(SpaceId::Initial).unwrap();
    for range in 0..range_count {
      space
        .recv_pkt_num_need_ack
        .add_elem(range * FOUR_BYTE_GAP_PACKET_SPACING);
    }
    space.need_send_ack = true;
    space.largest_rx_pkt_time =
      time::Instant::now() + time::Duration::from_secs(3600);
    client
  }

  #[test]
  fn shortened_ack_uses_the_encoded_range_count() {
    for (count, capacity) in [(65, 8), (100, 60)] {
      let mut client = create_client_owing_ack(count);
      let number = client.spaces.get(SpaceId::Initial).unwrap().next_pkt_num;
      let left = compute_initial_overhead(&client) + capacity;
      let mut out = [0; 1500];
      let (_, _, written) =
        client.send_packet(&mut out, left, 0, false, None).unwrap();
      let (sent, frames) = open_initial_packet(&mut out[..written]);
      assert_eq!(sent, number);
      assert!(
        matches!(&frames[0],Frame::Ack{ack_ranges,..} if ack_ranges.len()<=64 && ack_ranges.max()==Some((count-1)*FOUR_BYTE_GAP_PACKET_SPACING))
      );
      assert!(!client.is_closed());
    }
  }

  #[test]
  fn defer_ack_without_space_for_even_one_range() {
    let mut client = create_client_owing_ack(65);
    let left = compute_initial_overhead(&client) + 7;
    let mut out = [0; 1500];
    assert!(matches!(
      client.send_packet(&mut out, left, 0, false, None),
      Err(Error::Done)
    ));
    assert!(!client.is_closed());
  }

  #[test]
  fn shortened_ack_defers_close_by_one_packet() {
    let mut client = create_client_owing_ack(100);
    client.close(false, 0, b"70:net error").unwrap();
    let number = client.spaces.get(SpaceId::Initial).unwrap().next_pkt_num;
    let left = compute_initial_overhead(&client) + 60;
    let mut out = [0; 1500];
    for offset in 0..2 {
      let (_, _, written) = client
        .send_packet(&mut out, left, 0, false, Some(PacketType::Initial))
        .unwrap();
      let (sent, frames) = open_initial_packet(&mut out[..written]);
      assert_eq!(sent, number + offset);
      if offset == 0 {
        assert!(matches!(frames[0], Frame::Ack { .. }));
      } else {
        assert!(
          matches!(&frames[0],Frame::ConnectionClose{reason,..} if reason==b"70:net error")
        );
      }
    }
    assert!(!client.is_closed());
    assert!(!client.is_close_frame_deferred);
  }

  #[test]
  fn a_client_with_a_pre_handshake_idle_timeout_follows_the_quiche_client_network_timeouts()
   {
    let mut config = Config::new().unwrap();
    config.set_omit_client_initial_scid(true);
    config.set_max_idle_timeout_before_handshake(5000);
    config.set_tls_config(
      TlsConfig::new_client_config(vec![b"h3".to_vec()], false).unwrap(),
    );
    let mut client = Connection::new_client(
      &ConnectionId::default(),
      "127.0.0.1:50000".parse().unwrap(),
      "127.0.0.1:443".parse().unwrap(),
      Some("example.com"),
      &config,
    )
    .unwrap();
    let activity = client.idle_activity_time.unwrap();
    let before = (
      client.timers.get(Timer::Idle),
      client.timers.get(Timer::Handshake).is_some(),
    );

    client.peer_transport_params.max_idle_timeout = 20000;
    client.update_network_timeouts();

    let negotiated = (
      client.timers.get(Timer::Idle),
      client.timers.get(Timer::Handshake).is_some(),
    );

    let local_timeout = client.local_transport_params.max_idle_timeout;
    client.local_transport_params.max_idle_timeout = 0;
    client.update_network_timeouts();
    assert_eq!(client.timers.get(Timer::Idle), negotiated.0);
    client.local_transport_params.max_idle_timeout = local_timeout;
    client.peer_transport_params.max_idle_timeout = 60000;
    client.update_network_timeouts();

    assert_eq!(
      (before, negotiated, client.timers.get(Timer::Idle)),
      (
        (Some(activity + time::Duration::from_secs(4)), true),
        (Some(activity + time::Duration::from_secs(19)), true),
        Some(activity + time::Duration::from_secs(29)),
      )
    );
  }
}
