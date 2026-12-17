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

use crate::connection::constants::recovery::*;
#[cfg(test)]
use crate::connection::constants::tests::MAXIMUM_PROBE_TIMEOUT;
use std::cmp;
use std::time;
use std::time::Duration;
use std::time::Instant;

use log::*;

use super::HandshakeStatus;
use super::rtt::RttEstimator;
use super::space::AckedPacket;
use super::space::PacketNumSpace;
use super::space::PacketNumSpaceMap;
use super::space::SentPacket;
use super::space::SpaceId;
use super::space::SpaceId::*;
use crate::Error;
use crate::PathStats;
use crate::RecoveryConfig;
use crate::Result;
use crate::TIMER_GRANULARITY;
use crate::congestion_control;
use crate::congestion_control::CongestionController;
use crate::congestion_control::Pacer;
#[cfg(feature = "qlog")]
use crate::qlog;
#[cfg(feature = "qlog")]
use crate::qlog::events::EventData;
use crate::ranges::RangeSet;

/// An implementation of the loss detection mechanisms described in
/// RFC 9002 Section 6 and Appendix A.
pub struct Recovery {
  first_rtt: Option<Instant>,
  /// The maximum amount of time by which the receiver intends to delay
  /// acknowledgments for packets in the Application Data packet number space.
  /// It is used for PTO calculation.
  pub max_ack_delay: Duration,

  /// The validated maximum size of outgoing UDP payloads in bytes.
  pub max_datagram_size: usize,

  /// The endpoint do not backoff the first `pto_linear_factor` consecutive probe timeouts.
  pto_linear_factor: u64,

  /// Upper limit of probe timeout.
  max_pto: Duration,

  /// The number of times a PTO has been sent without receiving an
  /// acknowledgment. It is used for PTO calculation.
  pto_count: usize,

  /// Multi-modal timer used for loss detection. The duration of the timer is
  /// based on the timer's mode, which is set in the packet and timer events.
  loss_detection_timer: Option<Instant>,

  /// Maximum reordering in packets before packet threshold loss detection
  /// considers a packet lost.
  pub pkt_thresh: u64,

  /// Maximum reordering in time before time threshold loss detection
  /// considers a packet lost. Specified as an RTT multiplier.
  pub time_thresh: f64,

  /// The sum of the size in bytes of all sent packets that contain at least
  /// one ack-eliciting or PADDING frame and have not been acknowledged or
  /// declared lost. The size does not include IP or UDP overhead.
  pub bytes_in_flight: usize,

  /// Number of ack-eliciting packets in flight.
  pub ack_eliciting_in_flight: u64,

  /// RTT estimation for the corresponding path.
  pub rtt: RttEstimator,

  /// Congestion controller for the corresponding path.
  pub congestion: Box<dyn CongestionController>,

  /// Pacing.
  pub pacer: Pacer,

  /// Next pacer tick
  pub pacer_timer: Option<Instant>,

  /// Cache pkt size
  pub cache_pkt_size: usize,

  /// The time for last congestion window event
  last_cwnd_limited_time: Option<Instant>,
  limited_duration: Duration,
  send_sequence: u64,

  /// Path level Statistics.
  pub stats: PathStats,

  /// It tracks the last metrics used for emitting qlog RecoveryMetricsUpdated
  /// event.
  #[cfg(feature = "qlog")]
  last_metrics: RecoveryMetrics,

  /// Trace id.
  trace_id: String,
}

impl Recovery {
  pub(super) fn new(conf: &RecoveryConfig) -> Self {
    let conf = &RecoveryConfig {
      max_datagram_size: crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE
        .min(conf.max_datagram_size),
      ..conf.clone()
    };

    Recovery {
      first_rtt: None,
      max_ack_delay: conf.max_ack_delay,
      max_datagram_size: conf.max_datagram_size,
      pto_linear_factor: conf.pto_linear_factor,
      max_pto: conf.max_pto,
      pto_count: 0,
      loss_detection_timer: None,
      pkt_thresh: INITIAL_PACKET_THRESHOLD,
      time_thresh: INITIAL_TIME_THRESHOLD,
      bytes_in_flight: 0,
      ack_eliciting_in_flight: 0,
      rtt: RttEstimator::new(conf.initial_rtt),
      congestion: congestion_control::build_congestion_controller(conf),
      pacer: Pacer::build_pacer_controller(conf),
      pacer_timer: None,
      cache_pkt_size: conf.max_datagram_size,
      last_cwnd_limited_time: None,
      limited_duration: Duration::ZERO,
      send_sequence: 0,
      stats: PathStats::default(),
      #[cfg(feature = "qlog")]
      last_metrics: RecoveryMetrics::default(),
      trace_id: String::from(""),
    }
  }

  /// Set trace id.
  pub fn set_trace_id(&mut self, trace_id: &str) {
    self.trace_id = trace_id.to_string();
  }

  /// Handle packet sent event.
  ///
  /// See RFC 9002 Section A.5. On Sending a Packet
  pub(super) fn on_packet_sent(
    &mut self,
    mut pkt: SentPacket,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    now: Instant,
  ) {
    let in_flight = pkt.in_flight;
    let ack_eliciting = pkt.ack_eliciting;
    let pacing = pkt.pacing;
    let sent_size = pkt.sent_size;

    pkt.time_sent = now;
    let space = match spaces.get_mut(space_id) {
      Some(space) => space,
      None => return,
    };
    if in_flight {
      // notify congestion controller of the sent event
      self.send_sequence = self.send_sequence.saturating_add(1);
      pkt.rate_sample_state.send_sequence = self.send_sequence;
      self
        .congestion
        .on_sent(now, &mut pkt, self.bytes_in_flight as u64);
      trace!(
        "now={:?} {} {} ON_SENT {:?} inflight={} cwnd={}",
        now,
        self.trace_id,
        self.congestion.name(),
        pkt,
        self.bytes_in_flight,
        self.congestion.congestion_window()
      );
    }
    space.sent_packet_numbers.add_elem(pkt.pkt_num);
    space.sent.push_back(pkt);

    // An endpoint that sends only non-ack-eliciting packets might not
    // receive an acknowledgment for a long period of time.
    // It should count the number of such packets so as to elicit an ACK
    // from the peer.
    if ack_eliciting {
      space.consecutive_non_ack_eliciting_sent = 0;
    } else {
      space.consecutive_non_ack_eliciting_sent += 1;
    }

    if in_flight {
      if ack_eliciting {
        space.time_of_last_sent_ack_eliciting_pkt = Some(now);
        space.loss_probes = space.loss_probes.saturating_sub(1);
        space.ack_eliciting_in_flight += 1;
        self.ack_eliciting_in_flight += 1;
      }

      space.bytes_in_flight += sent_size;
      self.bytes_in_flight += sent_size;
      self.cache_pkt_size = sent_size;

      self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
    }

    // Update pacing tokens number.
    if pacing {
      self.pacer.on_sent(sent_size as u64);
    }
  }

  /// Handle packet acknowledgment event.
  ///
  /// See RFC 9002 Section A.7. On Receiving an Acknowledgment.
  pub(super) fn on_ack_received(
    &mut self,
    (ranges, ack_delay): (&RangeSet, u64),
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    #[cfg(feature = "qlog")] qlog: Option<&mut qlog::QlogWriter>,
    now: Instant,
  ) -> Result<(u64, u64)> {
    let space = spaces.get_mut(space_id).ok_or(Error::InternalError)?;

    // Update the largest packet number acknowledged in the space
    let largest_acked_pkt = ranges.max().ok_or(Error::FrameEncodingError)?;
    if ranges
      .iter()
      .any(|range| space.sent_packet_numbers.filter(range).is_some())
    {
      return Err(Error::ProtocolViolation);
    }
    if space.largest_acked_pkt == u64::MAX {
      space.largest_acked_pkt = largest_acked_pkt;
    } else {
      space.largest_acked_pkt =
        cmp::max(space.largest_acked_pkt, largest_acked_pkt);
    }

    trace!(
      "now={:?} {} {} BEGIN_ACK inflight={} cwnd={}",
      now,
      self.trace_id,
      self.congestion.name(),
      self.bytes_in_flight,
      self.congestion.congestion_window()
    );

    // Detect acked packets
    let mut has_new_ack = false;
    let mut has_ack_eliciting = false;
    let mut last_in_flight = None;
    let mut sample = None;
    // An endpoint generates an RTT sample on receiving an ACK frame that
    // meets the following two conditions:
    // * the largest acknowledged packet number is newly acknowledged
    // * at least one of the newly acknowledged packets was ack-eliciting

    let mut pending = ranges.iter();
    let mut current = pending.next();
    for packet in &space.sent {
      while current
        .as_ref()
        .is_some_and(|range| range.end <= packet.pkt_num)
      {
        current = pending.next();
      }
      let Some(range) = &current else { break };
      if packet.time_acked.is_some() || packet.pkt_num < range.start {
        continue;
      }
      has_new_ack = true;
      has_ack_eliciting |= packet.ack_eliciting;
      if packet.in_flight && packet.time_lost.is_none() {
        last_in_flight = Some(packet.pkt_num);
      }
      if packet.pkt_num == largest_acked_pkt && has_ack_eliciting {
        sample = Some(AckedPacket {
          pkt_num: packet.pkt_num,
          time_sent: packet.time_sent,
          rtt: now.saturating_duration_since(packet.time_sent),
        });
      }
    }
    if !has_new_ack {
      return Ok((0, 0));
    }
    let rtt_sample = sample.filter(|packet| packet.time_sent < now);
    // Update RTT estimation
    // TODO: check ack_delay against amx_ack_delay
    if let Some(packet) = &rtt_sample {
      // When adjusting an RTT sample using peer-reported acknowledgment
      // delays, an endpoint:
      // - MAY ignore the acknowledgment delay for Initial packets, since
      // these acknowledgments are not delayed by the peer.
      // - SHOULD ignore the peer's max_ack_delay until the handshake is
      // confirmed.
      // - MUST use the lesser of the acknowledgment delay and the peer's
      // max_ack_delay after the handshake is confirmed;
      // See RFC 9000 Section 5.3
      let delay = Duration::from_micros(ack_delay);
      let ack_delay =
        if matches!(space_id, SpaceId::Initial | SpaceId::Handshake) {
          Duration::ZERO
        } else if handshake_status.is_confirmed {
          delay.min(self.max_ack_delay)
        } else {
          delay
        };
      self.first_rtt.get_or_insert(now);
      self.rtt.update(ack_delay, packet.rtt);
    }

    let has_started_ack = self.check_and_record_acknowledgements(
      ranges,
      space,
      rtt_sample.map(|packet| last_in_flight.unwrap_or(packet.pkt_num)),
      now,
    );
    // Detect lost packets
    let (lost_packets, lost_bytes) = self.detect_lost_packets(
      space,
      #[cfg(feature = "qlog")]
      qlog,
      now,
    );

    // Remove acked or lost packets from sent queue in batch.
    self.drain_sent_packets(space, now, self.rtt.smoothed_rtt());

    // Notify the congestion controller of acked event
    if has_started_ack {
      self.congestion.end_ack();
    }

    self.stat_cwnd_updated();
    self.stat_cwnd_limited();
    if has_ack_eliciting
      && (handshake_status.peer_verified_address
        || handshake_status.is_confirmed)
    {
      self.pto_count = 0;
    }
    self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
    Ok((lost_packets, lost_bytes))
  }

  /// Detect acknowledged packets.
  ///
  /// Returns whether the congestion controller started processing an ACK.
  fn check_and_record_acknowledgements(
    &mut self,
    ranges: &RangeSet,
    space: &mut PacketNumSpace,
    sampled_packet: Option<u64>,
    now: Instant,
  ) -> bool {
    let mut has_started_ack = false;

    let mut idx = 0;
    'ranges_loop: for r in ranges.iter() {
      'sent_pkt_loop: while idx < space.sent.len() {
        let sent_pkt = space.sent.get_mut(idx).unwrap();
        // Find an unacked sent packet which matches the current ACK range.
        // Note: The packet numbers in ranges and space.sent are in ascending order.
        if sent_pkt.pkt_num < r.start || sent_pkt.time_acked.is_some() {
          idx += 1;
          continue 'sent_pkt_loop;
        }
        if sent_pkt.pkt_num >= r.end {
          continue 'ranges_loop;
        }

        sent_pkt.time_acked = Some(now);
        // TODO: detect spurious retransmissions and increase the
        // packet or time reordering threshold

        // TODO: update rtt.

        if sent_pkt.time_lost.is_some() {
          space.acked.append(&mut sent_pkt.frames);
          idx += 1;
          continue;
        }
        sent_pkt.rate_sample_state.has_rtt_sample =
          sampled_packet == Some(sent_pkt.pkt_num);
        let is_in_flight = sent_pkt.in_flight;
        if is_in_flight && !has_started_ack {
          self.congestion.begin_ack(now, self.bytes_in_flight as u64);
          has_started_ack = true;
        }
        if is_in_flight {
          space.bytes_in_flight =
            space.bytes_in_flight.saturating_sub(sent_pkt.sent_size);
          self.bytes_in_flight =
            self.bytes_in_flight.saturating_sub(sent_pkt.sent_size);

          if sent_pkt.ack_eliciting {
            space.ack_eliciting_in_flight =
              space.ack_eliciting_in_flight.saturating_sub(1);
            self.ack_eliciting_in_flight =
              self.ack_eliciting_in_flight.saturating_sub(1);
          }
        }

        // Process each acked packet in congestion controller and update delivery
        // rate sample.
        if is_in_flight {
          self.congestion.on_ack(
            sent_pkt,
            now,
            sent_pkt.rate_sample_state.is_app_limited,
            &self.rtt,
            self.bytes_in_flight as u64,
          );
        }

        trace!(
          "now={:?} {} {} ON_ACK {:?} inflight={} cwnd={}",
          now,
          self.trace_id,
          self.congestion.name(),
          sent_pkt,
          self.bytes_in_flight,
          self.congestion.congestion_window()
        );
        self.stat_acked_event(1, sent_pkt.sent_size as u64);

        space.acked.append(&mut sent_pkt.frames);
        // Process next sent packet.
        idx += 1;
        if idx == space.sent.len() {
          break 'ranges_loop;
        }
      }
    }

    has_started_ack
  }

  /// Check whether in persistent congestion.
  ///
  /// When a sender establishes loss of all packets sent over a long enough duration,
  /// the network is considered to be experiencing persistent congestion.
  /// See https://www.rfc-editor.org/rfc/rfc9002.html#name-persistent-congestion
  fn check_persistent_congestion(
    &self,
    space: &PacketNumSpace,
    latest: &SentPacket,
  ) -> bool {
    // todo: Check whether in persistent congestion.
    let Some(first) = self.first_rtt else {
      return false;
    };
    let threshold = self
      .rtt
      .pto_base()
      .saturating_add(self.max_ack_delay)
      .saturating_mul(3);
    let mut start = space.loss_start;
    for packet in space
      .sent
      .iter()
      .take_while(|packet| packet.pkt_num <= latest.pkt_num)
    {
      if packet.time_acked.is_some()
        || packet.time_lost.is_none()
        || packet.time_sent < first
      {
        start = None;
      } else if packet.ack_eliciting && !packet.pmtu_probe {
        let beginning = *start.get_or_insert(packet.time_sent);
        if packet.time_lost == latest.time_lost
          && packet.time_sent.saturating_duration_since(beginning) > threshold
        {
          return true;
        }
      }
    }
    false
  }

  /// Detect lost packets from the sent packets.
  ///
  /// It is called every time an ACK is received or the time threshold loss
  /// detection timer expires.
  /// See RFC 9002 Section A.10. Detecting Lost Packets
  fn detect_lost_packets(
    &mut self,
    space: &mut PacketNumSpace,
    #[cfg(feature = "qlog")] mut qlog: Option<&mut qlog::QlogWriter>,
    now: Instant,
  ) -> (u64, u64) {
    space.loss_time = None;

    let mut lost_packets = 0;
    let mut lost_bytes = 0;
    let mut latest_lost_packet = None;
    let mut congestion_bytes = 0;

    let loss_delay = cmp::max(self.rtt.latest_rtt(), self.rtt.smoothed_rtt())
      .mul_f64(self.time_thresh);
    let loss_delay = cmp::max(loss_delay, TIMER_GRANULARITY);
    let lost_send_time = now.checked_sub(loss_delay);

    let unacked_iter = space
      .sent
      .iter_mut()
      .take_while(|p| p.pkt_num <= space.largest_acked_pkt)
      .enumerate()
      .filter(|(_, packet)| {
        packet.time_acked.is_none() && packet.time_lost.is_none()
      });
    for (index, unacked) in unacked_iter {
      // A packet is declared lost if it meets all of the following
      // conditions:
      // * The packet is unacknowledged, in flight, and was sent prior to
      //   an acknowledged packet.
      // * The packet was sent kPacketThreshold packets before an
      //   acknowledged packet, or it was sent long enough in the past.
      // See RFC 9002 Section 6.1
      if lost_send_time.is_some_and(|deadline| unacked.time_sent <= deadline)
        || unacked.pkt_num.saturating_add(self.pkt_thresh)
          <= space.largest_acked_pkt
      {
        unacked.frames.retain_mut(|frame| {
          use crate::frame::Frame;
          match frame {
            Frame::Ack { .. } | Frame::Paddings { .. } => false,
            Frame::MaxStreamData { .. }
            | Frame::MaxData { .. }
            | Frame::MaxStreams { .. }
            | Frame::ResetStream { .. } => {
              space.lost.push(frame.clone());
              true
            }
            Frame::Stream { data, .. } | Frame::Crypto { data, .. } => {
              *data = Default::default();
              space.lost.push(frame.clone());
              true
            }
            _ => {
              space
                .lost
                .push(std::mem::replace(frame, Frame::Paddings { len: 0 }));
              false
            }
          }
        });
        unacked.time_lost = Some(now);

        if !unacked.in_flight {
          continue;
        }
        lost_packets += 1;
        {
          lost_bytes += unacked.sent_size as u64;
          space.bytes_in_flight =
            space.bytes_in_flight.saturating_sub(unacked.sent_size);
          self.bytes_in_flight =
            self.bytes_in_flight.saturating_sub(unacked.sent_size);

          if unacked.ack_eliciting {
            space.ack_eliciting_in_flight =
              space.ack_eliciting_in_flight.saturating_sub(1);
            self.ack_eliciting_in_flight =
              self.ack_eliciting_in_flight.saturating_sub(1);
          }
        }
        // Loss of a QUIC packet that is carried in a PMTU probe is not
        // a reliable indication of congestion and SHOULD NOT trigger a
        // congestion control reaction
        if unacked.pmtu_probe {
          self.congestion.on_discarded(unacked.sent_size as u64);
        } else {
          self.congestion.record_lost_packet(space.id, unacked);
          congestion_bytes += unacked.sent_size as u64;
          latest_lost_packet = Some(index);
        }
        #[cfg(feature = "qlog")]
        if let Some(qlog) = qlog.as_mut() {
          self.qlog_recovery_packet_lost(qlog, unacked);
        }
        trace!(
          "now={:?} {} {} ON_LOST {:?} inflight={} cwnd={}",
          now,
          self.trace_id,
          self.congestion.name(),
          unacked,
          self.bytes_in_flight,
          self.congestion.congestion_window()
        );
      } else if let Some(deadline) = unacked.time_sent.checked_add(loss_delay) {
        space.loss_time = Some(
          space
            .loss_time
            .map_or(deadline, |current| current.min(deadline)),
        );
      }
    }

    // Notify congestion controller of the lost event
    if let Some(index) = latest_lost_packet {
      let lost_packet = &space.sent[index];
      self.stats.loss_event_count =
        self.stats.loss_event_count.saturating_add(1);
      self.congestion.on_congestion_event(
        now,
        lost_packet,
        self.check_persistent_congestion(space, lost_packet),
        congestion_bytes,
        self.bytes_in_flight as u64,
      );
      trace!(
        "now={:?} {} {} ON_CONGESTION_EVENT lost_size={} inflight={} cwnd={}",
        now,
        self.trace_id,
        self.congestion.name(),
        lost_bytes,
        self.bytes_in_flight,
        self.congestion.congestion_window()
      );
    }

    self.stat_lost_event(lost_packets, lost_bytes);
    (lost_packets, lost_bytes)
  }

  // Remove acked or lost packet from the packet sent queue in batch.
  //
  // Removing packets from the middle would require copying to compact the vec.
  // So it only remove a contiguous range of packets from the start of the vec.
  fn drain_sent_packets(
    &mut self,
    space: &mut PacketNumSpace,
    now: Instant,
    rtt: Duration,
  ) {
    let mut lowest_non_expired_pkt_index = space.sent.len();
    for (i, pkt) in space.sent.iter().enumerate() {
      // find the first element that is neither acked nor lost.
      if pkt.time_acked.is_none() && pkt.time_lost.is_none() {
        lowest_non_expired_pkt_index = i;
        break;
      }
      if let Some(time_lost) = pkt.time_lost
        && now.saturating_duration_since(time_lost) < rtt
      {
        lowest_non_expired_pkt_index = i;
        break;
      }
    }
    for packet in space.sent.drain(..lowest_non_expired_pkt_index) {
      if packet.time_acked.is_some()
        || packet.time_lost.is_none()
        || self.first_rtt.is_none_or(|first| packet.time_sent < first)
      {
        space.loss_start = None;
      } else if packet.ack_eliciting && !packet.pmtu_probe {
        space.loss_start.get_or_insert(packet.time_sent);
      }
    }
  }

  // Set timer for loss detection.
  //
  // See RFC 9002 A.8. Setting the Loss Detection Timer
  fn set_loss_detection_timer(
    &mut self,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    now: Instant,
  ) {
    // Loss timer.
    let (earliest_loss_time, _) =
      self.get_loss_time_and_space(space_id, spaces);
    if earliest_loss_time.is_some() {
      // Time threshold loss detection.
      self.loss_detection_timer = earliest_loss_time;
      return;
    }

    // TODO: The server's timer is not set if nothing can be sent.

    if self.ack_eliciting_in_flight == 0
      && handshake_status.peer_verified_address
    {
      // There is nothing to detect lost, so no timer is set.
      // However, the client needs to arm the timer if the
      // server might be blocked by the anti-amplification limit.
      self.loss_detection_timer = None;
      return;
    }

    // PTO timer.
    let (timeout, _) =
      self.get_pto_time_and_space(space_id, spaces, handshake_status, now);
    self.loss_detection_timer = timeout;
  }

  /// Return expiration time of loss timer
  pub(super) fn loss_detection_timer(&self) -> Option<Instant> {
    self.loss_detection_timer
  }

  /// Handles timeout event.
  ///
  /// When the loss detection timer expires, the timer's mode determines the
  /// action to be performed.
  /// See RFC 9002 Section A.10. On Timeout
  pub(super) fn on_loss_detection_timeout(
    &mut self,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    #[cfg(feature = "qlog")] qlog: Option<&mut qlog::QlogWriter>,
    now: Instant,
  ) -> (u64, u64) {
    let (earliest_loss_time, sid) =
      self.get_loss_time_and_space(space_id, spaces);
    let space = match spaces.get_mut(sid) {
      Some(space) => space,
      None => return (0, 0),
    };

    // Loss timer mode
    if earliest_loss_time.is_some() {
      // Time threshold loss detection.
      let (lost_packets, lost_bytes) = self.detect_lost_packets(
        space,
        #[cfg(feature = "qlog")]
        qlog,
        now,
      );
      self.stat_cwnd_updated();
      self.stat_cwnd_limited();
      self.drain_sent_packets(space, now, self.rtt.smoothed_rtt());
      self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
      return (lost_packets, lost_bytes);
    }

    // PTO timer mode
    let sid = if self.ack_eliciting_in_flight > 0 {
      // Send new data if available, else retransmit old data. If neither
      // is available, send a single PING frame.
      let (_, e) =
        self.get_pto_time_and_space(space_id, spaces, handshake_status, now);
      e
    } else {
      // Client sends an anti-deadlock packet: Initial is padded to earn
      // more anti-amplification credit, a Handshake packet proves address
      // ownership.
      if handshake_status.derived_handshake_keys {
        Handshake
      } else {
        Initial
      }
    };
    let space = match spaces.get_mut(sid) {
      Some(space) => space,
      None => return (0, 0),
    };
    self.pto_count += 1;
    self.stats.pto_count = self.stats.pto_count.saturating_add(1);

    space.loss_probes = match sid {
      Initial | Handshake => 1,
      _ => cmp::min(self.pto_count, MAX_PTO_PROBES_COUNT),
    };

    // An endpoint SHOULD include new data in packets that are sent on PTO
    // expiration. Previously sent data MAY be sent if no new data can be
    // sent. However, we only try to retransmit the oldest unacked data.
    let unacked_iter = space
      .sent
      .iter_mut()
      .filter(|p| p.has_data && p.time_acked.is_none() && p.time_lost.is_none())
      .take(space.loss_probes);

    for unacked in unacked_iter {
      // A PTO timer expiration event does not indicate packet loss and
      // MUST NOT cause prior unacknowledged packets to be marked as lost.
      space.lost.extend_from_slice(&unacked.frames);
    }

    self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
    (0, 0)
  }

  /// Return the min loss time and the corresponding space
  fn get_loss_time_and_space(
    &mut self,
    space_id: SpaceId,
    spaces: &PacketNumSpaceMap,
  ) -> (Option<Instant>, SpaceId) {
    let candidates = if space_id != Initial && space_id != Handshake {
      [Initial, Handshake, space_id]
    } else {
      [Initial, Handshake, Data]
    };

    let mut sid = Initial;
    let mut time = None;
    for s in candidates {
      let space = match spaces.get(s) {
        Some(space) => space,
        None => continue,
      };
      let new_time = space.loss_time;
      if time.is_none() || (new_time.is_some() && new_time < time) {
        time = new_time;
        sid = s;
      }
    }

    (time, sid)
  }

  /// Calculate the probe timeout.
  fn calculate_pto(&self) -> Duration {
    let backoff_factor = self
      .pto_count
      .saturating_sub(self.pto_linear_factor as usize);

    cmp::min(
      self
        .rtt
        .pto_base()
        .saturating_mul(2_u32.saturating_pow(backoff_factor.min(32) as u32)),
      self.max_pto,
    )
  }

  /// Calculate the probe timeout include `max_ack_delay`.
  fn pto_with_ack_delay(&self, duration: Duration) -> Duration {
    let backoff_factor = self
      .pto_count
      .saturating_sub(self.pto_linear_factor as usize);

    cmp::min(
      duration.saturating_add(
        self
          .max_ack_delay
          .saturating_mul(2_u32.saturating_pow(backoff_factor.min(32) as u32)),
      ),
      self.max_pto,
    )
  }

  /// Return the min pto time and the corresponding space
  pub(super) fn current_probe_timeout(&self, is_confirmed: bool) -> Duration {
    let timeout = self.calculate_pto();
    if is_confirmed {
      self.pto_with_ack_delay(timeout)
    } else {
      timeout
    }
  }

  fn get_pto_time_and_space(
    &self,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    now: Instant,
  ) -> (Option<Instant>, SpaceId) {
    let mut duration = self.calculate_pto();

    // Arm PTO from now when there are no ack-eliciting packets inflight.
    if self.ack_eliciting_in_flight == 0 {
      if handshake_status.derived_handshake_keys {
        return (now.checked_add(duration), SpaceId::Handshake);
      } else {
        return (now.checked_add(duration), SpaceId::Initial);
      }
    }

    let candidates = if space_id != Initial && space_id != Handshake {
      [Initial, Handshake, space_id]
    } else {
      [Initial, Handshake, Data]
    };

    let mut pto_timeout = None;
    let mut pto_space = Initial;

    for sid in candidates {
      let space = match spaces.get_mut(sid) {
        Some(space) => space,
        None => continue,
      };
      if space.ack_eliciting_in_flight == 0 {
        continue;
      }

      if matches!(sid, Data | SpaceId::DataExt(_)) {
        // An endpoint MUST NOT set its PTO timer for the Application
        // Data packet number space until the handshake is confirmed.
        if !handshake_status.is_confirmed {
          continue;
        }
        // Include max_ack_delay and backoff for Application Data.
        duration = self.pto_with_ack_delay(duration);
      }

      let Some(new_time) = space
        .time_of_last_sent_ack_eliciting_pkt
        .and_then(|sent| sent.checked_add(duration))
      else {
        continue;
      };
      if pto_timeout.is_none_or(|timeout| new_time < timeout) {
        pto_timeout = Some(new_time);
        pto_space = sid;
      }
    }
    if pto_timeout.is_none() && !handshake_status.peer_verified_address {
      let probe = if handshake_status.derived_handshake_keys {
        Handshake
      } else {
        Initial
      };
      return (now.checked_add(self.calculate_pto()), probe);
    }
    (pto_timeout, pto_space)
  }

  pub(super) fn on_zero_rtt_rejected(
    &mut self,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    now: Instant,
  ) {
    let space = match spaces.get_mut(space_id) {
      Some(space) => space,
      None => return,
    };

    for unacked in space.sent.iter_mut().filter(|sent| {
      sent.pkt_type == crate::packet::PacketType::ZeroRTT
        && sent.time_acked.is_none()
        && sent.time_lost.is_none()
    }) {
      space.lost.append(&mut unacked.frames);
      unacked.time_lost = Some(now);

      if !unacked.in_flight {
        continue;
      }

      space.bytes_in_flight =
        space.bytes_in_flight.saturating_sub(unacked.sent_size);
      self.bytes_in_flight =
        self.bytes_in_flight.saturating_sub(unacked.sent_size);
      self.congestion.on_discarded(unacked.sent_size as u64);

      if unacked.ack_eliciting {
        space.ack_eliciting_in_flight =
          space.ack_eliciting_in_flight.saturating_sub(1);
        self.ack_eliciting_in_flight =
          self.ack_eliciting_in_flight.saturating_sub(1);
      }
    }

    space
      .sent
      .retain(|packet| packet.pkt_type != crate::packet::PacketType::ZeroRTT);
    space.loss_start = None;
    self.stat_cwnd_limited_at(now);
    self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
  }

  /// Handles event of dropping Initial or Handshake keys
  ///
  /// When Initial or Handshake keys are discarded, packets from the space
  /// are discarded and loss detection state is updated.
  /// See RFC 9002 Section A.11. Upon Dropping Initial or Handshake keys
  pub(super) fn on_pkt_num_space_discarded(
    &mut self,
    space_id: SpaceId,
    spaces: &mut PacketNumSpaceMap,
    handshake_status: HandshakeStatus,
    now: Instant,
  ) {
    let space = match spaces.get_mut(space_id) {
      Some(space) => space,
      None => return,
    };

    // Removing discarded packets from bytes in flight
    self.remove_from_bytes_in_flight(space);
    self.stat_cwnd_limited_at(now);

    // Clear packet queue
    space.sent.clear();
    space.loss_start = None;
    space.lost.clear();
    space.acked.clear();

    // Reset loss detection timer
    space.time_of_last_sent_ack_eliciting_pkt = None;
    space.loss_time = None;
    space.loss_probes = 0;
    space.ack_timer = None;
    space.need_send_ack = false;
    self.pto_count = 0;
    space.bytes_in_flight = 0;
    space.ack_eliciting_in_flight = 0;
    self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
  }

  /// Removing Discarded Packets from Bytes in Flight
  ///
  /// When Initial or Handshake keys are discarded, packets sent in that
  /// space no longer count toward bytes in flight.
  fn remove_from_bytes_in_flight(&mut self, space: &PacketNumSpace) {
    for pkt in &space.sent {
      if !pkt.in_flight || pkt.time_acked.is_some() || pkt.time_lost.is_some() {
        continue;
      }

      self.congestion.on_discarded(pkt.sent_size as u64);
      self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.sent_size);
      if pkt.ack_eliciting {
        self.ack_eliciting_in_flight =
          self.ack_eliciting_in_flight.saturating_sub(1);
      }
    }
  }

  /// Update maximum datagram size
  ///
  /// If `is_upper` is true, `max_datagram_size` is the upper limit of maximum datagram size.
  /// If `is_upper` is false, `max_datagram_size` is the new maximum datagram size.
  pub(super) fn update_max_datagram_size(
    &mut self,
    mut max_datagram_size: usize,
    is_upper: bool,
  ) {
    if is_upper {
      max_datagram_size = cmp::min(self.max_datagram_size, max_datagram_size);
    }

    // TODO: notify CC and pacer
    if max_datagram_size > 0 && self.max_datagram_size != max_datagram_size {
      self
        .congestion
        .update_datagram_size(max_datagram_size as u64);
      self.max_datagram_size = max_datagram_size;
      self.stat_cwnd_updated();
    }
  }

  pub(crate) fn remaining_window(&self) -> usize {
    let available = self
      .congestion
      .congestion_window()
      .saturating_sub(self.bytes_in_flight as u64);
    usize::try_from(available).unwrap_or(usize::MAX)
  }

  pub(crate) fn check_window_available(&self, additional: usize) -> bool {
    self.remaining_window().saturating_sub(additional) >= self.max_datagram_size
  }

  /// Check whether this path can still send packets.
  pub(crate) fn check_can_send(&mut self) -> bool {
    // Check congestion controller
    if !self.check_window_available(0) {
      if self.last_cwnd_limited_time.is_none() {
        self.stat_cwnd_limited();
      }
      trace!(
        "{} sending is limited by congestion controller, inflight {}, window {}",
        self.trace_id,
        self.bytes_in_flight,
        self.congestion.congestion_window()
      );
      return false;
    }

    // Check pacer
    if self.pacer.check_enabled() && !self.check_pacing_allowed() {
      trace!(
        "{} sending is limited by pacer, pacing timer {:?}",
        self.trace_id,
        self
          .pacer_timer
          .map(|t| t.saturating_duration_since(Instant::now()))
      );
      return false;
    }

    true
  }

  fn check_pacing_allowed(&mut self) -> bool {
    let now = time::Instant::now();
    let cwnd = self.congestion.congestion_window();
    let srtt = self.rtt.smoothed_rtt() as Duration;

    if let Some(pr) = self.congestion.pacing_rate() {
      self.pacer_timer = self.pacer.schedule(
        self.cache_pkt_size.min(self.max_datagram_size) as u64,
        pr,
        srtt,
        cwnd,
        self.max_datagram_size as u64,
        now,
      );
    }

    self.pacer_timer.is_none()
  }

  /// Update statistics for the packet sent event
  pub(crate) fn stat_sent_event(&mut self, sent_pkts: u64, sent_bytes: u64) {
    self.stats.sent_count = self.stats.sent_count.saturating_add(sent_pkts);
    self.stats.sent_bytes = self.stats.sent_bytes.saturating_add(sent_bytes);
    self.stat_cwnd_updated();
  }

  /// Update statistics for the packet recv event
  pub(crate) fn stat_recv_event(&mut self, recv_pkts: u64, recv_bytes: u64) {
    self.stats.recv_count = self.stats.recv_count.saturating_add(recv_pkts);
    self.stats.recv_bytes = self.stats.recv_bytes.saturating_add(recv_bytes);
  }

  /// Update statistics for the packet acked event
  pub(crate) fn stat_acked_event(&mut self, acked_pkts: u64, acked_bytes: u64) {
    self.stats.acked_count = self.stats.acked_count.saturating_add(acked_pkts);
    self.stats.acked_bytes = self.stats.acked_bytes.saturating_add(acked_bytes);
  }

  /// Update statistics for the packet loss event
  pub(crate) fn stat_lost_event(&mut self, lost_pkts: u64, lost_bytes: u64) {
    self.stats.lost_count = self.stats.lost_count.saturating_add(lost_pkts);
    self.stats.lost_bytes = self.stats.lost_bytes.saturating_add(lost_bytes);
  }

  /// Update statistics for the congestion_window
  pub(crate) fn stat_cwnd_updated(&mut self) {
    let cwnd = self.congestion.congestion_window();
    if self.stats.init_cwnd == 0 {
      self.stats.init_cwnd = cwnd;
      self.stats.min_cwnd = cwnd;
      self.stats.max_cwnd = cwnd;
    }
    self.stats.final_cwnd = cwnd;
    if self.stats.max_cwnd < cwnd {
      self.stats.max_cwnd = cwnd;
    }
    if self.stats.min_cwnd > cwnd {
      self.stats.min_cwnd = cwnd;
    }
    let bytes_in_flight = self.bytes_in_flight as u64;
    if self.stats.max_inflight < bytes_in_flight {
      self.stats.max_inflight = bytes_in_flight;
    }
  }

  /// Update statistics for the congestion window limited event
  pub(crate) fn stat_cwnd_limited(&mut self) {
    self.stat_cwnd_limited_at(Instant::now());
  }

  fn stat_cwnd_limited_at(&mut self, now: Instant) {
    let is_cwnd_limited = !self.check_window_available(0);
    if let Some(last_cwnd_limited_time) = self.last_cwnd_limited_time {
      // Update duration timely, in case it stays in cwnd limited all the time.
      let now = now.max(last_cwnd_limited_time);
      let duration = now.duration_since(last_cwnd_limited_time);
      self.limited_duration = self.limited_duration.saturating_add(duration);
      self.stats.cwnd_limited_duration =
        u64::try_from(self.limited_duration.as_micros()).unwrap_or(u64::MAX);
      if is_cwnd_limited {
        self.last_cwnd_limited_time = Some(now);
      } else {
        self.last_cwnd_limited_time = None;
      }
    } else if is_cwnd_limited {
      // A new cwnd limited event
      self.stats.cwnd_limited_count =
        self.stats.cwnd_limited_count.saturating_add(1);
      self.last_cwnd_limited_time = Some(now);
    }
  }

  /// Update with the latest values from recovery.
  pub(crate) fn stat_lazy_update(&mut self) {
    if self.last_cwnd_limited_time.is_some() {
      self.stat_cwnd_limited();
    }
    self.stats.min_rtt = self.rtt.min_rtt().as_micros() as u64;
    self.stats.max_rtt = self.rtt.max_rtt().as_micros() as u64;
    self.stats.srtt = self.rtt.smoothed_rtt().as_micros() as u64;
    self.stats.rttvar = self.rtt.rttvar().as_micros() as u64;
    self.stats.in_slow_start = self.congestion.check_in_slow_start();
    self.stats.pacing_rate = self.congestion.pacing_rate().unwrap_or_default();
    self.stats.min_pacing_rate =
      self.congestion.min_pacing_rate().unwrap_or_default();
  }

  /// Write a qlog RecoveryMetricsUpdated event if any recovery metric is updated.
  #[cfg(feature = "qlog")]
  pub(crate) fn qlog_recovery_metrics_updated(
    &mut self,
    qlog: &mut qlog::QlogWriter,
    is_initial: bool,
  ) {
    if !qlog.check_ready() {
      return;
    }
    let mut updated = false;

    let mut min_rtt = None;
    if is_initial || self.last_metrics.min_rtt != self.rtt.min_rtt() {
      self.last_metrics.min_rtt = self.rtt.min_rtt();
      min_rtt = Some(self.last_metrics.min_rtt.as_secs_f32() * 1000.0);
      updated = true;
    }

    let mut smoothed_rtt = None;
    if is_initial || self.last_metrics.smoothed_rtt != self.rtt.smoothed_rtt() {
      self.last_metrics.smoothed_rtt = self.rtt.smoothed_rtt();
      smoothed_rtt =
        Some(self.last_metrics.smoothed_rtt.as_secs_f32() * 1000.0);
      updated = true;
    }

    let mut latest_rtt = None;
    if is_initial || self.last_metrics.latest_rtt != self.rtt.latest_rtt() {
      self.last_metrics.latest_rtt = self.rtt.latest_rtt();
      latest_rtt = Some(self.last_metrics.latest_rtt.as_secs_f32() * 1000.0);
      updated = true;
    }

    let mut rtt_variance = None;
    if is_initial || self.last_metrics.rttvar != self.rtt.rttvar() {
      self.last_metrics.rttvar = self.rtt.rttvar();
      rtt_variance = Some(self.last_metrics.rttvar.as_secs_f32() * 1000.0);
      updated = true;
    }

    let mut congestion_window = None;
    if is_initial
      || self.last_metrics.cwnd != self.congestion.congestion_window()
    {
      self.last_metrics.cwnd = self.congestion.congestion_window();
      congestion_window = Some(self.last_metrics.cwnd);
      updated = true;
    }

    let mut bytes_in_flight = None;
    if is_initial
      || self.last_metrics.bytes_in_flight != self.bytes_in_flight as u64
    {
      self.last_metrics.bytes_in_flight = self.bytes_in_flight as u64;
      bytes_in_flight = Some(self.last_metrics.bytes_in_flight);
      updated = true;
    }

    let mut pacing_rate = None;
    if is_initial
      || self.last_metrics.pacing_rate != self.congestion.pacing_rate()
    {
      self.last_metrics.pacing_rate = self.congestion.pacing_rate();
      pacing_rate = self.last_metrics.pacing_rate.map(|v| v.saturating_mul(8)); // bps
      updated = true;
    }

    let pto_count = (is_initial
      || self.last_metrics.pto_count != self.pto_count)
      .then(|| {
        self.last_metrics.pto_count = self.pto_count;
        u16::try_from(self.pto_count).unwrap_or(u16::MAX)
      });
    if !updated && pto_count.is_none() {
      return;
    }

    let ev_data = EventData::RecoveryMetricsUpdated {
      min_rtt,
      smoothed_rtt,
      latest_rtt,
      rtt_variance,
      pto_count,
      congestion_window,
      bytes_in_flight,
      ssthresh: None,
      packets_in_flight: None,
      pacing_rate,
    };
    qlog.record(Instant::now(), ev_data);
  }

  /// Write a qlog RecoveryPacketLost event.
  #[cfg(feature = "qlog")]
  pub(crate) fn qlog_recovery_packet_lost(
    &mut self,
    qlog: &mut qlog::QlogWriter,
    pkt: &SentPacket,
  ) {
    if !qlog.check_ready() {
      return;
    }
    let ev_data = EventData::RecoveryPacketLost {
      header: Some(qlog::events::PacketHeader {
        packet_type: pkt.pkt_type.to_qlog(),
        packet_number: pkt.pkt_num,
        ..qlog::events::PacketHeader::default()
      }),
      frames: None,
      is_mtu_probe_packet: None,
      trigger: None,
    };
    qlog.record(Instant::now(), ev_data);
  }
}

/// Metrics used for emitting qlog RecoveryMetricsUpdated event.
#[cfg(feature = "qlog")]
#[derive(Default)]
struct RecoveryMetrics {
  pto_count: usize,
  /// The minimum RTT observed on the path, ignoring ack delay
  min_rtt: Duration,

  /// The smoothed RTT of the path is an exponentially weighted moving average
  /// of an endpoint's RTT samples
  smoothed_rtt: Duration,

  /// The most recent RTT sample.
  latest_rtt: Duration,

  /// The RTT variance estimates the variation in the RTT samples using a
  /// mean variation
  rttvar: Duration,

  /// Congestion window in bytes.
  cwnd: u64,

  /// Total number of bytes in fight.
  bytes_in_flight: u64,

  /// Pacing rate in Bps
  pacing_rate: Option<u64>,
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::congestion_control::CongestionControlAlgorithm;
  use crate::ranges::RangeSet;
  use std::collections::VecDeque;
  use std::ops::Range;
  use std::time::Duration;
  use std::time::Instant;

  fn new_test_sent_packet(
    pkt_num: u64,
    sent_size: usize,
    now: Instant,
  ) -> SentPacket {
    SentPacket {
      pkt_num,
      frames: vec![],
      time_sent: now,
      time_acked: None,
      time_lost: None,
      sent_size,
      ack_eliciting: true,
      in_flight: true,
      has_data: true,
      rate_sample_state: Default::default(),
      ..SentPacket::default()
    }
  }

  fn new_test_recovery_config() -> RecoveryConfig {
    RecoveryConfig {
      max_datagram_size: 1200,
      max_ack_delay: Duration::from_millis(100),
      congestion_control_algorithm: CongestionControlAlgorithm::Bbr,
      min_congestion_window: 2_u64,
      initial_congestion_window: 10_u64,
      initial_rtt: crate::INITIAL_RTT,
      pto_linear_factor: crate::DEFAULT_PTO_LINEAR_FACTOR,
      max_pto: crate::MAX_PTO,
      ..RecoveryConfig::default()
    }
  }

  #[test]
  fn blocked_paths_stop_counting_at_packet_discard() {
    for (identifier, packet_type) in [
      (SpaceId::Data, crate::packet::PacketType::ZeroRTT),
      (SpaceId::Handshake, crate::packet::PacketType::Handshake),
    ] {
      let mut recovery = Recovery::new(&new_test_recovery_config());
      let mut spaces = PacketNumSpaceMap::new();
      let status = HandshakeStatus {
        derived_handshake_keys: true,
        peer_verified_address: true,
        is_confirmed: false,
      };
      let now = Instant::now();
      let mut packet =
        new_test_sent_packet(0, recovery.remaining_window(), now);
      packet.pkt_type = packet_type;
      recovery.on_packet_sent(packet, identifier, &mut spaces, status, now);
      assert!(!recovery.check_can_send());
      assert!(!recovery.check_can_send());
      assert_eq!(recovery.stats.cwnd_limited_count, 1);
      let end =
        recovery.last_cwnd_limited_time.unwrap() + Duration::from_millis(2);
      if identifier == SpaceId::Data {
        recovery.on_zero_rtt_rejected(identifier, &mut spaces, status, end);
      } else {
        recovery.on_pkt_num_space_discarded(
          identifier,
          &mut spaces,
          status,
          end,
        );
      }
      assert!(recovery.last_cwnd_limited_time.is_none());
      recovery.stat_cwnd_limited_at(end + Duration::from_secs(1));
      assert_eq!(recovery.stats.cwnd_limited_duration, 2000);
    }
  }

  #[test]
  fn cwnd_limited_duration_accumulates_microseconds() {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let now = Instant::now();
    recovery.bytes_in_flight = recovery.congestion.congestion_window() as usize;
    recovery.stat_cwnd_limited_at(now);
    recovery.stat_cwnd_limited_at(now + Duration::from_nanos(500_500));
    assert_eq!(recovery.stats.cwnd_limited_duration, 500);

    recovery.bytes_in_flight = 0;
    recovery.stat_cwnd_limited_at(now + Duration::from_micros(1001));
    assert_eq!(recovery.stats.cwnd_limited_duration, 1001);
    assert_eq!(recovery.stats.cwnd_limited_count, 1);
  }

  #[test]
  fn initial_window_uses_the_starting_datagram_size() {
    for algorithm in [
      CongestionControlAlgorithm::Bbr,
      CongestionControlAlgorithm::Bbr3,
      CongestionControlAlgorithm::Cubic,
      CongestionControlAlgorithm::Copa,
      CongestionControlAlgorithm::Dummy,
    ] {
      let mut config = new_test_recovery_config();
      config.max_datagram_size = 9000;
      config.congestion_control_algorithm = algorithm;
      let recovery = Recovery::new(&config);
      assert_eq!(config.max_datagram_size, 9000);
      assert_eq!(
        recovery.max_datagram_size,
        crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE
      );
      assert_eq!(recovery.cache_pkt_size, recovery.max_datagram_size);
      assert_eq!(
        recovery.congestion.congestion_window(),
        config.initial_congestion_window * recovery.max_datagram_size as u64
      );
    }
  }

  #[test]
  fn initial_pacing_tracks_the_minimum_window() {
    for algorithm in [
      CongestionControlAlgorithm::Bbr,
      CongestionControlAlgorithm::Bbr3,
    ] {
      let mut config = new_test_recovery_config();
      config.congestion_control_algorithm = algorithm;
      config.min_congestion_window = 10;
      let expected = Recovery::new(&config).congestion.pacing_rate();
      config.initial_congestion_window = 1;
      assert_eq!(Recovery::new(&config).congestion.pacing_rate(), expected);
    }
  }

  #[test]
  fn flight_sequence_continues_across_packet_number_spaces() {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let mut spaces = PacketNumSpaceMap::new();
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: true,
    };
    let now = Instant::now();
    for (space, number, expected) in [
      (SpaceId::Initial, 1, 1),
      (SpaceId::Handshake, 0, 2),
      (SpaceId::Data, 0, 3),
    ] {
      recovery.on_packet_sent(
        new_test_sent_packet(number, 1200, now),
        space,
        &mut spaces,
        status,
        now,
      );
      let packet = spaces.get(space).unwrap().sent.back().unwrap();
      assert_eq!(packet.pkt_num, number);
      assert_eq!(packet.rate_sample_state.send_sequence, expected);
    }
  }

  #[test]
  fn ack_only_tail_provides_one_sample_to_the_flight() -> Result<()> {
    let mut config = new_test_recovery_config();
    config.congestion_control_algorithm = CongestionControlAlgorithm::Copa;
    config.initial_congestion_window = 40;
    let mut recovery = Recovery::new(&config);
    let initial_window = recovery.congestion.congestion_window();
    let mut spaces = PacketNumSpaceMap::new();
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: true,
    };
    let now = Instant::now();
    for number in 0..3 {
      let mut packet = new_test_sent_packet(number, 1200, now);
      if number == 2 {
        packet.in_flight = false;
        packet.ack_eliciting = false;
        packet.has_data = false;
      }
      recovery.on_packet_sent(
        packet,
        SpaceId::Data,
        &mut spaces,
        status,
        now + Duration::from_millis(number),
      );
    }

    let mut ranges = RangeSet::default();
    ranges.insert(0..3);
    recovery.on_ack_received(
      (&ranges, 0),
      SpaceId::Data,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now + Duration::from_millis(22),
    )?;
    assert_eq!(recovery.rtt.latest_rtt(), Duration::from_millis(20));
    assert_eq!(
      recovery.congestion.congestion_window(),
      initial_window + 2400
    );
    Ok(())
  }

  #[test]
  fn invalid_and_late_acknowledgements() -> Result<()> {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let mut spaces = PacketNumSpaceMap::new();
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: true,
    };
    let now = Instant::now();
    let id = SpaceId::Data;
    use crate::frame::Frame;
    let controls = vec![
      Frame::MaxStreamData {
        stream_id: 0,
        max: 4096,
      },
      Frame::MaxData { max: 8192 },
      Frame::MaxStreams {
        bidi: true,
        max: 10,
      },
      Frame::ResetStream {
        stream_id: 4,
        error_code: 0,
        final_size: 128,
      },
    ];
    for number in [1, 3, 4, 5] {
      let mut packet = new_test_sent_packet(number, 1000, now);
      if number == 1 {
        packet.frames.clone_from(&controls);
      }
      recovery.on_packet_sent(packet, id, &mut spaces, status, now);
    }
    let mut acknowledge = |range| {
      recovery.on_ack_received(
        (&generate_ack(std::iter::once(range).collect()), 0),
        id,
        &mut spaces,
        status,
        #[cfg(feature = "qlog")]
        None,
        now + Duration::from_millis(20),
      )
    };
    assert_eq!(acknowledge(1..4), Err(Error::ProtocolViolation));
    assert_eq!(acknowledge(6..7), Err(Error::ProtocolViolation));
    assert_eq!(acknowledge(5..6)?, (1, 1000));
    acknowledge(1..2)?;
    let space = spaces.get(id).unwrap();
    assert_eq!(space.lost, controls);
    assert_eq!(space.acked, controls);
    let late = &space.sent[0];
    assert_eq!(late.pkt_num, 1);
    assert!(late.time_lost.is_some() && late.time_acked.is_some());
    assert_eq!(recovery.bytes_in_flight, 2000);
    assert_eq!(recovery.ack_eliciting_in_flight, 2);
    assert_eq!(recovery.stats.acked_count, 1);
    assert_eq!(recovery.stats.lost_count, 1);
    Ok(())
  }

  #[test]
  fn lower_ack_uses_its_own_largest_packet() -> Result<()> {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let mut spaces = PacketNumSpaceMap::new();
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: true,
    };
    let now = Instant::now();
    let id = SpaceId::Data;
    for number in 0..3 {
      recovery.on_packet_sent(
        new_test_sent_packet(number, 1200, now),
        id,
        &mut spaces,
        status,
        now,
      );
    }
    for (number, millis) in [(2, 20), (1, 21)] {
      let mut ranges = RangeSet::default();
      ranges.add_elem(number);
      recovery.on_ack_received(
        (&ranges, 0),
        id,
        &mut spaces,
        status,
        #[cfg(feature = "qlog")]
        None,
        now + Duration::from_millis(millis),
      )?;
      assert_eq!(recovery.rtt.latest_rtt(), Duration::from_millis(millis));
    }
    Ok(())
  }
  #[test]
  fn loss_on_timeout() -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let space_id = SpaceId::Handshake;
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();

    // Fake sending of packet 0
    let sent_pkt0 = new_test_sent_packet(0, 1000, now);
    recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 1);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 1000);
    assert_eq!(recovery.bytes_in_flight, 1000);

    // Fake sending of packet 1
    let sent_pkt1 = new_test_sent_packet(1, 1001, now);
    recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 2);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 2001);
    assert_eq!(recovery.bytes_in_flight, 2001);

    // Fake sending of packet 2
    let sent_pkt2 = new_test_sent_packet(2, 1002, now);
    recovery.on_packet_sent(sent_pkt2, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 3);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 3003);
    assert_eq!(spaces.get(space_id).unwrap().ack_eliciting_in_flight, 3);
    assert_eq!(recovery.bytes_in_flight, 3003);
    assert_eq!(recovery.ack_eliciting_in_flight, 3);

    // Advance ticks and fake receiving of ack
    now += Duration::from_millis(100);
    let mut acked = RangeSet::default();
    acked.insert(0..1);
    acked.insert(2..3);
    recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 2);
    assert_eq!(spaces.get(space_id).unwrap().ack_eliciting_in_flight, 1);
    assert_eq!(recovery.ack_eliciting_in_flight, 1);

    // Advance ticks until loss timeout
    now = recovery.loss_detection_timer().unwrap();
    let (lost_pkts, lost_bytes) = recovery.on_loss_detection_timeout(
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    );
    assert_eq!(lost_pkts, 1);
    assert_eq!(lost_bytes, 1001);
    assert_eq!(spaces.get(space_id).unwrap().ack_eliciting_in_flight, 0);
    assert_eq!(recovery.ack_eliciting_in_flight, 0);

    Ok(())
  }

  #[test]
  fn loss_on_reordering() -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let space_id = SpaceId::Handshake;
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();

    // Fake sending of packet 0
    let sent_pkt0 = new_test_sent_packet(0, 1000, now);
    recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 1);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 1000);
    assert_eq!(recovery.bytes_in_flight, 1000);

    // Fake sending of packet 1
    let sent_pkt1 = new_test_sent_packet(1, 1001, now);
    recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 2);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 2001);
    assert_eq!(recovery.bytes_in_flight, 2001);

    // Fake sending of packet 2
    let sent_pkt2 = new_test_sent_packet(2, 1002, now);
    recovery.on_packet_sent(sent_pkt2, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 3);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 3003);
    assert_eq!(recovery.bytes_in_flight, 3003);

    // Fake sending of packet 3
    let sent_pkt2 = new_test_sent_packet(3, 1003, now);
    recovery.on_packet_sent(sent_pkt2, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 4);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 4006);
    assert_eq!(recovery.bytes_in_flight, 4006);

    // Advance ticks and fake receiving of ack
    now += Duration::from_millis(100);
    let mut acked = RangeSet::default();
    acked.insert(1..4);

    // Detect packet loss base on reordering threshold
    let (lost_pkts, lost_bytes) = recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 4);
    assert_eq!(lost_pkts, 1);
    assert_eq!(lost_bytes, 1000);

    // Advance ticks and fake receiving of duplicated ack
    now += recovery.rtt.smoothed_rtt();
    let (lost_pkts, lost_bytes) = recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(lost_pkts, 0);
    assert_eq!(lost_bytes, 0);
    assert_eq!(recovery.pto_count, 0);

    recovery.drain_sent_packets(
      spaces.get_mut(space_id).unwrap(),
      now,
      recovery.rtt.smoothed_rtt(),
    );
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 0);

    Ok(())
  }

  #[test]
  fn early_packets_do_not_suppress_address_validation_probes() {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let mut spaces = PacketNumSpaceMap::new();
    let now = Instant::now();
    let mut status = HandshakeStatus {
      derived_handshake_keys: false,
      peer_verified_address: false,
      is_confirmed: false,
    };
    recovery.on_packet_sent(
      new_test_sent_packet(0, 1200, now),
      Data,
      &mut spaces,
      status,
      now,
    );
    for expected in [Initial, Handshake] {
      status.derived_handshake_keys = expected == Handshake;
      let (deadline, space) =
        recovery.get_pto_time_and_space(Data, &mut spaces, status, now);
      assert!(deadline.is_some_and(|time| time > now));
      assert_eq!(space, expected);
    }
    status.peer_verified_address = true;
    assert!(
      recovery
        .get_pto_time_and_space(Data, &mut spaces, status, now)
        .0
        .is_none()
    );
  }

  #[test]
  fn pto() -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let space_id = SpaceId::Handshake;
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();

    // Fake sending of packet 0
    let sent_pkt0 = new_test_sent_packet(0, 1000, now);
    recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 1);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 1000);
    assert_eq!(recovery.bytes_in_flight, 1000);

    // Fake sending of packet 1
    let sent_pkt1 = new_test_sent_packet(1, 1001, now);
    recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 2);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 2001);
    assert_eq!(recovery.bytes_in_flight, 2001);

    // Advance ticks and fake receiving of ack
    now += Duration::from_millis(100);
    let mut acked = RangeSet::default();
    acked.insert(0..1);
    let (lost_pkts, lost_bytes) = recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 1);
    assert_eq!(lost_pkts, 0);
    assert_eq!(lost_bytes, 0);
    assert!(recovery.loss_detection_timer().is_some());

    // Advance ticks until pto timeout
    now = recovery.loss_detection_timer().unwrap();
    let (lost_pkts, lost_bytes) = recovery.on_loss_detection_timeout(
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    );
    assert_eq!(recovery.pto_count, 1);
    recovery.on_pkt_num_space_discarded(
      SpaceId::Handshake,
      &mut spaces,
      status,
      now,
    );
    recovery.stat_lazy_update();
    assert_eq!(recovery.pto_count, 0);
    assert_eq!(recovery.stats.pto_count, 1);
    assert_eq!(lost_pkts, 0);
    assert_eq!(lost_bytes, 0);

    Ok(())
  }

  #[test]
  fn probes_do_not_contribute_to_congestion_loss() {
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: true,
    };
    for algorithm in [
      CongestionControlAlgorithm::Bbr,
      CongestionControlAlgorithm::Bbr3,
      CongestionControlAlgorithm::Cubic,
      CongestionControlAlgorithm::Copa,
      CongestionControlAlgorithm::Dummy,
    ] {
      for data_count in 0..=2 {
        let mut config = new_test_recovery_config();
        config.congestion_control_algorithm = algorithm;
        let mut recovery = Recovery::new(&config);
        let mut spaces = PacketNumSpaceMap::new();
        let now = Instant::now();
        let id = SpaceId::Data;
        let mut probe = new_test_sent_packet(0, 1300, now);
        probe.pmtu_probe = true;
        recovery.on_packet_sent(probe, id, &mut spaces, status, now);
        for number in 1..=data_count {
          recovery.on_packet_sent(
            new_test_sent_packet(number, 1000, now),
            id,
            &mut spaces,
            status,
            now,
          );
        }
        let space = spaces.get_mut(id).unwrap();
        space.largest_acked_pkt = 5;
        recovery.detect_lost_packets(
          space,
          #[cfg(feature = "qlog")]
          None,
          now,
        );
        let stats = recovery.congestion.stats();
        assert_eq!(stats.bytes_in_flight, 0);
        assert_eq!(stats.bytes_lost_in_total, data_count * 1000);
        assert_eq!(stats.bytes_sent_in_total, 1300 + data_count * 1000);
        assert_eq!(recovery.stats.loss_event_count, u64::from(data_count > 0));
      }
    }
  }
  #[test]
  fn persistent_congestion_needs_a_continuous_loss_interval() {
    let mut recovery = Recovery::new(&new_test_recovery_config());
    let mut space = PacketNumSpace::new(SpaceId::Data);
    let now = Instant::now();
    for number in 0..3 {
      let mut packet = new_test_sent_packet(
        number,
        1000,
        now + Duration::from_secs(3 * number),
      );
      packet.time_lost = Some(now + Duration::from_secs(7));
      space.sent.push_back(packet);
    }
    let latest = space.sent[2].clone();
    assert!(!recovery.check_persistent_congestion(&space, &latest));
    recovery.first_rtt = Some(now);
    assert!(recovery.check_persistent_congestion(&space, &latest));
    space.sent[1].time_acked = Some(now + Duration::from_secs(4));
    assert!(!recovery.check_persistent_congestion(&space, &latest));
  }
  #[test]
  fn rejecting_early_data_releases_only_its_flight_bytes() {
    for algorithm in [
      CongestionControlAlgorithm::Bbr,
      CongestionControlAlgorithm::Bbr3,
      CongestionControlAlgorithm::Cubic,
      CongestionControlAlgorithm::Copa,
      CongestionControlAlgorithm::Dummy,
    ] {
      let mut config = new_test_recovery_config();
      config.congestion_control_algorithm = algorithm;
      let mut recovery = Recovery::new(&config);
      let mut spaces = PacketNumSpaceMap::new();
      let now = Instant::now();
      let status = HandshakeStatus {
        derived_handshake_keys: true,
        peer_verified_address: true,
        is_confirmed: false,
      };
      let id = SpaceId::Data;
      let mut early = new_test_sent_packet(0, 900, now);
      early.pkt_type = crate::packet::PacketType::ZeroRTT;
      recovery.on_packet_sent(early, id, &mut spaces, status, now);
      let mut regular = new_test_sent_packet(1, 1100, now);
      regular.pkt_type = crate::packet::PacketType::OneRTT;
      recovery.on_packet_sent(regular, id, &mut spaces, status, now);
      assert_eq!(recovery.congestion.stats().bytes_in_flight, 2000);

      for _ in 0..2 {
        recovery.on_zero_rtt_rejected(id, &mut spaces, status, now);
        assert_eq!(recovery.bytes_in_flight, 1100);
        assert_eq!(recovery.congestion.stats().bytes_in_flight, 1100);
        assert_eq!(recovery.congestion.stats().bytes_lost_in_total, 0);
      }
    }
  }

  #[test]
  fn discard_pkt_num_space() -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let space_id = SpaceId::Handshake;
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();

    // Fake sending of packet 0 on Handshake space
    let sent_pkt0 = new_test_sent_packet(0, 1000, now);
    recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 1);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 1000);
    assert_eq!(recovery.bytes_in_flight, 1000);

    // Fake sending of packet 1 on Handshake space
    let sent_pkt1 = new_test_sent_packet(1, 1001, now);
    recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 2);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 2001);
    assert_eq!(recovery.bytes_in_flight, 2001);

    // Fake sending of packet 2 on Handshake space
    let sent_pkt2 = new_test_sent_packet(2, 1002, now);
    recovery.on_packet_sent(sent_pkt2, space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 3);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 3003);
    assert_eq!(recovery.bytes_in_flight, 3003);

    // Fake sending of packet 0 on Data space
    let sent_pkt3 = new_test_sent_packet(0, 1003, now);
    recovery.on_packet_sent(sent_pkt3, SpaceId::Data, &mut spaces, status, now);
    assert_eq!(spaces.get(SpaceId::Data).unwrap().sent.len(), 1);
    assert_eq!(spaces.get(SpaceId::Data).unwrap().bytes_in_flight, 1003);
    assert_eq!(recovery.bytes_in_flight, 4006);

    // Advance ticks and fake receiving of ack on Handshake space
    now += Duration::from_millis(100);
    let mut acked = RangeSet::default();
    acked.insert(0..2);
    recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(spaces.get(SpaceId::Handshake).unwrap().sent.len(), 1);
    assert_eq!(
      spaces.get(SpaceId::Handshake).unwrap().bytes_in_flight,
      1002
    );
    assert_eq!(recovery.bytes_in_flight, 2005);

    // Discard Handshake space
    recovery.on_pkt_num_space_discarded(space_id, &mut spaces, status, now);
    assert_eq!(spaces.get(space_id).unwrap().sent.len(), 0);
    assert_eq!(spaces.get(space_id).unwrap().bytes_in_flight, 0);
    assert_eq!(spaces.get(space_id).unwrap().ack_eliciting_in_flight, 0);
    assert_eq!(recovery.bytes_in_flight, 1003);
    assert_eq!(recovery.ack_eliciting_in_flight, 1);

    Ok(())
  }

  fn check_acked_packets(
    sent: &VecDeque<SentPacket>,
    acked_ranges: Vec<Range<u64>>,
  ) -> bool {
    sent.iter().all(|packet| {
      packet.time_acked.is_some()
        == acked_ranges
          .iter()
          .any(|range| range.contains(&packet.pkt_num))
    })
  }
  fn generate_ack(ranges: Vec<Range<u64>>) -> RangeSet {
    let mut acked = RangeSet::default();
    for range in ranges {
      acked.insert(range);
    }
    acked
  }

  #[test]
  fn check_and_record_acknowledgements() -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();

    // Fake sending of packets on Data space.
    for pkt_num in 100..1000_u64 {
      let sent_pkt = new_test_sent_packet(pkt_num, 1000, now);
      recovery.on_packet_sent(
        sent_pkt,
        SpaceId::Data,
        &mut spaces,
        status,
        now,
      );
    }
    now += Duration::from_millis(100);

    // Packets with a higher number got acked in interleaved mode.
    // Fake receiving ACK.
    let ack =
      generate_ack(vec![500..550, 600..650, 700..750, 800..850, 900..950]);

    _ = recovery.check_and_record_acknowledgements(
      &ack,
      spaces.get_mut(SpaceId::Data).unwrap(),
      None,
      now,
    );
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      vec![500..550, 600..650, 700..750, 800..850, 900..950],
    ));
    // Fake receiving next ACK.
    let ack = generate_ack(vec![550..600, 650..700, 750..800, 850..900]);
    _ = recovery.check_and_record_acknowledgements(
      &ack,
      spaces.get_mut(SpaceId::Data).unwrap(),
      None,
      now,
    );
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      std::iter::once(500..950).collect(),
    ));
    // Fake receiving duplicated ACK.
    recovery.on_ack_received(
      (&ack, 0),
      SpaceId::Data,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      std::iter::once(500..950).collect(),
    ));

    // Got ACKs with no intersection.
    let ack = generate_ack(vec![0..100, 1000..1100]);
    _ = recovery.check_and_record_acknowledgements(
      &ack,
      spaces.get_mut(SpaceId::Data).unwrap(),
      None,
      now,
    );
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      std::iter::once(500..950).collect(),
    ));

    // Got ACKs with partial overlapping.
    let ack = generate_ack(vec![50..150, 950..1050]);
    _ = recovery.check_and_record_acknowledgements(
      &ack,
      spaces.get_mut(SpaceId::Data).unwrap(),
      None,
      now,
    );
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      vec![100..150, 500..1000],
    ));

    // Packets with a lower number got acked.
    let ack = generate_ack(vec![100..200, 300..400]);
    _ = recovery.check_and_record_acknowledgements(
      &ack,
      spaces.get_mut(SpaceId::Data).unwrap(),
      None,
      now,
    );
    assert!(check_acked_packets(
      &spaces.get(SpaceId::Data).unwrap().sent,
      vec![100..200, 300..400, 500..1000],
    ));

    Ok(())
  }

  #[test]
  fn handshake_acknowledgement_releases_flight_bytes_and_grows_the_window()
  -> Result<()> {
    let conf = new_test_recovery_config();
    let mut recovery = Recovery::new(&conf);
    let mut spaces = PacketNumSpaceMap::new();
    let space_id = SpaceId::Handshake;
    let status = HandshakeStatus {
      derived_handshake_keys: true,
      peer_verified_address: true,
      is_confirmed: false,
    };
    let mut now = Instant::now();
    let cwnd_before_ack = recovery.congestion.congestion_window();

    // Fake sending of packet 0
    let sent_pkt0 = new_test_sent_packet(0, 1000, now);
    recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);

    // Fake sending of packet 1
    let sent_pkt1 = new_test_sent_packet(1, 2000, now);
    recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);
    assert_eq!(recovery.congestion.stats().bytes_in_flight, 3000);

    // Advance ticks and fake receiving of ack
    now += Duration::from_millis(100);
    let mut acked = RangeSet::default();
    acked.insert(0..2);

    // Detect packet loss base on reordering threshold
    let (_lost_pkts, _lost_bytes) = recovery.on_ack_received(
      (&acked, 0),
      SpaceId::Handshake,
      &mut spaces,
      status,
      #[cfg(feature = "qlog")]
      None,
      now,
    )?;
    assert_eq!(recovery.congestion.stats().bytes_in_flight, 0);
    assert_eq!(
      recovery.congestion.congestion_window(),
      cwnd_before_ack + 3000
    );

    Ok(())
  }

  fn calculate_pto_with_count(count: usize) -> (Duration, Duration) {
    let mut conf = new_test_recovery_config();
    conf.pto_linear_factor = 2;
    conf.max_pto = MAXIMUM_PROBE_TIMEOUT;
    let mut recovery = Recovery::new(&conf);
    recovery.pto_count = count;

    let duration = recovery.calculate_pto();
    (duration, recovery.pto_with_ack_delay(duration))
  }

  #[test]
  fn calculate_pto() -> Result<()> {
    assert_eq!(
      calculate_pto_with_count(0),
      (
        Duration::from_millis(999),  // 999 * 2 ^ ( 2 - 2)
        Duration::from_millis(1099) // (999 + 100) * 2 ^ 0, max_ack_delay is 100ms.
      )
    );

    assert_eq!(
      calculate_pto_with_count(2),
      (
        Duration::from_millis(999),  // 999 * 2 ^ 0
        Duration::from_millis(1099)  // (999 + 100) * 2 ^ 0
      )
    );

    assert_eq!(
      calculate_pto_with_count(3),
      (
        Duration::from_millis(1998), // 999 * 2 ^ ( 2 - 2)
        Duration::from_millis(2198)  // (999 + 100) * 2 ^ ( 3 - 2)
      )
    );

    // PTO reach the upper limit.
    assert_eq!(
      calculate_pto_with_count(100),
      (MAXIMUM_PROBE_TIMEOUT, MAXIMUM_PROBE_TIMEOUT)
    );

    Ok(())
  }
}
