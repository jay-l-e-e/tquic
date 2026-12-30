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

use std::cmp;
use std::time;
use std::time::Duration;
use std::time::Instant;

use log::*;

use super::HandshakeStatus;
use super::rtt::RttEstimator;
use super::rtt::multiply_rounded;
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

const INITIAL_PACKET_THRESHOLD: u64 = 3;

const INITIAL_TIME_THRESHOLD: f64 = 9.0 / 8.0;

const PROBE_PACKETS_PER_TIMEOUT: usize = 1;

const PACKET_NUMBERS_SKIPPED_PER_PROBE_TIMEOUT: u64 = 1;

const PROBE_TIMEOUT_MULTIPLIER_WITHOUT_RTT_SAMPLES: u32 = 3;

const MINIMUM_HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(10);

const PROBE_TIMEOUT_MEAN_DEVIATION_MULTIPLIER: u32 = 2;

const FIRST_PROBE_TIMEOUT_SMOOTHED_RTT_MULTIPLIER: f64 = 1.5;

const MAX_BURST_BYTES: u64 = 3 * congestion_control::SEGMENT_SIZE;

/// An implementation of the loss detection mechanisms described in
/// RFC 9002 Section 6 and Appendix A.
pub struct Recovery {
    /// The maximum amount of time by which the receiver intends to delay
    /// acknowledgments for packets in the Application Data packet number space.
    /// It is used for PTO calculation.
    pub max_ack_delay: Duration,

    /// The validated maximum size of outgoing UDP payloads in bytes.
    pub max_datagram_size: usize,

    /// The number of times a PTO has been sent without receiving an
    /// acknowledgment. It is used for PTO calculation.
    pto_count: u32,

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
        Recovery {
            max_ack_delay: conf.max_ack_delay,
            max_datagram_size: crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE,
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
            if space_id != SpaceId::Initial && space_id != SpaceId::Handshake {
                self.congestion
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
        }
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
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_ack_received(
        &mut self,
        ranges: &RangeSet,
        ack_delay: u64,
        space_id: SpaceId,
        spaces: &mut PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
        #[cfg(feature = "qlog")] qlog: Option<&mut qlog::QlogWriter>,
        now: Instant,
    ) -> Result<(u64, u64)> {
        let space = spaces.get_mut(space_id).ok_or(Error::InternalError)?;

        // Update the largest packet number acknowledged in the space
        let largest_acked_pkt = ranges.max().unwrap();
        if let Some(send_delta) = Self::measure_send_delta(space, largest_acked_pkt, now) {
            let ack_delay = Duration::from_micros(ack_delay);
            let ack_delay = if handshake_status.confirmed {
                cmp::min(ack_delay, self.max_ack_delay)
            } else {
                ack_delay
            };
            self.rtt.update(ack_delay, send_delta);
            self.pto_count = 0;
        }
        if space.largest_acked_pkt == u64::MAX {
            space.largest_acked_pkt = largest_acked_pkt;
        } else {
            space.largest_acked_pkt = cmp::max(space.largest_acked_pkt, largest_acked_pkt);
        }

        let prior_bytes_in_flight = self.bytes_in_flight as u64;
        if space_id != SpaceId::Initial && space_id != SpaceId::Handshake {
            self.congestion.begin_ack(now, prior_bytes_in_flight);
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
        let mut newly_acked_pkts = Vec::new();
        self.detect_acked_packets(
            ranges,
            space,
            prior_bytes_in_flight,
            &mut newly_acked_pkts,
            now,
        );
        if newly_acked_pkts.is_empty() {
            self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
            return Ok((0, 0));
        }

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
        if space_id != SpaceId::Initial && space_id != SpaceId::Handshake {
            self.congestion.end_ack();
        }

        self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
        Ok((lost_packets, lost_bytes))
    }

    pub(crate) fn check_consecutive_probe_timeout(&self) -> bool {
        self.pto_count > 0
    }

    fn measure_send_delta(
        space: &PacketNumSpace,
        largest_acked_pkt: u64,
        now: Instant,
    ) -> Option<Duration> {
        let index = space
            .sent
            .binary_search_by_key(&largest_acked_pkt, |sent_pkt| sent_pkt.pkt_num)
            .ok()?;
        let sent_pkt = &space.sent[index];
        let is_largest = space
            .get_largest_acked_pkt()
            .is_none_or(|largest| largest_acked_pkt > largest);
        let is_in_flight = sent_pkt.in_flight && sent_pkt.time_lost.is_none();
        (sent_pkt.time_acked.is_none() && (is_largest || is_in_flight))
            .then(|| now.saturating_duration_since(sent_pkt.time_sent))
    }

    /// Return true if the packets in flight came close to filling the congestion
    /// window, which grows only then.
    /// See <https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.cc>
    fn is_cwnd_limited(&self, bytes_in_flight: u64) -> bool {
        let cwnd = self.congestion.congestion_window();
        cwnd.saturating_sub(bytes_in_flight) <= MAX_BURST_BYTES
            || (self.congestion.in_slow_start() && bytes_in_flight > cwnd / 2)
    }

    /// Detect acknowledged packets.
    fn detect_acked_packets(
        &mut self,
        ranges: &RangeSet,
        space: &mut PacketNumSpace,
        prior_bytes_in_flight: u64,
        newly_acked: &mut Vec<u64>,
        now: Instant,
    ) {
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

                if sent_pkt.in_flight && sent_pkt.time_lost.is_none() {
                    space.bytes_in_flight =
                        space.bytes_in_flight.saturating_sub(sent_pkt.sent_size);
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(sent_pkt.sent_size);

                    if sent_pkt.ack_eliciting {
                        space.ack_eliciting_in_flight =
                            space.ack_eliciting_in_flight.saturating_sub(1);
                        self.ack_eliciting_in_flight =
                            self.ack_eliciting_in_flight.saturating_sub(1);
                    }
                }

                // Process each acked packet in congestion controller and update delivery
                // rate sample.
                if space.id != SpaceId::Initial
                    && space.id != SpaceId::Handshake
                    && sent_pkt.time_lost.is_none()
                {
                    let app_limited = !self.is_cwnd_limited(prior_bytes_in_flight);
                    self.congestion.on_ack(
                        sent_pkt,
                        now,
                        app_limited,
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
                newly_acked.push(sent_pkt.pkt_num);

                // Process next sent packet.
                idx += 1;
                if idx == space.sent.len() {
                    break 'ranges_loop;
                }
            }
        }
    }

    /// Check whether in persistent congestion.
    ///
    /// When a sender establishes loss of all packets sent over a long enough duration,
    /// the network is considered to be experiencing persistent congestion.
    /// See https://www.rfc-editor.org/rfc/rfc9002.html#name-persistent-congestion
    fn in_persistent_congestion(&self) -> bool {
        // todo: Check whether in persistent congestion.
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

        let loss_delay =
            cmp::max(self.rtt.latest_rtt(), self.rtt.smoothed_rtt()).mul_f64(self.time_thresh);
        let loss_delay = cmp::max(loss_delay, TIMER_GRANULARITY);
        let lost_send_time = now - loss_delay;

        let unacked_iter = space
            .sent
            .iter_mut()
            .take_while(|p| p.pkt_num <= space.largest_acked_pkt)
            .filter(|p| p.time_acked.is_none() && p.time_lost.is_none());
        for unacked in unacked_iter {
            // A packet is declared lost if it meets all of the following
            // conditions:
            // * The packet is unacknowledged, in flight, and was sent prior to
            //   an acknowledged packet.
            // * The packet was sent kPacketThreshold packets before an
            //   acknowledged packet, or it was sent long enough in the past.
            // See RFC 9002 Section 6.1
            if unacked.time_sent <= lost_send_time
                || unacked.pkt_num + self.pkt_thresh <= space.largest_acked_pkt
            {
                space.lost.append(&mut unacked.frames);
                unacked.time_lost = Some(now);

                lost_packets += 1;
                if unacked.in_flight {
                    lost_bytes += unacked.sent_size as u64;
                    space.bytes_in_flight = space.bytes_in_flight.saturating_sub(unacked.sent_size);
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(unacked.sent_size);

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
                if !unacked.pmtu_probe {
                    latest_lost_packet = Some(unacked.clone());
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
            } else {
                let loss_time = match space.loss_time {
                    None => unacked.time_sent + loss_delay,
                    Some(loss_time) => cmp::min(loss_time, unacked.time_sent + loss_delay),
                };
                space.loss_time = Some(loss_time);
            }
        }

        // Notify congestion controller of the lost event
        if let Some(lost_packet) = latest_lost_packet
            && space.id != SpaceId::Initial
            && space.id != SpaceId::Handshake
        {
            self.congestion.on_congestion_event(
                now,
                &lost_packet,
                self.in_persistent_congestion(),
                lost_bytes,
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
    fn drain_sent_packets(&mut self, space: &mut PacketNumSpace, now: Instant, rtt: Duration) {
        let mut lowest_non_expired_pkt_index = space.sent.len();
        for (i, pkt) in space.sent.iter().enumerate() {
            // find the first element that is neither acked nor lost.
            if pkt.time_acked.is_none() && pkt.time_lost.is_none() {
                lowest_non_expired_pkt_index = i;
                break;
            }
            if let Some(time_lost) = pkt.time_lost
                && time_lost + rtt > now
            {
                lowest_non_expired_pkt_index = i;
                break;
            }
        }
        space.sent.drain(..lowest_non_expired_pkt_index);
    }

    pub(super) fn set_loss_detection_timer(
        &mut self,
        space_id: SpaceId,
        spaces: &PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
        now: Instant,
    ) {
        let deadline = self.find_loss_detection_deadline(space_id, spaces, handshake_status, now);
        let Some((armed, deadline)) = self.loss_detection_timer.zip(deadline) else {
            self.loss_detection_timer = deadline;
            return;
        };
        let is_postponed = !handshake_status.confirmed
            && deadline > armed
            && Self::find_last_sent_for_probe(space_id, spaces, handshake_status).is_none();
        let is_within_granularity =
            cmp::max(deadline, armed) - cmp::min(deadline, armed) < TIMER_GRANULARITY;
        if !is_postponed && !is_within_granularity {
            self.loss_detection_timer = Some(deadline);
        }
    }

    fn find_loss_detection_deadline(
        &self,
        space_id: SpaceId,
        spaces: &PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
        now: Instant,
    ) -> Option<Instant> {
        if handshake_status.holds_undecryptable_packets
            && !handshake_status.confirmed
            && self.stats.pto_count == 0
        {
            return Some(now + TIMER_GRANULARITY);
        }
        if self.ack_eliciting_in_flight == 0 && handshake_status.peer_verified_address {
            return None;
        }
        let (earliest_loss_time, _) = self.get_loss_time_and_space(space_id, spaces);
        if earliest_loss_time.is_some() {
            return earliest_loss_time;
        }
        Some(self.find_probe_timeout_deadline(space_id, spaces, handshake_status, now))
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
        self.loss_detection_timer = None;
        let (earliest_loss_time, sid) = self.get_loss_time_and_space(space_id, spaces);
        if earliest_loss_time.is_none() {
            self.on_probe_timeout(space_id, spaces, handshake_status, now);
            return (0, 0);
        }
        let space = match spaces.get_mut(sid) {
            Some(space) => space,
            None => return (0, 0),
        };

        let (lost_packets, lost_bytes) = self.detect_lost_packets(
            space,
            #[cfg(feature = "qlog")]
            qlog,
            now,
        );
        self.drain_sent_packets(space, now, self.rtt.smoothed_rtt());
        self.set_loss_detection_timer(space_id, spaces, handshake_status, now);
        (lost_packets, lost_bytes)
    }

    fn on_probe_timeout(
        &mut self,
        space_id: SpaceId,
        spaces: &mut PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
        now: Instant,
    ) {
        let last_sent = Self::find_last_sent_for_probe(space_id, spaces, handshake_status);
        let probe_space_id = match last_sent {
            Some((_, sent_space_id)) => sent_space_id,
            None if handshake_status.derived_handshake_keys => Handshake,
            None => Initial,
        };
        let next_pkt_num = spaces.next_pkt_num() + PACKET_NUMBERS_SKIPPED_PER_PROBE_TIMEOUT;
        let Some(space) = spaces.get_mut(probe_space_id) else {
            return;
        };
        self.pto_count = self.pto_count.saturating_add(1);
        self.stats.pto_count = self.stats.pto_count.saturating_add(1);
        space.next_pkt_num = next_pkt_num;
        space.loss_probes = PROBE_PACKETS_PER_TIMEOUT;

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
    }

    fn list_candidate_spaces(space_id: SpaceId) -> [SpaceId; 3] {
        if space_id != Initial && space_id != Handshake {
            [Initial, Handshake, space_id]
        } else {
            [Initial, Handshake, Data]
        }
    }

    /// Return the min loss time and the corresponding space
    fn get_loss_time_and_space(
        &self,
        space_id: SpaceId,
        spaces: &PacketNumSpaceMap,
    ) -> (Option<Instant>, SpaceId) {
        let mut sid = Initial;
        let mut time = None;
        for s in Self::list_candidate_spaces(space_id) {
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

    pub(crate) fn probe_timeout_delay(&self, space_id: SpaceId) -> Duration {
        self.probe_timeout_interval(space_id)
            .saturating_mul(2_u32.saturating_pow(self.pto_count))
    }

    pub(crate) fn probe_timeout_interval(&self, space_id: SpaceId) -> Duration {
        match self.rtt.sampled_smoothed_rtt() {
            None => cmp::max(
                self.rtt
                    .initial_rtt()
                    .saturating_mul(PROBE_TIMEOUT_MULTIPLIER_WITHOUT_RTT_SAMPLES),
                MINIMUM_HANDSHAKE_TIMEOUT,
            ),
            Some(smoothed_rtt) => {
                smoothed_rtt
                    + cmp::max(
                        self.rtt.mean_deviation() * PROBE_TIMEOUT_MEAN_DEVIATION_MULTIPLIER,
                        TIMER_GRANULARITY,
                    )
                    + self.read_probe_timeout_ack_delay(space_id)
            }
        }
    }

    fn read_probe_timeout_ack_delay(&self, space_id: SpaceId) -> Duration {
        match space_id {
            Initial | Handshake => Duration::ZERO,
            _ => self.max_ack_delay,
        }
    }

    fn find_probe_timeout_deadline(
        &self,
        space_id: SpaceId,
        spaces: &PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
        now: Instant,
    ) -> Instant {
        let Some((last_sent_time, sent_space_id)) =
            Self::find_last_sent_for_probe(space_id, spaces, handshake_status)
        else {
            return now + self.probe_timeout_delay(Initial);
        };
        let delay = self.probe_timeout_delay(sent_space_id);
        let first_sent_time = spaces
            .get(sent_space_id)
            .filter(|_| self.pto_count == 0 && !matches!(sent_space_id, Initial | Handshake))
            .and_then(Self::find_first_in_flight_time);
        let deadline = match first_sent_time {
            Some(first_sent_time) => cmp::max(
                first_sent_time + delay,
                last_sent_time
                    + multiply_rounded(
                        self.rtt.smoothed_rtt(),
                        FIRST_PROBE_TIMEOUT_SMOOTHED_RTT_MULTIPLIER,
                    ),
            ),
            None => last_sent_time + delay,
        };
        cmp::max(now, deadline)
    }

    fn find_last_sent_for_probe(
        space_id: SpaceId,
        spaces: &PacketNumSpaceMap,
        handshake_status: HandshakeStatus,
    ) -> Option<(Instant, SpaceId)> {
        Self::list_candidate_spaces(space_id)
            .into_iter()
            .filter(|candidate| {
                handshake_status.confirmed || matches!(candidate, Initial | Handshake)
            })
            .filter_map(|candidate| {
                spaces
                    .get(candidate)
                    .filter(|space| space.ack_eliciting_in_flight > 0)
                    .and_then(|space| space.time_of_last_sent_ack_eliciting_pkt)
                    .map(|sent_time| (sent_time, candidate))
            })
            .min_by_key(|(sent_time, _)| *sent_time)
    }

    fn find_first_in_flight_time(space: &PacketNumSpace) -> Option<Instant> {
        space
            .sent
            .iter()
            .find(|sent_pkt| {
                sent_pkt.in_flight
                    && sent_pkt.ack_eliciting
                    && sent_pkt.time_acked.is_none()
                    && sent_pkt.time_lost.is_none()
            })
            .map(|sent_pkt| sent_pkt.time_sent)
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

            space.bytes_in_flight = space.bytes_in_flight.saturating_sub(unacked.sent_size);
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(unacked.sent_size);

            if unacked.ack_eliciting {
                space.ack_eliciting_in_flight = space.ack_eliciting_in_flight.saturating_sub(1);
                self.ack_eliciting_in_flight = self.ack_eliciting_in_flight.saturating_sub(1);
            }
        }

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

        // Clear packet queue
        space.sent.clear();
        space.lost.clear();
        space.acked.clear();

        // Reset loss detection timer
        space.time_of_last_sent_ack_eliciting_pkt = None;
        space.loss_time = None;
        space.loss_probes = 0;
        space.bytes_in_flight = 0;
        space.ack_eliciting_in_flight = 0;
        self.pto_count = 0;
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

            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.sent_size);
            if pkt.ack_eliciting {
                self.ack_eliciting_in_flight = self.ack_eliciting_in_flight.saturating_sub(1);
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

        self.max_datagram_size = max_datagram_size;
    }

    /// Check whether this path can still send packets.
    pub(crate) fn can_send(&mut self) -> bool {
        // Check congestion controller
        if self.bytes_in_flight >= self.congestion.congestion_window() as usize {
            trace!(
                "{} sending is limited by congestion controller, inflight {}, window {}",
                self.trace_id,
                self.bytes_in_flight,
                self.congestion.congestion_window()
            );
            return false;
        }

        // Check pacer
        if self.pacer.enabled() && !self.can_pacing() {
            trace!(
                "{} sending is limited by pacer, pacing timer {:?}",
                self.trace_id,
                self.pacer_timer
                    .map(|t| t.saturating_duration_since(Instant::now()))
            );
            return false;
        }

        true
    }

    fn can_pacing(&mut self) -> bool {
        let now = time::Instant::now();
        let cwnd = self.congestion.congestion_window();
        let srtt = self.rtt.smoothed_rtt() as Duration;

        if let Some(pr) = self.congestion.pacing_rate() {
            self.pacer_timer = self.pacer.schedule(
                self.cache_pkt_size as u64,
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
        let is_cwnd_limited = self.bytes_in_flight >= self.congestion.congestion_window() as usize;
        let now = Instant::now();
        if let Some(last_cwnd_limited_time) = self.last_cwnd_limited_time {
            // Update duration timely, in case it stays in cwnd limited all the time.
            let duration = now.saturating_duration_since(last_cwnd_limited_time);
            let duration = duration.as_millis() as u64;
            self.stats.cwnd_limited_duration =
                self.stats.cwnd_limited_duration.saturating_add(duration);
            if is_cwnd_limited {
                self.last_cwnd_limited_time = Some(now);
            } else {
                self.last_cwnd_limited_time = None;
            }
        } else if is_cwnd_limited {
            // A new cwnd limited event
            self.stats.cwnd_limited_count = self.stats.cwnd_limited_count.saturating_add(1);
            self.last_cwnd_limited_time = Some(now);
        }
    }

    /// Update with the latest values from recovery.
    pub(crate) fn stat_lazy_update(&mut self) {
        self.stats.min_rtt = self.rtt.min_rtt().as_micros() as u64;
        self.stats.max_rtt = self.rtt.max_rtt().as_micros() as u64;
        self.stats.srtt = self.rtt.smoothed_rtt().as_micros() as u64;
        self.stats.rttvar = self.rtt.mean_deviation().as_micros() as u64;
        self.stats.in_slow_start = self.congestion.in_slow_start();
        self.stats.pacing_rate = self.congestion.pacing_rate().unwrap_or_default();
        self.stats.min_pacing_rate = self.congestion.min_pacing_rate().unwrap_or_default();
    }

    /// Write a qlog RecoveryMetricsUpdated event if any recovery metric is updated.
    #[cfg(feature = "qlog")]
    pub(crate) fn qlog_recovery_metrics_updated(&mut self, qlog: &mut qlog::QlogWriter) {
        let mut updated = false;

        let mut min_rtt = None;
        if self.last_metrics.min_rtt != self.rtt.min_rtt() {
            self.last_metrics.min_rtt = self.rtt.min_rtt();
            min_rtt = Some(self.last_metrics.min_rtt.as_secs_f32() * 1000.0);
            updated = true;
        }

        let mut smoothed_rtt = None;
        if self.last_metrics.smoothed_rtt != self.rtt.smoothed_rtt() {
            self.last_metrics.smoothed_rtt = self.rtt.smoothed_rtt();
            smoothed_rtt = Some(self.last_metrics.smoothed_rtt.as_secs_f32() * 1000.0);
            updated = true;
        }

        let mut latest_rtt = None;
        if self.last_metrics.latest_rtt != self.rtt.latest_rtt() {
            self.last_metrics.latest_rtt = self.rtt.latest_rtt();
            latest_rtt = Some(self.last_metrics.latest_rtt.as_secs_f32() * 1000.0);
            updated = true;
        }

        let mut rtt_variance = None;
        if self.last_metrics.mean_deviation != self.rtt.mean_deviation() {
            self.last_metrics.mean_deviation = self.rtt.mean_deviation();
            rtt_variance = Some(self.last_metrics.mean_deviation.as_secs_f32() * 1000.0);
            updated = true;
        }

        let mut congestion_window = None;
        if self.last_metrics.cwnd != self.congestion.congestion_window() {
            self.last_metrics.cwnd = self.congestion.congestion_window();
            congestion_window = Some(self.last_metrics.cwnd);
            updated = true;
        }

        let mut bytes_in_flight = None;
        if self.last_metrics.bytes_in_flight != self.bytes_in_flight as u64 {
            self.last_metrics.bytes_in_flight = self.bytes_in_flight as u64;
            bytes_in_flight = Some(self.last_metrics.bytes_in_flight);
            updated = true;
        }

        let mut pacing_rate = None;
        if self.last_metrics.pacing_rate != self.congestion.pacing_rate() {
            self.last_metrics.pacing_rate = self.congestion.pacing_rate();
            pacing_rate = self.last_metrics.pacing_rate.map(|v| v * 8); // bps
            updated = true;
        }

        if !updated {
            return;
        }

        let ev_data = EventData::RecoveryMetricsUpdated {
            min_rtt,
            smoothed_rtt,
            latest_rtt,
            rtt_variance,
            pto_count: None,
            congestion_window,
            bytes_in_flight,
            ssthresh: None,
            packets_in_flight: None,
            pacing_rate,
        };
        qlog.add_event_data(Instant::now(), ev_data).ok();
    }

    /// Write a qlog RecoveryPacketLost event.
    #[cfg(feature = "qlog")]
    pub(crate) fn qlog_recovery_packet_lost(
        &mut self,
        qlog: &mut qlog::QlogWriter,
        pkt: &SentPacket,
    ) {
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
        qlog.add_event_data(Instant::now(), ev_data).ok();
    }
}

/// Metrics used for emitting qlog RecoveryMetricsUpdated event.
#[cfg(feature = "qlog")]
#[derive(Default)]
struct RecoveryMetrics {
    /// The minimum RTT observed on the path, ignoring ack delay
    min_rtt: Duration,

    /// The smoothed RTT of the path is an exponentially weighted moving average
    /// of an endpoint's RTT samples
    smoothed_rtt: Duration,

    /// The most recent RTT sample.
    latest_rtt: Duration,

    mean_deviation: Duration,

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

    fn new_test_sent_packet(pkt_num: u64, sent_size: usize, now: Instant) -> SentPacket {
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
            ..RecoveryConfig::default()
        }
    }

    fn build_handshake_status(confirmed: bool) -> HandshakeStatus {
        HandshakeStatus {
            derived_handshake_keys: true,
            peer_verified_address: true,
            confirmed,
            holds_undecryptable_packets: false,
        }
    }

    #[test]
    fn loss_on_timeout() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let space_id = SpaceId::Handshake;
        let status = build_handshake_status(false);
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
            &acked,
            0,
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
        let status = build_handshake_status(false);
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
            &acked,
            0,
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
            &acked,
            0,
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
    fn pto() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let space_id = SpaceId::Handshake;
        let status = build_handshake_status(false);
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
            &acked,
            0,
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
        assert_eq!(lost_pkts, 0);
        assert_eq!(lost_bytes, 0);

        Ok(())
    }

    #[test]
    fn discard_pkt_num_space() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let space_id = SpaceId::Handshake;
        let status = build_handshake_status(false);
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
            &acked,
            0,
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

    #[test]
    fn discarding_a_packet_number_space_resets_the_probe_timeout_count() {
        let mut recovery = Recovery::new(&new_test_recovery_config());
        let mut spaces = PacketNumSpaceMap::new();
        let status = build_handshake_status(false);
        let now = Instant::now();
        recovery.on_packet_sent(
            new_test_sent_packet(0, 1000, now),
            SpaceId::Handshake,
            &mut spaces,
            status,
            now,
        );
        recovery.on_loss_detection_timeout(
            SpaceId::Handshake,
            &mut spaces,
            status,
            #[cfg(feature = "qlog")]
            None,
            now,
        );
        let was_probing = recovery.check_consecutive_probe_timeout();

        recovery.on_pkt_num_space_discarded(SpaceId::Handshake, &mut spaces, status, now);

        assert_eq!(
            (was_probing, recovery.check_consecutive_probe_timeout()),
            (true, false),
            "QuicSentPacketManager::NeuterUnencryptedPackets and NeuterHandshakePackets reset consecutive_pto_count_ when the Initial or Handshake keys are discarded"
        );
    }

    fn check_acked_packets(sent: &VecDeque<SentPacket>, acked_ranges: Vec<Range<u64>>) -> bool {
        let ranges_contain = |pkt_num: u64, ranges: Vec<Range<u64>>| {
            for range in &ranges {
                if range.contains(&pkt_num) {
                    return true;
                }
            }
            false
        };

        for sent_pkt in sent {
            match sent_pkt.pkt_num {
                pkt_num if ranges_contain(pkt_num, acked_ranges.clone()) => {
                    if sent_pkt.time_acked.is_none() {
                        return false;
                    }
                }
                _ => {
                    if sent_pkt.time_acked.is_some() {
                        return false;
                    }
                }
            }
        }

        true
    }

    fn generate_ack(ranges: Vec<Range<u64>>) -> RangeSet {
        let mut acked = RangeSet::default();
        for range in ranges {
            acked.insert(range);
        }
        acked
    }

    #[test]
    fn the_congestion_window_grows_by_a_segment_for_each_packet_only_while_it_is_used() -> Result<()>
    {
        const INITIAL_WINDOW: u64 = 32 * 1460;

        for (packet_count, window) in [
            (18, INITIAL_WINDOW),
            (19, INITIAL_WINDOW + 1460),
            (37, INITIAL_WINDOW + 32 * 1460),
        ] {
            let mut recovery = Recovery::new(&RecoveryConfig {
                max_datagram_size: 1250,
                congestion_control_algorithm: CongestionControlAlgorithm::Cubic,
                initial_congestion_window: 32,
                ..new_test_recovery_config()
            });
            let mut spaces = PacketNumSpaceMap::new();
            let status = build_handshake_status(true);
            let now = Instant::now();
            for pkt_num in 0..packet_count {
                recovery.on_packet_sent(
                    new_test_sent_packet(pkt_num, 1250, now),
                    SpaceId::Data,
                    &mut spaces,
                    status,
                    now,
                );
            }

            recovery.on_ack_received(
                &generate_ack(vec![0..packet_count]),
                0,
                SpaceId::Data,
                &mut spaces,
                status,
                #[cfg(feature = "qlog")]
                None,
                now + Duration::from_millis(50),
            )?;

            assert_eq!(
                recovery.congestion.congestion_window(),
                window,
                "{packet_count} packets in flight"
            );
        }
        Ok(())
    }

    #[test]
    fn detect_acked_packets() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let status = build_handshake_status(false);
        let mut now = Instant::now();

        // Fake sending of packets on Data space.
        for pkt_num in 100..1000_u64 {
            let sent_pkt = new_test_sent_packet(pkt_num, 1000, now);
            recovery.on_packet_sent(sent_pkt, SpaceId::Data, &mut spaces, status, now);
        }
        now += Duration::from_millis(100);

        // Packets with a higher number got acked in interleaved mode.
        // Fake receiving ACK.
        let ack = generate_ack(vec![500..550, 600..650, 700..750, 800..850, 900..950]);
        let mut newly_acked_pkts = Vec::new();
        recovery.detect_acked_packets(
            &ack,
            spaces.get_mut(SpaceId::Data).unwrap(),
            0,
            &mut newly_acked_pkts,
            now,
        );
        assert!(check_acked_packets(
            &spaces.get(SpaceId::Data).unwrap().sent,
            vec![500..550, 600..650, 700..750, 800..850, 900..950],
        ));
        // Fake receiving next ACK.
        let ack = generate_ack(vec![550..600, 650..700, 750..800, 850..900]);
        recovery.detect_acked_packets(
            &ack,
            spaces.get_mut(SpaceId::Data).unwrap(),
            0,
            &mut newly_acked_pkts,
            now,
        );
        assert!(check_acked_packets(
            &spaces.get(SpaceId::Data).unwrap().sent,
            std::iter::once(500..950).collect(),
        ));
        // Fake receiving duplicated ACK.
        recovery.on_ack_received(
            &ack,
            0,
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
        recovery.detect_acked_packets(
            &ack,
            spaces.get_mut(SpaceId::Data).unwrap(),
            0,
            &mut newly_acked_pkts,
            now,
        );
        assert!(check_acked_packets(
            &spaces.get(SpaceId::Data).unwrap().sent,
            std::iter::once(500..950).collect(),
        ));

        // Got ACKs with partial overlapping.
        let ack = generate_ack(vec![50..150, 950..1050]);
        recovery.detect_acked_packets(
            &ack,
            spaces.get_mut(SpaceId::Data).unwrap(),
            0,
            &mut newly_acked_pkts,
            now,
        );
        assert!(check_acked_packets(
            &spaces.get(SpaceId::Data).unwrap().sent,
            vec![100..150, 500..1000],
        ));

        // Packets with a lower number got acked.
        let ack = generate_ack(vec![100..200, 300..400]);
        recovery.detect_acked_packets(
            &ack,
            spaces.get_mut(SpaceId::Data).unwrap(),
            0,
            &mut newly_acked_pkts,
            now,
        );
        assert!(check_acked_packets(
            &spaces.get(SpaceId::Data).unwrap().sent,
            vec![100..200, 300..400, 500..1000],
        ));

        Ok(())
    }

    #[test]
    fn late_ack_of_lost_packet() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let status = build_handshake_status(true);
        let mut now = Instant::now();

        for pkt_num in [1, 3, 4, 5] {
            let sent_pkt = new_test_sent_packet(pkt_num, 1000, now);
            recovery.on_packet_sent(sent_pkt, SpaceId::Data, &mut spaces, status, now);
        }
        now += Duration::from_millis(100);
        let newest_packet = 5..6;
        let lost_packet = 1..2;

        let (lost_pkts, lost_bytes) = recovery.on_ack_received(
            &generate_ack(vec![newest_packet]),
            0,
            SpaceId::Data,
            &mut spaces,
            status,
            #[cfg(feature = "qlog")]
            None,
            now,
        )?;
        assert_eq!((lost_pkts, lost_bytes), (1, 1000));
        assert_eq!(recovery.bytes_in_flight, 2000);
        assert_eq!(recovery.ack_eliciting_in_flight, 2);

        recovery.on_ack_received(
            &generate_ack(vec![lost_packet]),
            0,
            SpaceId::Data,
            &mut spaces,
            status,
            #[cfg(feature = "qlog")]
            None,
            now,
        )?;
        let space = spaces.get(SpaceId::Data).unwrap();
        assert_eq!(space.bytes_in_flight, 2000);
        assert_eq!(space.ack_eliciting_in_flight, 2);
        assert_eq!(recovery.bytes_in_flight, 2000);
        assert_eq!(recovery.ack_eliciting_in_flight, 2);

        Ok(())
    }

    #[test]
    fn check_cwnd_for_non_app_data_ack() -> Result<()> {
        let conf = new_test_recovery_config();
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let space_id = SpaceId::Handshake;
        let status = build_handshake_status(false);
        let mut now = Instant::now();
        let cwnd_before_ack = recovery.congestion.congestion_window();

        // Fake sending of packet 0
        let sent_pkt0 = new_test_sent_packet(0, 1000, now);
        recovery.on_packet_sent(sent_pkt0, space_id, &mut spaces, status, now);

        // Fake sending of packet 1
        let sent_pkt1 = new_test_sent_packet(1, 2000, now);
        recovery.on_packet_sent(sent_pkt1, space_id, &mut spaces, status, now);

        // Advance ticks and fake receiving of ack
        now += Duration::from_millis(100);
        let mut acked = RangeSet::default();
        acked.insert(0..2);

        // Detect packet loss base on reordering threshold
        let (lost_pkts, lost_bytes) = recovery.on_ack_received(
            &acked,
            0,
            SpaceId::Handshake,
            &mut spaces,
            status,
            #[cfg(feature = "qlog")]
            None,
            now,
        )?;
        assert_eq!(cwnd_before_ack, recovery.congestion.congestion_window());

        Ok(())
    }

    const PROBE_TIMEOUT_ROUNDS: usize = 4;

    fn send_test_packet(
        recovery: &mut Recovery,
        spaces: &mut PacketNumSpaceMap,
        space_id: SpaceId,
        status: HandshakeStatus,
        time: Instant,
    ) -> u64 {
        let pkt_num = spaces.next_pkt_num();
        spaces.get_mut(space_id).unwrap().next_pkt_num = pkt_num + 1;
        recovery.on_packet_sent(
            new_test_sent_packet(pkt_num, 1200, time),
            space_id,
            spaces,
            status,
            time,
        );
        pkt_num
    }

    fn acknowledge_test_packets(
        recovery: &mut Recovery,
        spaces: &mut PacketNumSpaceMap,
        pkt_nums: Range<u64>,
        ack_delay: u64,
        status: HandshakeStatus,
        time: Instant,
    ) {
        recovery
            .on_ack_received(
                &generate_ack(vec![pkt_nums]),
                ack_delay,
                SpaceId::Data,
                spaces,
                status,
                #[cfg(feature = "qlog")]
                None,
                time,
            )
            .unwrap();
    }

    fn fire_test_timer(
        recovery: &mut Recovery,
        spaces: &mut PacketNumSpaceMap,
        status: HandshakeStatus,
    ) -> Instant {
        let now = recovery.loss_detection_timer().unwrap();
        recovery.on_loss_detection_timeout(
            SpaceId::Data,
            spaces,
            status,
            #[cfg(feature = "qlog")]
            None,
            now,
        );
        now
    }

    fn follow_initial_probe_timeouts(conf: &RecoveryConfig) -> (Vec<Duration>, Vec<u64>) {
        let mut recovery = Recovery::new(conf);
        let mut spaces = PacketNumSpaceMap::new();
        let status = HandshakeStatus {
            derived_handshake_keys: false,
            peer_verified_address: false,
            confirmed: false,
            holds_undecryptable_packets: false,
        };
        let start = Instant::now();
        let mut now = start;
        let mut deadlines = Vec::new();
        let mut pkt_nums = Vec::new();
        for _ in 0..PROBE_TIMEOUT_ROUNDS {
            pkt_nums.push(send_test_packet(
                &mut recovery,
                &mut spaces,
                SpaceId::Initial,
                status,
                now,
            ));
            now = fire_test_timer(&mut recovery, &mut spaces, status);
            deadlines.push(now - start);
        }
        (deadlines, pkt_nums)
    }

    #[test]
    fn probe_timeouts_without_rtt_samples_double_from_three_default_initial_rtts() {
        assert_eq!(
            follow_initial_probe_timeouts(&new_test_recovery_config()),
            (
                Vec::from([300, 900, 2_100, 4_500].map(Duration::from_millis)),
                vec![1, 3, 5, 7]
            ),
            "QuicSentPacketManager::GetProbeTimeoutDelay without an RTT sample is max(kPtoMultiplierWithoutRttSamples * initial_rtt, kMinHandshakeTimeoutMs) << consecutive_pto_count_ with RttStats::initial_rtt_ at kInitialRttMs, armed from the last in-flight packet, and QuicConnection::OnRetransmissionAlarm skips one packet number on every PTO"
        );
    }

    #[test]
    fn probe_timeouts_without_rtt_samples_start_from_the_bounded_cached_estimate() {
        let schedules = [Duration::from_micros(4_500), Duration::from_millis(48)].map(|estimate| {
            let mut config = crate::Config::new().unwrap();
            config.set_initial_rtt_estimate(estimate);
            follow_initial_probe_timeouts(&config.recovery).0
        });

        assert_eq!(
            schedules,
            [
                Vec::from([30, 90, 210, 450].map(Duration::from_millis)),
                Vec::from([144, 432, 1_008, 2_160].map(Duration::from_millis)),
            ],
            "QuicSessionPool::ConfigureInitialRttEstimate sends the cached smoothed RTT and QuicSentPacketManager::SetInitialRtt bounds it to kMinUntrustedInitialRoundTripTimeUs before it replaces kInitialRttMs in the probe timeout"
        );
    }

    #[test]
    fn probe_timeouts_with_rtt_samples_add_twice_the_mean_deviation_and_the_peer_max_ack_delay() {
        let mut conf = new_test_recovery_config();
        conf.max_ack_delay = Duration::from_millis(25);
        let mut recovery = Recovery::new(&conf);
        let mut spaces = PacketNumSpaceMap::new();
        let status = build_handshake_status(true);
        let start = Instant::now();
        let first_pkt_num =
            send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, start);
        acknowledge_test_packets(
            &mut recovery,
            &mut spaces,
            first_pkt_num..first_pkt_num + 1,
            5_000,
            status,
            start + Duration::from_millis(40),
        );
        let mut deadlines = Vec::new();
        for sent in [50, 140] {
            let now = start + Duration::from_millis(sent);
            send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, now);
            deadlines.push(recovery.loss_detection_timer().unwrap() - start);
        }
        for _ in 0..2 {
            let now = fire_test_timer(&mut recovery, &mut spaces, status);
            send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, now);
            deadlines.push(recovery.loss_detection_timer().unwrap() - start);
        }

        assert_eq!(
            deadlines,
            [155, 200, 410, 830].map(Duration::from_millis),
            "QuicSentPacketManager::GetProbeTimeoutDelay with an RTT sample is (smoothed_rtt + max(kPtoRttvarMultiplier * mean_deviation, kAlarmGranularity) + peer_max_ack_delay for application data) << consecutive_pto_count_, and GetRetransmissionTime holds the first application data PTO at least kFirstPtoSrttMultiplier * SmoothedOrInitialRtt after the last in-flight packet"
        );
    }

    #[test]
    fn only_a_newly_acknowledged_largest_packet_resets_the_probe_timeout_count() {
        let mut recovery = Recovery::new(&new_test_recovery_config());
        let mut spaces = PacketNumSpaceMap::new();
        let status = build_handshake_status(true);
        let start = Instant::now();
        let first_pkt_num =
            send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, start);
        send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, start);
        let largest_pkt_num =
            send_test_packet(&mut recovery, &mut spaces, SpaceId::Data, status, start);
        acknowledge_test_packets(
            &mut recovery,
            &mut spaces,
            largest_pkt_num..largest_pkt_num + 1,
            0,
            status,
            start + Duration::from_millis(50),
        );
        fire_test_timer(&mut recovery, &mut spaces, status);
        let probed_pkt_num = send_test_packet(
            &mut recovery,
            &mut spaces,
            SpaceId::Data,
            status,
            start + Duration::from_millis(60),
        );
        let now = fire_test_timer(&mut recovery, &mut spaces, status);
        let probed = recovery.check_consecutive_probe_timeout();
        acknowledge_test_packets(
            &mut recovery,
            &mut spaces,
            first_pkt_num..largest_pkt_num + 1,
            0,
            status,
            now + Duration::from_millis(10),
        );
        let probed_after_late_ack = recovery.check_consecutive_probe_timeout();
        acknowledge_test_packets(
            &mut recovery,
            &mut spaces,
            probed_pkt_num..probed_pkt_num + 1,
            0,
            status,
            now + Duration::from_millis(20),
        );

        assert_eq!(
            (
                probed,
                probed_after_late_ack,
                recovery.check_consecutive_probe_timeout()
            ),
            (true, true, false),
            "QuicSentPacketManager::PostProcessNewlyAckedPackets resets consecutive_pto_count_ only when MaybeUpdateRTT took a sample from a largest acked packet that was still unacked, not when an ACK newly acknowledges packets declared lost below an already acknowledged largest"
        );
    }

    #[test]
    fn the_ack_delay_is_capped_at_the_peer_max_ack_delay_only_once_the_handshake_is_confirmed() {
        let samples = [false, true].map(|confirmed| {
            let mut conf = new_test_recovery_config();
            conf.max_ack_delay = Duration::from_millis(25);
            let mut recovery = Recovery::new(&conf);
            let mut spaces = PacketNumSpaceMap::new();
            let status = build_handshake_status(confirmed);
            let start = Instant::now();
            for (sent, acknowledged, ack_delay) in [(0, 100, 0), (100, 280, 60_000)] {
                let pkt_num = send_test_packet(
                    &mut recovery,
                    &mut spaces,
                    SpaceId::Data,
                    status,
                    start + Duration::from_millis(sent),
                );
                acknowledge_test_packets(
                    &mut recovery,
                    &mut spaces,
                    pkt_num..pkt_num + 1,
                    ack_delay,
                    status,
                    start + Duration::from_millis(acknowledged),
                );
            }
            recovery.rtt.latest_rtt()
        });

        assert_eq!(
            samples,
            [120, 155].map(Duration::from_millis),
            "QuicSentPacketManager::OnAckFrameStart lowers ack_delay_time to peer_max_ack_delay only once handshake_finished_, and RttStats::UpdateRtt subtracts it while the sample stays at least ack_delay above min_rtt_"
        );
    }

    #[test]
    fn application_data_does_not_arm_or_postpone_the_probe_timeout_before_the_handshake_is_confirmed()
     {
        let mut recovery = Recovery::new(&new_test_recovery_config());
        let mut spaces = PacketNumSpaceMap::new();
        let start = Instant::now();
        let mut deadlines = Vec::new();
        for (sent, confirmed) in [(0, false), (100, false), (250, true)] {
            send_test_packet(
                &mut recovery,
                &mut spaces,
                SpaceId::Data,
                build_handshake_status(confirmed),
                start + Duration::from_millis(sent),
            );
            deadlines.push(recovery.loss_detection_timer().unwrap() - start);
        }

        assert_eq!(
            deadlines,
            [300, 300, 400].map(Duration::from_millis),
            "QuicSentPacketManager::GetEarliestPacketSentTimeForPto skips application data until handshake_finished_, GetRetransmissionTime then arms from now, and QuicConnection::SetRetransmissionAlarm does not postpone that armed PTO on the client"
        );
    }

    #[test]
    fn an_undecryptable_packet_retransmits_the_client_hello_after_the_alarm_granularity_once() {
        let mut recovery = Recovery::new(&new_test_recovery_config());
        let mut spaces = PacketNumSpaceMap::new();
        let status = HandshakeStatus {
            derived_handshake_keys: false,
            peer_verified_address: false,
            confirmed: false,
            holds_undecryptable_packets: true,
        };
        let start = Instant::now();
        send_test_packet(&mut recovery, &mut spaces, SpaceId::Initial, status, start);
        let now = fire_test_timer(&mut recovery, &mut spaces, status);
        send_test_packet(&mut recovery, &mut spaces, SpaceId::Initial, status, now);

        assert_eq!(
            (
                now - start,
                recovery.loss_detection_timer().unwrap() - start
            ),
            (Duration::from_millis(1), Duration::from_millis(601)),
            "QuicConnection::GetRetransmissionDeadline retransmits the ClientHello kAlarmGranularity after a packet it cannot decrypt yet while stats_.pto_count is zero, and that PTO doubles the next probe timeout"
        );
    }
}
