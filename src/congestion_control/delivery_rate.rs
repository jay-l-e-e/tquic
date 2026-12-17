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

//! A generic algorithm for a transport protocol sender to estimate the current
//! delivery rate of its data on the fly.
//!
//! See
//! <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02>.

use std::time::Duration;
use std::time::Instant;

use crate::connection::space::SentPacket;

pub(super) fn bytes_per_second(bytes: u64, period: Duration) -> u64 {
  let rate = (u128::from(bytes) * 1_000_000_000)
    .checked_div(period.as_nanos())
    .unwrap_or(0);
  u64::try_from(rate).unwrap_or(u64::MAX)
}

/// Rate sample output.
///
/// See
/// <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.1.3>.
#[derive(Debug, Default)]
struct RateSample {
  /// rs.delivery_rate: The delivery rate sample (in most cases rs.delivered / rs.interval).
  delivery_rate: u64,

  /// rs.is_app_limited: The P.is_app_limited from the most recent packet delivered;
  /// indicates whether the rate sample is application-limited.
  is_app_limited: bool,

  /// rs.interval: The length of the sampling interval.
  interval: Duration,

  /// rs.delivered: The amount of data marked as delivered over the sampling interval.
  delivered: u64,

  /// rs.prior_delivered: The P.delivered count from the most recent packet delivered.
  prior_delivered: u64,

  /// rs.prior_time: The P.delivered_time from the most recent packet delivered.
  prior_time: Option<Instant>,

  /// rs.send_elapsed: Send time interval calculated from the most recent packet delivered.
  send_elapsed: Duration,

  /// rs.ack_elapsed: ACK time interval calculated from the most recent packet delivered.
  ack_elapsed: Duration,

  /// sample rtt.
  rtt: Duration,
}

/// Delivery rate estimator.
///
/// <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.1.1>.
#[derive(Debug)]
pub struct DeliveryRateEstimator {
  /// C.delivered: The total amount of data (measured in octets or in packets) delivered
  /// so far over the lifetime of the transport connection. This does not include pure ACK packets.
  delivered: u64,

  /// C.delivered_time: The wall clock time when C.delivered was last updated.
  delivered_time: Instant,

  /// C.first_sent_time: If packets are in flight, then this holds the send time of the packet that
  /// was most recently marked as delivered. Else, if the connection was recently idle, then this
  /// holds the send time of most recently sent packet.
  first_sent_time: Instant,

  /// C.app_limited: The index of the last transmitted packet marked as application-limited,
  /// or 0 if the connection is not currently application-limited.
  last_application_limited_packet: Option<u64>,

  /// Record largest acked packet number to determine if app-limited state exits.
  largest_acked_pkt_num: u64,

  /// The last sent packet number.
  /// If application-limited occurs, it will be the end of last_app_limited_pkt_num.
  last_sent_pkt_num: u64,

  /// Rate sample.
  rate_sample: RateSample,
}

impl DeliveryRateEstimator {
  /// Upon each packet transmission.
  /// See <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.2>.
  pub fn on_packet_sent(
    &mut self,
    packet: &mut SentPacket,
    bytes_in_flight: u64,
    bytes_lost: u64,
  ) {
    // no packets in flight yet?
    if bytes_in_flight == 0 {
      self.first_sent_time = packet.time_sent;
      self.delivered_time = packet.time_sent;
    }

    packet.rate_sample_state.first_sent_time = Some(self.first_sent_time);
    packet.rate_sample_state.delivered_time = Some(self.delivered_time);
    packet.rate_sample_state.delivered = self.delivered;
    if packet.rate_sample_state.is_app_limited {
      self.last_application_limited_packet =
        Some(packet.rate_sample_state.send_sequence);
    } else {
      packet.rate_sample_state.is_app_limited = self.check_app_limited();
    }
    packet.rate_sample_state.tx_in_flight =
      bytes_in_flight.saturating_add(packet.sent_size as u64);
    packet.rate_sample_state.lost = bytes_lost;

    self.last_sent_pkt_num = packet.rate_sample_state.send_sequence;
  }

  /// Update rate sampler (rs) when a packet is SACKed or ACKed.
  /// See <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.3>.
  pub fn update_rate_sample(&mut self, packet: &mut SentPacket) {
    if packet.rate_sample_state.delivered_time.is_none()
      || packet.time_acked.is_none()
    {
      // Packet already SACKed or packet not acked
      return;
    }

    self.delivered = self.delivered.saturating_add(packet.sent_size as u64);
    // note: Update rate sample after P.time_acked got update. The default Instant::now() is
    // not accurate for estimating ack_elapsed.
    self.delivered_time = packet.time_acked.unwrap_or_else(Instant::now);

    // Update info using the newest packet:
    if self.rate_sample.prior_time.is_none()
      || (packet.rate_sample_state.delivered, packet.time_sent)
        > (self.rate_sample.prior_delivered, self.first_sent_time)
    {
      self.rate_sample.prior_delivered = packet.rate_sample_state.delivered;
      self.rate_sample.prior_time = packet.rate_sample_state.delivered_time;
      self.rate_sample.is_app_limited = packet.rate_sample_state.is_app_limited;

      self.first_sent_time = packet.time_sent;

      // Use each ACK to update delivery rate.
      self.rate_sample.send_elapsed =
        packet.time_sent.saturating_duration_since(
          packet
            .rate_sample_state
            .first_sent_time
            .unwrap_or(packet.time_sent),
        );
      self.rate_sample.ack_elapsed =
        self.delivered_time.saturating_duration_since(
          packet
            .rate_sample_state
            .delivered_time
            .unwrap_or(packet.time_sent),
        );
      self.rate_sample.rtt = self
        .delivered_time
        .saturating_duration_since(packet.time_sent);
    }

    self.rate_sample.delivered = self
      .delivered
      .saturating_sub(self.rate_sample.prior_delivered);

    // Mark the packet as delivered once it's SACKed to
    // avoid being used again when it's cumulatively acked.
    packet.rate_sample_state.delivered_time = None;

    self.largest_acked_pkt_num = self
      .largest_acked_pkt_num
      .max(packet.rate_sample_state.send_sequence);
  }

  /// Upon receiving ACK, fill in delivery rate sample rs.
  /// See <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.3>.
  pub fn generate_rate_sample(&mut self) {
    // For each newly SACKed or ACKed packet P,
    //     `UpdateRateSample(P, rs)`
    // It's done before generate_rate_sample is called.

    // Clear app-limited field if bubble is ACKed and gone.
    if self
      .last_application_limited_packet
      .is_some_and(|last| self.largest_acked_pkt_num > last)
    {
      self.set_app_limited(false);
    }

    // Nothing delivered on this ACK.
    if self.rate_sample.prior_time.take().is_none() {
      return;
    }

    // Use the longer of the send_elapsed and ack_elapsed.
    self.rate_sample.interval = self
      .rate_sample
      .send_elapsed
      .max(self.rate_sample.ack_elapsed);

    self.rate_sample.delivered = self
      .delivered
      .saturating_sub(self.rate_sample.prior_delivered);

    if self.rate_sample.interval.is_zero() {
      self.rate_sample.delivery_rate = 0;
      return;
    }

    self.rate_sample.delivery_rate =
      bytes_per_second(self.rate_sample.delivered, self.rate_sample.interval);
  }

  /// Set app limited status and record the latest packet num as end of app limited mode.
  pub fn set_app_limited(&mut self, is_app_limited: bool) {
    self.last_application_limited_packet =
      is_app_limited.then_some(self.last_sent_pkt_num);
  }

  /// Check if application limited.
  /// See <https://datatracker.ietf.org/doc/html/draft-cheng-iccrg-delivery-rate-estimation-02#section-3.4>.
  pub fn check_app_limited(&self) -> bool {
    self.last_application_limited_packet.is_some()
  }

  /// C.delivered.
  pub fn delivered(&self) -> u64 {
    self.delivered
  }

  /// rs.delivered.
  pub fn sample_delivered(&self) -> u64 {
    self.rate_sample.delivered
  }

  /// rs.prior_delivered.
  pub fn sample_prior_delivered(&self) -> u64 {
    self.rate_sample.prior_delivered
  }

  /// Delivery rate.
  pub fn delivery_rate(&self) -> u64 {
    self.rate_sample.delivery_rate
  }

  /// Get rate sample rtt.
  pub fn sample_rtt(&self) -> Duration {
    self.rate_sample.rtt
  }

  /// Check whether the current rate sample is application limited.
  pub fn check_sample_app_limited(&self) -> bool {
    self.rate_sample.is_app_limited
  }
}

impl Default for DeliveryRateEstimator {
  fn default() -> Self {
    let now = Instant::now();
    Self {
      delivered: 0,
      delivered_time: now,
      first_sent_time: now,
      last_application_limited_packet: None,
      largest_acked_pkt_num: 0,
      last_sent_pkt_num: 0,
      rate_sample: RateSample::default(),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn equal_delivery_counts_use_latest_transmission_in_either_order() {
    for should_reverse in [false, true] {
      let mut estimator = DeliveryRateEstimator::default();
      let now = Instant::now();
      let mut packets = [SentPacket::default(), SentPacket::default()];
      for (index, packet) in packets.iter_mut().enumerate() {
        packet.time_sent = now + Duration::from_millis(index as u64 * 5);
        packet.sent_size = 1200;
        packet.time_acked = Some(now + Duration::from_millis(20));
        estimator.on_packet_sent(packet, index as u64 * 1200, 0);
      }
      if should_reverse {
        packets.reverse();
      }
      for packet in &mut packets {
        estimator.update_rate_sample(packet);
      }
      estimator.generate_rate_sample();
      assert_eq!(estimator.sample_rtt(), Duration::from_millis(15));
      assert_eq!(estimator.sample_delivered(), 2400);
    }
  }
  #[test]
  fn application_limit_distinguishes_zero_from_unset() {
    let mut estimator = DeliveryRateEstimator::default();
    assert!(!estimator.check_app_limited());
    estimator.set_app_limited(true);
    estimator.generate_rate_sample();
    assert_eq!(estimator.last_application_limited_packet, Some(0));
    assert!(estimator.check_app_limited());
    estimator.set_app_limited(false);
    assert!(!estimator.check_app_limited());
  }

  #[test]
  fn application_limit_follows_transmission_order_across_spaces() {
    let mut estimator = DeliveryRateEstimator::default();
    let now = Instant::now();
    for (sequence, number, is_limited) in
      [(1, 10, false), (2, 0, true), (3, 1, false)]
    {
      let mut packet = SentPacket {
        pkt_num: number,
        time_sent: now,
        time_acked: Some(now + Duration::from_millis(10)),
        sent_size: 1200,
        ..SentPacket::default()
      };
      packet.rate_sample_state.send_sequence = sequence;
      packet.rate_sample_state.is_app_limited = is_limited;
      estimator.on_packet_sent(&mut packet, 0, 0);
      assert_eq!(packet.rate_sample_state.is_app_limited, sequence > 1);
      estimator.update_rate_sample(&mut packet);
      estimator.generate_rate_sample();
      assert_eq!(estimator.check_app_limited(), sequence == 2);
    }
  }

  #[test]
  fn delivery_rate_on_packet_sent() {
    let mut rate_estimator = DeliveryRateEstimator::default();
    let mut bytes_in_flight: u64 = 0;
    let bytes_lost: u64 = 0;
    let now = Instant::now();
    let mut pkt_n1 = SentPacket {
      pkt_num: 1,
      frames: Vec::new(),
      time_sent: now,
      time_acked: None,
      time_lost: None,
      ack_eliciting: true,
      in_flight: true,
      has_data: false,
      sent_size: 240,
      rate_sample_state: Default::default(),
      ..SentPacket::default()
    };

    pkt_n1.rate_sample_state.send_sequence = 1;
    rate_estimator.on_packet_sent(&mut pkt_n1, bytes_in_flight, bytes_lost);
    assert_eq!(rate_estimator.first_sent_time, now);
    assert_eq!(rate_estimator.delivered_time, now);
    assert_eq!(rate_estimator.last_sent_pkt_num, pkt_n1.pkt_num);
    assert_eq!(pkt_n1.rate_sample_state.first_sent_time, Some(now));
    assert_eq!(pkt_n1.rate_sample_state.delivered_time, Some(now));
    assert_eq!(pkt_n1.rate_sample_state.tx_in_flight, bytes_in_flight + 240);
    assert_eq!(pkt_n1.rate_sample_state.lost, bytes_lost);

    let mut pkt_n2 = SentPacket {
      pkt_num: 2,
      frames: Vec::new(),
      time_sent: now + Duration::from_millis(10),
      time_acked: None,
      time_lost: None,
      ack_eliciting: true,
      in_flight: true,
      has_data: false,
      sent_size: 240,
      rate_sample_state: Default::default(),
      ..SentPacket::default()
    };

    bytes_in_flight += pkt_n1.sent_size as u64;
    pkt_n2.rate_sample_state.send_sequence = 2;
    rate_estimator.on_packet_sent(&mut pkt_n2, bytes_in_flight, bytes_lost);

    assert_eq!(rate_estimator.first_sent_time, now);
    assert_eq!(rate_estimator.delivered_time, now);
    assert_eq!(rate_estimator.last_sent_pkt_num, pkt_n2.pkt_num);
    assert_eq!(pkt_n2.rate_sample_state.first_sent_time, Some(now));
    assert_eq!(pkt_n2.rate_sample_state.delivered_time, Some(now));
    assert_eq!(pkt_n2.rate_sample_state.tx_in_flight, bytes_in_flight + 240);
    assert_eq!(pkt_n2.rate_sample_state.lost, bytes_lost);
  }

  #[test]
  fn consecutive_acknowledgements_refresh_elapsed_time() {
    let mut estimator = DeliveryRateEstimator::default();
    let now = Instant::now();
    let mut packets = [SentPacket::default(), SentPacket::default()];
    for (index, packet) in packets.iter_mut().enumerate() {
      packet.time_sent = now;
      packet.time_acked =
        Some(now + Duration::from_millis(10 * (index as u64 + 1)));
      packet.sent_size = 100;
      estimator.on_packet_sent(packet, index as u64 * 100, 0);
    }
    for packet in &mut packets {
      estimator.update_rate_sample(packet);
      estimator.generate_rate_sample();
      assert_eq!(estimator.delivery_rate(), 10_000);
    }
  }

  #[test]
  fn submicrosecond_delivery_rate() {
    assert_eq!(bytes_per_second(1, Duration::from_nanos(500)), 2_000_000);
    assert_eq!(
      bytes_per_second(u64::MAX, Duration::from_nanos(1)),
      u64::MAX
    );
    assert_eq!(bytes_per_second(1, Duration::ZERO), 0);
  }

  #[test]
  fn delivery_rate_generate_rate_sample() {
    // In app-limited phase.
    let mut rate_estimator = DeliveryRateEstimator {
      last_application_limited_packet: Some(10),
      largest_acked_pkt_num: 12,
      ..Default::default()
    };

    // No samples, delivery_rate estimation is zero.
    assert!(rate_estimator.check_app_limited());
    rate_estimator.generate_rate_sample();
    assert!(!rate_estimator.check_app_limited());
    assert_eq!(rate_estimator.delivery_rate(), 0);

    // Got some valid samples.
    rate_estimator.rate_sample.send_elapsed = Duration::from_millis(20);
    rate_estimator.rate_sample.ack_elapsed = Duration::from_millis(25);
    rate_estimator.rate_sample.prior_delivered = 1200;
    rate_estimator.rate_sample.prior_time = Some(Instant::now());
    rate_estimator.delivered = 7200;

    rate_estimator.generate_rate_sample();
    assert_eq!(
      rate_estimator.rate_sample.interval,
      Duration::from_millis(25)
    );
    assert_eq!(rate_estimator.delivered(), 7200);
    assert_eq!(rate_estimator.sample_delivered(), 6000);
    assert_eq!(rate_estimator.sample_prior_delivered(), 1200);
    assert_eq!(rate_estimator.delivery_rate(), 6_000_000 / 25);
  }

  #[test]
  fn delivery_rate_update_rate_sample() {
    let mut rate_estimator = DeliveryRateEstimator::default();
    let now = Instant::now();
    let mut pkts_part1: Vec<SentPacket> = Vec::new();
    let mut pkts_part2: Vec<SentPacket> = Vec::new();
    let bytes_lost = 0;
    let mut bytes_in_flight = 0;
    let pkt_size: u64 = 240;
    let n_pkts = 5;

    // Packets for sample 1.
    for n in 0..n_pkts {
      pkts_part1.push(SentPacket {
        pkt_num: n,
        frames: Vec::new(),
        time_sent: now,
        time_acked: Some(now + Duration::from_millis(20)),
        time_lost: None,
        ack_eliciting: true,
        in_flight: true,
        has_data: false,
        sent_size: pkt_size as usize,
        rate_sample_state: Default::default(),
        ..SentPacket::default()
      });
    }

    // Packets for sample 2.
    for n in n_pkts..(2 * n_pkts) {
      pkts_part2.push(SentPacket {
        pkt_num: n,
        frames: Vec::new(),
        time_sent: now + Duration::from_millis(5),
        time_acked: Some(now + Duration::from_millis(30)),
        time_lost: None,
        ack_eliciting: true,
        in_flight: true,
        has_data: false,
        sent_size: pkt_size as usize,
        rate_sample_state: Default::default(),
        ..SentPacket::default()
      });
    }

    for pkt in &mut pkts_part1 {
      pkt.rate_sample_state.send_sequence = pkt.pkt_num + 1;
      rate_estimator.on_packet_sent(pkt, bytes_in_flight, bytes_lost);
      bytes_in_flight += pkt.sent_size as u64;
    }

    // Ack and generate a rate sample.
    for pkt in &mut pkts_part1 {
      rate_estimator.update_rate_sample(pkt);
    }
    rate_estimator.generate_rate_sample();
    assert_eq!(rate_estimator.delivered(), pkt_size * n_pkts);
    assert_eq!(rate_estimator.sample_delivered(), pkt_size * n_pkts);
    assert_eq!(rate_estimator.sample_prior_delivered(), 0);
    assert_eq!(
      rate_estimator.delivery_rate(),
      pkt_size * n_pkts * 1000 / 20
    );

    // Test app-limited.
    rate_estimator.set_app_limited(true);
    assert_eq!(rate_estimator.last_sent_pkt_num, n_pkts);
    rate_estimator.set_app_limited(false);

    // A new sample.
    for pkt in &mut pkts_part2 {
      pkt.rate_sample_state.send_sequence = pkt.pkt_num + 1;
      rate_estimator.on_packet_sent(pkt, bytes_in_flight, bytes_lost);
      bytes_in_flight += pkt.sent_size as u64;
    }

    // Ack and generate a rate sample.
    for pkt in &mut pkts_part2 {
      rate_estimator.update_rate_sample(pkt);
    }
    rate_estimator.generate_rate_sample();
    assert_eq!(rate_estimator.delivered(), pkt_size * n_pkts * 2);
    assert_eq!(rate_estimator.sample_delivered(), pkt_size * n_pkts);
    assert_eq!(rate_estimator.sample_prior_delivered(), pkt_size * n_pkts);

    let ack_elapsed = pkts_part2[0]
      .time_acked
      .unwrap()
      .saturating_duration_since(pkts_part1[0].time_acked.unwrap());
    let send_elapsed = pkts_part2[0]
      .time_sent
      .saturating_duration_since(pkts_part1[0].time_sent);
    let sample_rtt = pkts_part2[0]
      .time_acked
      .unwrap()
      .saturating_duration_since(pkts_part2[0].time_sent);
    assert_eq!(rate_estimator.rate_sample.ack_elapsed, ack_elapsed);
    assert_eq!(rate_estimator.rate_sample.send_elapsed, send_elapsed);
    assert_eq!(rate_estimator.sample_rtt(), sample_rtt);
    assert_eq!(
      rate_estimator.delivery_rate(),
      // interval = ack_time - prior_ack_time
      pkt_size * n_pkts * 1000
        / (ack_elapsed.as_millis().max(send_elapsed.as_millis())) as u64
    );
    assert!(!rate_estimator.check_sample_app_limited());
  }
}
