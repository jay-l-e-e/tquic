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

use crate::congestion_control::constants::pacing::*;
use std::time::{Duration, Instant};

use crate::RecoveryConfig;

/// A simple token-bucket pacer
///
/// See RFC 9002 Section 7.7
#[derive(Debug)]
pub struct Pacer {
  /// Enable pacing or not.
  is_enabled: bool,

  /// Bucket capacity (bytes). Bytes that could burst during a pacing granularity
  capacity: u64,

  /// available tokens, bytes
  tokens: u64,
  outstanding_bytes: u64,

  /// last congestion window, bytes
  last_cwnd: u64,
  last_mtu: u64,
  last_rtt: Duration,
  fractional_credit: u128,

  /// last schedule time
  last_sched_time: Instant,

  /// Pacing granularity
  granularity: Duration,
}

impl Pacer {
  /// Generate a pacer (for each path)
  pub fn new(
    is_enabled: bool,
    srtt: Duration,
    cwnd: u64,
    mtu: u64,
    now: Instant,
    granularity: Duration,
  ) -> Self {
    let mut pacer = Pacer {
      is_enabled,
      capacity: 0,
      tokens: 0,
      outstanding_bytes: 0,
      last_cwnd: cwnd,
      last_mtu: mtu,
      last_rtt: srtt,
      fractional_credit: 0,
      last_sched_time: now,
      granularity,
    };
    pacer.update_capacity(cwnd, srtt, mtu);
    pacer.tokens = pacer.capacity;
    pacer
  }

  /// Build a pacer controller.
  pub fn build_pacer_controller(conf: &RecoveryConfig) -> Self {
    Pacer::new(
      conf.enable_pacing,
      conf.initial_rtt,
      conf
        .initial_congestion_window
        .saturating_mul(conf.max_datagram_size as u64),
      conf.max_datagram_size as u64,
      Instant::now(),
      conf.pacing_granularity,
    )
  }

  /// check whether pacing is enabled
  pub fn check_enabled(&self) -> bool {
    self.is_enabled
  }

  /// Consume tokens after a packet is actually sent.
  /// Called after schedule and send operations.
  pub fn on_sent(&mut self, bytes_sent: u64) {
    if self.is_enabled {
      self.outstanding_bytes = self
        .outstanding_bytes
        .saturating_add(bytes_sent.saturating_sub(self.tokens));
      self.tokens = self.tokens.saturating_sub(bytes_sent);
    }
  }

  /// Schedule and return the timestamp for the packet to send
  ///
  /// Return None if packet can be send immediately, or return
  /// scheduled timestamp if packet is supposed to wait.
  pub fn schedule(
    &mut self,
    bytes_to_send: u64,
    pacing_rate: u64,
    srtt: Duration,
    cwnd: u64,
    mtu: u64,
    now: Instant,
  ) -> Option<Instant> {
    if !self.is_enabled || srtt.is_zero() || cwnd == 0 || pacing_rate == 0 {
      return None;
    }

    // Update capacity and tokens if necessary
    if cwnd != self.last_cwnd || srtt != self.last_rtt || mtu != self.last_mtu {
      self.last_mtu = mtu;
      self.last_rtt = srtt;
      self.update_capacity(cwnd, srtt, mtu);
      self.tokens = self.capacity.min(self.tokens);
      self.last_cwnd = cwnd;
    }

    // Tokens are refilled at the rate of pacing_rate
    let elapsed = now.saturating_duration_since(self.last_sched_time);
    let credit = (pacing_rate as u128)
      .saturating_mul(elapsed.as_nanos())
      .saturating_add(self.fractional_credit);
    let refill = u64::try_from(credit / 1_000_000_000).unwrap_or(u64::MAX);
    let repayment = refill.min(self.outstanding_bytes);
    self.outstanding_bytes -= repayment;
    self.tokens = self
      .tokens
      .saturating_add(refill - repayment)
      .min(self.capacity);
    self.fractional_credit = if self.tokens == self.capacity {
      0
    } else {
      credit % 1_000_000_000
    };
    self.last_sched_time = self.last_sched_time.max(now);
    // If tokens are enough, no need to wait and update
    let required = bytes_to_send
      .min(self.capacity)
      .saturating_add(self.outstanding_bytes);
    if required <= self.tokens {
      return None;
    }
    // If tokens are not enough, calculate the time to wait for enough tokens.
    let deficit =
      (required - self.tokens) as u128 * 1_000_000_000 - self.fractional_credit;
    let nanos = deficit.div_ceil(u128::from(pacing_rate));
    let wait = Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX));
    self
      .last_sched_time
      .checked_add(wait)
      .or_else(|| self.last_sched_time.checked_add(Duration::from_secs(1)))
  }

  fn update_capacity(&mut self, cwnd: u64, srtt: Duration, mtu: u64) {
    // Note: the bound operation would limit the average pacing rate to
    //   [MIN_BURST_PACKET_NUM * mtu / srtt, MAX_BURST_PACKET_NUM * mtu / srtt]
    // the minimal pacing rate may be too large in some cases.
    let capacity = u128::from(cwnd).saturating_mul(self.granularity.as_nanos())
      / srtt.as_nanos().max(1_000_000);
    self.capacity = u64::try_from(capacity).unwrap_or(u64::MAX).clamp(
      MIN_BURST_PACKET_NUM.saturating_mul(mtu),
      MAX_BURST_PACKET_NUM.saturating_mul(mtu),
    )
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn idle_credit_is_used_once_and_fractions_survive() {
    let now = Instant::now();
    let idle = now + Duration::from_secs(60);
    let rtt = Duration::from_millis(1);
    let mut pacer = Pacer::new(true, rtt, 20000, 1000, now, PACING_GRANULARITY);
    assert_eq!(pacer.schedule(1000, 1, rtt, 20000, 1000, idle), None);
    pacer.on_sent(pacer.capacity);
    for offset in 0..10 {
      let time = idle + Duration::from_millis(offset * 100);
      assert_eq!(
        pacer.schedule(1, 1, rtt, 20000, 1000, time),
        Some(idle + Duration::from_secs(1))
      );
    }
    assert_eq!(
      pacer.schedule(1, 1, rtt, 20000, 1000, idle + Duration::from_secs(1)),
      None
    );
    pacer.on_sent(1);
    let later = idle + Duration::from_secs(1);
    assert_eq!(
      pacer.schedule(1, u64::MAX, rtt * 2, 20000, 1200, later),
      Some(later + Duration::from_nanos(1))
    );
    assert_eq!(pacer.capacity, 12000);
  }
  #[test]
  fn overspending_delays_the_next_packet() {
    let now = Instant::now();
    let interval = Duration::from_millis(10);
    let mut pacer =
      Pacer::new(true, interval, 10000, 1000, now, PACING_GRANULARITY);
    pacer.on_sent(pacer.capacity + 500);
    let deadline = now + Duration::from_millis(150);
    for elapsed in [0, 30, 50, 100] {
      let time = now + Duration::from_millis(elapsed);
      assert_eq!(
        pacer.schedule(1000, 10000, interval, 10000, 1000, time),
        Some(deadline)
      );
    }
    assert_eq!(
      pacer.schedule(1000, 10000, interval, 10000, 1000, deadline),
      None
    );
  }

  #[test]
  fn pacer_new() {
    let srtt = Duration::from_millis(1);
    let mtu: u64 = 1500;
    let is_enabled: bool = true;
    let now = Instant::now();

    let cwnd: u64 = 20 * mtu;
    let p = Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);
    assert!(p.check_enabled());
    assert_eq!(p.capacity, p.tokens);
    assert_eq!(
      p.capacity,
      cwnd * PACING_GRANULARITY.as_nanos() as u64 / srtt.as_nanos() as u64
    );

    let cwnd: u64 = mtu;
    let p = Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);
    assert!(p.check_enabled());
    assert_eq!(p.capacity, p.tokens);
    assert_eq!(p.capacity, MIN_BURST_PACKET_NUM * mtu);

    let cwnd: u64 = 200 * mtu;
    let p = Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);
    assert!(p.check_enabled());
    assert_eq!(p.capacity, p.tokens);
    assert_eq!(p.capacity, MAX_BURST_PACKET_NUM * mtu);
  }

  #[test]
  fn pacer_disabled() {
    let srtt = Duration::from_millis(1);
    let mtu: u64 = 1500;
    let cwnd: u64 = 20 * 1500;
    let is_enabled: bool = false;
    let now = Instant::now();
    let bytes_to_send: u64 = 1000;
    let pacing_rate: u64 = 1000000;

    let mut p =
      Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);

    assert!(!p.check_enabled());
    assert_eq!(p.capacity, 20 * 1500);

    let next_sched_time =
      p.schedule(bytes_to_send, pacing_rate, srtt, cwnd, mtu, now);
    assert_eq!(next_sched_time, None);
    p.on_sent(bytes_to_send);
    assert_eq!(p.capacity, p.tokens);
  }

  #[test]
  fn pacer_schedule_and_send() {
    let srtt = Duration::from_millis(1);
    let mtu: u64 = 1000; // For convenience
    let cwnd: u64 = 10 * mtu;
    let is_enabled: bool = true;
    let now = Instant::now();
    let bytes_to_send = mtu;
    let pacing_rate: u64 = 1000000;

    // Abnormal input
    assert_eq!(
      Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY)
        .schedule(bytes_to_send, pacing_rate, Duration::ZERO, cwnd, mtu, now),
      None
    );
    assert_eq!(
      Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY)
        .schedule(bytes_to_send, pacing_rate, srtt, 0, mtu, now),
      None
    );

    // Congestion window changes
    let mut p =
      Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);
    assert_eq!(p.capacity, cwnd);
    assert_eq!(p.capacity, p.tokens);

    assert_eq!(
      p.schedule(bytes_to_send, pacing_rate, srtt, 2 * cwnd, mtu, now),
      None
    );
    assert_eq!(p.capacity, 2 * cwnd);
    assert_eq!(p.tokens, cwnd); // do not change tokens

    // Schedule and wait cases
    let mut p =
      Pacer::new(is_enabled, srtt, cwnd, mtu, now, PACING_GRANULARITY);
    assert_eq!(p.capacity, 10 * mtu);
    assert_eq!(p.tokens, 10 * mtu);

    let packet_num = p.capacity / mtu;
    for _ in 0..packet_num {
      assert_eq!(
        p.schedule(bytes_to_send, pacing_rate, srtt, cwnd, mtu, now),
        None
      );
      p.on_sent(mtu);
    }
    assert_eq!(p.tokens, 0);

    // Tokens ran out, further schedule leads to delay
    let time_expected_to_wait = (bytes_to_send) * 1_000_000 / pacing_rate;
    assert_eq!(
      p.schedule(bytes_to_send, pacing_rate, srtt, cwnd, mtu, now)
        .unwrap()
        .duration_since(now)
        .as_micros() as u64,
      time_expected_to_wait
    );

    // Wait for token refill and try to schedule again
    let time_to_refill_tokens_for_a_packet =
      (bytes_to_send - p.tokens) * 1_000_000 / pacing_rate;
    assert_eq!(
      p.schedule(
        bytes_to_send,
        pacing_rate,
        srtt,
        cwnd,
        mtu,
        now + Duration::from_micros(time_to_refill_tokens_for_a_packet)
      ),
      None
    );
    p.on_sent(bytes_to_send);
    assert_eq!(p.tokens, 0);
  }
}
