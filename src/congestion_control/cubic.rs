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

use crate::congestion_control::constants::cubic::*;
use std::time::Duration;
use std::time::Instant;

use super::CongestionController;
use super::CongestionStats;
use super::HystartPlusPlus;
use super::delivery_rate::bytes_per_second;
use crate::RecoveryConfig;
use crate::connection::rtt::RttEstimator;
use crate::connection::space::SentPacket;

/// Cubic Configuration.
#[derive(Debug)]
pub struct CubicConfig {
  /// Constant C.
  c: f64,

  /// Beta.
  beta: f64,

  /// Minimal congestion window in bytes.
  min_congestion_window: u64,

  /// Initial congestion window in bytes.
  initial_congestion_window: u64,

  /// The threshold for slow start in bytes.
  slow_start_thresh: u64,

  /// Max datagram size in bytes.
  max_datagram_size: u64,

  /// Enable Hystart++, default to true.
  is_hystart_enabled: bool,

  /// Enable fast convergence, default to true.
  is_fast_convergence_enabled: bool,

  /// Initial rtt.
  initial_rtt: Option<Duration>,
}

impl CubicConfig {
  pub fn from(conf: &RecoveryConfig) -> Self {
    let max_datagram_size = conf.max_datagram_size as u64;
    let min_congestion_window =
      conf.min_congestion_window.saturating_mul(max_datagram_size);
    let initial_congestion_window = conf
      .initial_congestion_window
      .saturating_mul(max_datagram_size);
    let slow_start_thresh =
      conf.slow_start_thresh.saturating_mul(max_datagram_size);
    let initial_rtt = Some(conf.initial_rtt);

    Self {
      c: C,
      beta: BETA,
      min_congestion_window,
      initial_congestion_window,
      slow_start_thresh,
      initial_rtt,
      max_datagram_size,
      is_hystart_enabled: true,
      is_fast_convergence_enabled: true,
    }
  }

  /// Update C.
  #[cfg(test)]
  fn set_c(&mut self, c: f64) -> &mut Self {
    self.c = c;
    self
  }

  /// Update beta.
  #[cfg(test)]
  fn set_beta(&mut self, beta: f64) -> &mut Self {
    self.beta = beta;
    self
  }

  /// Enable hystart.
  #[cfg(test)]
  fn enable_hystart(&mut self, enable: bool) -> &mut Self {
    self.is_hystart_enabled = enable;
    self
  }

  /// Enable fast_convergence.
  #[cfg(test)]
  fn enable_fast_convergence(&mut self, enable: bool) -> &mut Self {
    self.is_fast_convergence_enabled = enable;
    self
  }

  /// Update min congestion window.
  #[cfg(test)]
  fn set_min_congestion_window(
    &mut self,
    min_congestion_window: u64,
  ) -> &mut Self {
    self.min_congestion_window = min_congestion_window;
    self
  }

  /// Update initial congestion window.
  #[cfg(test)]
  fn set_initial_congestion_window(
    &mut self,
    initial_congestion_window: u64,
  ) -> &mut Self {
    self.initial_congestion_window = initial_congestion_window;
    self
  }

  /// Update max datagram size.
  #[cfg(test)]
  fn set_max_datagram_size(&mut self, max_datagram_size: u64) -> &mut Self {
    self.max_datagram_size = max_datagram_size;
    self
  }
}

impl Default for CubicConfig {
  fn default() -> Self {
    Self {
      c: C,
      beta: BETA,
      min_congestion_window: 2 * crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE as u64,
      initial_congestion_window: 10
        * crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE as u64,
      slow_start_thresh: u64::MAX,
      initial_rtt: Some(crate::INITIAL_RTT),
      max_datagram_size: crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE as u64,
      is_hystart_enabled: true,
      is_fast_convergence_enabled: true,
    }
  }
}

/// Cubic congestion control algorithm.
///
/// See <https://www.rfc-editor.org/rfc/rfc9438.html>.
#[derive(Debug)]
pub struct Cubic {
  /// Configuration.
  config: CubicConfig,

  /// Hystart++ object.
  hystart: HystartPlusPlus,

  /// Congestion window in bytes.
  cwnd: u64,

  /// Slow start thresh in bytes.
  ssthresh: u64,
  is_initial_ssthresh_active: bool,

  /// The window size just before the window is reduced in the last congestion event.
  w_max: f64,

  /// The time period that W_cubic takes to increase the current window
  /// size to W_max if there are no further congestion events.
  k: f64,

  /// CUBIC additive increase factor used in the Reno-friendly region.
  alpha: f64,

  /// Estimated window to achieve the same average window size as Standard TCP.
  w_est: f64,

  /// Cwnd increment during congestion avoidance.
  pending_increase: f64,
  prior_window: u64,
  pacing_interval: Duration,

  /// Time of the last recovery event starts.
  recovery_epoch_start: Option<Instant>,
  is_recovering: bool,
  curve_start: Option<Instant>,

  /// Sent time of the last packet.
  last_sent_time: Option<Instant>,

  /// Congestion statistics.
  stats: CongestionStats,

  /// Pacing rate
  pacing_rate: u64,

  /// Min pacing rate
  min_pacing_rate: Option<u64>,
}

impl Cubic {
  pub fn new(config: CubicConfig) -> Self {
    let initial_cwnd = config
      .initial_congestion_window
      .max(config.min_congestion_window);
    let ssthresh = config.slow_start_thresh;
    // Initial rtt.
    let initial_rtt = std::cmp::max(
      config.initial_rtt.unwrap_or(crate::INITIAL_RTT),
      Duration::from_micros(1),
    );
    let pacing_rate = (initial_cwnd as f64 / initial_rtt.as_secs_f64()) as u64;
    let is_hystart_enabled = config.is_hystart_enabled;
    let alpha = 3.0 * (1.0 - config.beta) / (1.0 + config.beta);
    Self {
      config,
      hystart: HystartPlusPlus::new(is_hystart_enabled),
      cwnd: initial_cwnd,
      ssthresh,
      is_initial_ssthresh_active: true,
      w_max: 0_f64,
      k: 0_f64,
      alpha,
      w_est: 0_f64,
      pending_increase: 0.0,
      prior_window: initial_cwnd,
      pacing_interval: initial_rtt,
      recovery_epoch_start: None,
      is_recovering: false,
      curve_start: None,
      last_sent_time: None,
      stats: Default::default(),
      pacing_rate,
      min_pacing_rate: None,
    }
  }

  fn update_pacing_rate(&mut self) {
    self.pacing_rate = bytes_per_second(self.cwnd, self.pacing_interval);
    self.min_pacing_rate = Some(
      self
        .min_pacing_rate
        .unwrap_or(u64::MAX)
        .min(self.pacing_rate),
    );
  }

  /// Calculate window increase during congestion avoidance.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-window-increase-function>.
  fn w_cubic(&self, t: Duration, max_datagram_size: u64) -> f64 {
    // W_cubic(t) = C*(t-K)^3 + W_max
    self.config.c
      * (t.as_secs_f64() - self.k).powi(3)
      * max_datagram_size as f64
      + self.w_max
  }

  /// Calculate window estimation to achieves approximately the same average window size as Reno.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-reno-friendly-region>.
  fn w_est(&self, acked_bytes: u64, max_datagram_size: u64) -> f64 {
    // W_est = W_est + [3*(1-beta_cubic)/(1+beta_cubic)] * (segments_acked/cwnd)
    self.w_est
      + self.alpha * acked_bytes as f64 / self.cwnd as f64
        * max_datagram_size as f64
  }

  /// Calculate parameter K.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-window-increase-function>.
  fn cubic_k(&self, cwnd: u64, max_datagram_size: u64) -> f64 {
    // K = cubic_root((W_max - cwnd_epoch)/C).
    if self.w_max > cwnd as f64 {
      ((self.w_max - cwnd as f64) / max_datagram_size as f64 / self.config.c)
        .cbrt()
    } else {
      0.0
    }
  }
}

impl CongestionController for Cubic {
  fn name(&self) -> &str {
    "CUBIC"
  }

  fn update_datagram_size(&mut self, size: u64) {
    let previous = self.config.max_datagram_size.max(1);
    if self.is_initial_ssthresh_active && self.ssthresh != u64::MAX {
      self.ssthresh = (self.ssthresh / previous).saturating_mul(size);
    }
    super::resize_windows(
      &mut self.config.max_datagram_size,
      &mut self.config.min_congestion_window,
      &mut self.config.initial_congestion_window,
      &mut self.cwnd,
      size,
    );
    self.update_pacing_rate();
  }

  fn on_sent(
    &mut self,
    _now: Instant,
    packet: &mut SentPacket,
    bytes_in_flight: u64,
  ) {
    // Better follow cubic curve after idle period.
    // See <https://github.com/torvalds/linux/commit/30927520dbae297182990bb21d08762bcc35ce1d>.
    if bytes_in_flight == 0
      && let Some(last_sent_time) = self.last_sent_time
      && let Some(start) = self.curve_start
    {
      // Shifted later in time by the amount of the idle period.
      self.curve_start = Some(
        start
          .checked_add(
            packet.time_sent.saturating_duration_since(last_sent_time),
          )
          .unwrap_or(packet.time_sent)
          .min(packet.time_sent),
      );
    }

    self.last_sent_time = Some(packet.time_sent);
    self.hystart.on_sent(packet.rate_sample_state.send_sequence);

    // Statistics.
    self.stats.bytes_in_flight = bytes_in_flight;
    self
      .stats
      .record_sent(packet.sent_size as u64, self.check_in_slow_start());
  }

  fn begin_ack(&mut self, _now: Instant, _bytes_in_flight: u64) {
    // Do nothing.
  }

  fn on_ack(
    &mut self,
    packet: &mut SentPacket,
    now: Instant,
    is_application_limited: bool,
    rtt: &RttEstimator,
    bytes_in_flight: u64,
  ) {
    // Statistics.
    let sent_time = packet.time_sent;
    let acked_bytes = packet.sent_size as u64;

    self.stats.bytes_in_flight = bytes_in_flight;
    self.stats.bytes_acked_in_total =
      self.stats.bytes_acked_in_total.saturating_add(acked_bytes);
    if self.check_in_slow_start() {
      self.stats.bytes_acked_in_slow_start = self
        .stats
        .bytes_acked_in_slow_start
        .saturating_add(acked_bytes);
    }

    let was_sent_before_recovery = self.check_in_recovery(sent_time);
    if !was_sent_before_recovery {
      self.is_recovering = false;
    }
    if rtt.smoothed_rtt().is_zero() {
      return;
    }
    self.pacing_interval = rtt.smoothed_rtt();
    if is_application_limited || was_sent_before_recovery {
      self.update_pacing_rate();
      return;
    }

    if self.check_in_slow_start() {
      // In slow start
      self.cwnd = self.cwnd.saturating_add(
        self
          .hystart
          .cwnd_increment(acked_bytes, self.config.max_datagram_size),
      );

      if packet.rate_sample_state.has_rtt_sample {
        self.hystart.on_ack(
          packet.rate_sample_state.send_sequence,
          acked_bytes,
          rtt.latest_rtt(),
        );
      }
    } else {
      // Congestion avoidance.
      let duration_since_recovery: Duration;

      if let Some(recovery_start) = self.curve_start {
        // Congestion event happened.
        duration_since_recovery = now.saturating_duration_since(recovery_start);
      } else {
        // No congestion event happened. Initialize here.
        self.curve_start = Some(now);
        self.w_max = self.cwnd as f64;
        self.prior_window = self.cwnd;
        self.k = 0_f64;
        self.w_est = self.cwnd as f64;
        self.alpha = ALPHA;

        duration_since_recovery = Duration::ZERO;
      }

      // Update W_cubic and target:
      //  `target = W_cubic(t+RTT).clamp(cwnd, 1.5*cwnd)`
      // as <https://www.rfc-editor.org/rfc/rfc9438.html#name-window-increase-function>.
      let mut target = self.w_cubic(
        duration_since_recovery.saturating_add(rtt.smoothed_rtt()),
        self.config.max_datagram_size,
      );

      target = target.clamp(self.cwnd as f64, 1.5 * self.cwnd as f64);

      // Update w_est
      // as <https://www.rfc-editor.org/rfc/rfc9438.html#name-reno-friendly-region>.
      self.w_est = self.w_est(acked_bytes, self.config.max_datagram_size);

      // Once West has grown to reach the cwnd at the time of most recently setting ssthresh
      // -- that is, West >= cwnd_prior -- the sender SHOULD set alpha_cubic to 1 to ensure
      // that it can achieve the same congestion window increment rate as Reno.
      if self.w_est >= self.prior_window as f64 {
        self.alpha = 1.0_f64;
      }

      let cwnd = self.cwnd as f64;

      let w_cubic_t =
        self.w_cubic(duration_since_recovery, self.config.max_datagram_size);

      if w_cubic_t < self.w_est {
        // See <https://www.rfc-editor.org/rfc/rfc9438.html#name-reno-friendly-region>.
        // When receiving a new ACK in congestion avoidance (where cwnd could be greater than or
        // less than Wmax), CUBIC checks whether Wcubic(t) is less than West. If so, CUBIC is in
        // the Reno-friendly region and cwnd SHOULD be set to West at each reception of a new ACK
        self.pending_increase = self.pending_increase.max(self.w_est - cwnd);
      } else {
        // Increment in concave and convex region is calculated as:
        //  (target - cwnd)/cwnd
        // See <https://www.rfc-editor.org/rfc/rfc9438.html#name-concave-region>.
        let cubic_inc =
          (target - cwnd) / cwnd * self.config.max_datagram_size as f64;

        self.pending_increase += cubic_inc;
      }

      // Update the increment and increase cwnd by max datagram size.
      let size = self.config.max_datagram_size as f64;
      let increment = (self.pending_increase / size).floor() * size;
      self.cwnd = self.cwnd.saturating_add(increment as u64);
      self.pending_increase -= increment;
    }

    self.update_pacing_rate();
  }

  fn end_ack(&mut self) {
    if !self.hystart.check_exited() {
      self.hystart.end_ack();

      // Check if hystart++ has exited
      if self.hystart.check_exited() {
        self.is_initial_ssthresh_active = false;
        self.ssthresh = self.cwnd;
      }
    }
  }

  fn on_congestion_event(
    &mut self,
    now: Instant,
    packet: &SentPacket,
    is_persistent_congestion: bool,
    lost_bytes: u64,
    bytes_in_flight: u64,
  ) {
    // Statistics.
    self.stats.bytes_lost_in_total =
      self.stats.bytes_lost_in_total.saturating_add(lost_bytes);
    self.stats.bytes_in_flight = bytes_in_flight;

    if self.check_in_slow_start() {
      self.stats.bytes_lost_in_slow_start = self
        .stats
        .bytes_lost_in_slow_start
        .saturating_add(lost_bytes);
    }

    let sent_time = packet.time_sent;

    if !is_persistent_congestion && self.check_in_recovery(sent_time) {
      return;
    }

    // Enter recovery mode.
    self.recovery_epoch_start = Some(now);
    self.is_recovering = !is_persistent_congestion;
    self.curve_start = Some(now);

    self.prior_window = self.cwnd;
    // Fast convergence.
    // See <https://www.rfc-editor.org/rfc/rfc9438.html#name-fast-convergence>.
    self.w_max = if self.config.is_fast_convergence_enabled
      && (self.cwnd as f64) < self.w_max
    {
      self.cwnd as f64 * (1.0 + self.config.beta) / 2.0
    } else {
      self.cwnd as f64
    };

    // Update ssthresh
    // as <https://www.rfc-editor.org/rfc/rfc9438.html#name-multiplicative-decrease>.
    self.is_initial_ssthresh_active = false;
    self.ssthresh = (self.cwnd as f64 * self.config.beta) as u64;
    self.ssthresh = self.ssthresh.max(self.config.min_congestion_window);
    self.cwnd = self.ssthresh;
    self.k = self.cubic_k(self.cwnd, self.config.max_datagram_size);
    self.pending_increase = 0.0;

    // W_est is set equal to cwnd_epoch at the start of the congestion avoidance stage,
    // see <https://www.rfc-editor.org/rfc/rfc9438.html#name-reno-friendly-region>.
    self.w_est = self.cwnd as f64;
    self.alpha = ALPHA;

    self.hystart.on_congestion_event();

    // See <https://www.rfc-editor.org/rfc/rfc9002#section-7.6.2>.
    // When persistent congestion is declared, the sender's congestion
    // window MUST be reduced to the minimum congestion window.
    if is_persistent_congestion {
      self.hystart = HystartPlusPlus::new(self.config.is_hystart_enabled);
      self.recovery_epoch_start = None;
      self.curve_start = None;
      self.w_max = self.cwnd as f64;
      self.cwnd = self.config.min_congestion_window;
    }
    self.update_pacing_rate();
  }

  fn check_in_slow_start(&self) -> bool {
    self.cwnd < self.ssthresh
  }

  fn check_recovery_active(&self) -> bool {
    self.is_recovering
  }

  fn check_in_recovery(&self, sent_time: Instant) -> bool {
    self.recovery_epoch_start.is_some_and(|t| sent_time <= t)
  }

  fn congestion_window(&self) -> u64 {
    self.cwnd.max(self.config.min_congestion_window)
  }

  #[cfg(test)]
  fn initial_window(&self) -> u64 {
    self.config.initial_congestion_window
  }

  #[cfg(test)]
  fn minimal_window(&self) -> u64 {
    self.config.min_congestion_window
  }

  fn stats_mut(&mut self) -> &mut CongestionStats {
    &mut self.stats
  }
  #[cfg(test)]
  fn stats(&self) -> &CongestionStats {
    &self.stats
  }

  fn pacing_rate(&self) -> Option<u64> {
    Some(self.pacing_rate)
  }

  fn min_pacing_rate(&self) -> Option<u64> {
    match self.min_pacing_rate {
      Some(min_pacing_rate) => Some(min_pacing_rate),
      None => Some(self.pacing_rate),
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn datagram_changes_only_rescale_the_initial_threshold() {
    let config = RecoveryConfig {
      max_datagram_size: 1250,
      slow_start_thresh: 20,
      ..RecoveryConfig::default()
    };
    let mut cubic = Cubic::new(CubicConfig::from(&config));
    cubic.update_datagram_size(1200);
    assert_eq!(cubic.ssthresh, 20 * 1200);

    let packet = SentPacket::default();
    cubic.on_congestion_event(Instant::now(), &packet, false, 1200, 0);
    let reduced = cubic.ssthresh;
    cubic.update_datagram_size(1250);
    assert_eq!(cubic.ssthresh, reduced);
  }

  #[test]
  fn cubic_calc_k() {
    let cubic_cfg = CubicConfig::default();
    let mut cubic = Cubic::new(cubic_cfg);
    let max_datagram_size = 1000;

    cubic.w_max = 10240.0;

    // Default settings.
    assert_eq!(
      cubic.minimal_window(),
      2 * crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE as u64
    );
    assert_eq!(
      cubic.initial_window(),
      10 * crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE as u64
    );

    // Valid cwnd.
    let cwnd = 7040;
    assert_eq!(cubic.cubic_k(cwnd, max_datagram_size), 2.0);

    // Invalid cwnd (larger than w_max).
    let cwnd = 20000;
    assert_eq!(cubic.cubic_k(cwnd, max_datagram_size), 0.0);
  }

  #[test]
  fn cubic_on_sent() {
    let cubic_cfg = CubicConfig::default();
    let mut cubic = Cubic::new(cubic_cfg);
    let now = Instant::now();
    let mut pkts: Vec<SentPacket> = Vec::new(); // let mut pkts_part3: Vec<SentPacket> = Vec::new();
    let mut bytes_in_flight = 0;
    let pkt_size: u64 = 240;
    let n_pkts = 6;

    // Packets for sample 1.
    for n in 0..n_pkts {
      pkts.push(SentPacket {
        pkt_num: n,
        frames: Vec::new(),
        // Sent timestamp differs.
        time_sent: now + Duration::from_millis(10 * (n / (n_pkts / 2))),
        time_acked: Some(now + Duration::from_millis(20 + n)),
        time_lost: None,
        ack_eliciting: true,
        in_flight: true,
        has_data: false,
        sent_size: pkt_size as usize,
        rate_sample_state: Default::default(),
        ..SentPacket::default()
      });
    }

    for i in 0..(n_pkts / 2) {
      cubic.on_sent(now, &mut pkts[i as usize], bytes_in_flight);
      bytes_in_flight += pkt_size;
    }
    assert_eq!(cubic.last_sent_time.unwrap(), now);
    assert!(cubic.check_in_slow_start());
    assert_eq!(
      cubic.stats().bytes_sent_in_slow_start,
      n_pkts / 2 * pkt_size
    );
    assert_eq!(cubic.stats().bytes_sent_in_total, n_pkts / 2 * pkt_size);
    assert_eq!(cubic.stats().bytes_in_flight, n_pkts / 2 * pkt_size);

    // Assume all sent packets are acked, and recovery epoch starts.
    bytes_in_flight = 0;
    cubic.recovery_epoch_start = Some(now + Duration::from_millis(5));
    cubic.curve_start = cubic.recovery_epoch_start;

    for i in (n_pkts / 2)..n_pkts {
      cubic.on_sent(now, &mut pkts[i as usize], bytes_in_flight);
      bytes_in_flight += pkt_size;
    }

    assert_eq!(
      cubic.last_sent_time.unwrap(),
      now + Duration::from_millis(10)
    );
    assert!(cubic.check_in_slow_start());
    assert_eq!(cubic.stats().bytes_sent_in_slow_start, n_pkts * pkt_size);
    assert_eq!(cubic.stats().bytes_sent_in_total, n_pkts * pkt_size);
    // Only the curve start is delayed after idle.
    assert_eq!(
      cubic.recovery_epoch_start,
      Some(now + Duration::from_millis(5))
    );
    assert_eq!(cubic.curve_start, Some(now + Duration::from_millis(10)));
    assert!(!cubic.check_in_recovery(now + Duration::from_millis(10)));
  }

  #[test]
  fn recovery_ends_when_a_later_packet_is_acknowledged() {
    let mut cubic = Cubic::new(CubicConfig::default());
    let now = Instant::now();
    let mut packet = SentPacket {
      time_sent: now,
      sent_size: 1200,
      ..SentPacket::default()
    };
    let rtt = RttEstimator::new(Duration::from_millis(32));
    cubic.on_congestion_event(now, &packet, false, 1200, 2400);
    assert!(cubic.check_recovery_active());
    cubic.on_ack(&mut packet, now, true, &rtt, 1200);
    assert!(cubic.check_recovery_active());
    packet.time_sent = now + Duration::from_millis(1);
    cubic.on_ack(&mut packet, now + Duration::from_millis(33), true, &rtt, 0);
    assert!(!cubic.check_recovery_active());
    assert!(cubic.check_in_recovery(now));
  }

  #[test]
  fn limited_ack_refreshes_pacing_without_growing_the_window() {
    let mut cubic = Cubic::new(CubicConfig::default());
    let window = cubic.congestion_window();
    let rtt = RttEstimator::new(Duration::from_millis(32));
    let mut packet = SentPacket {
      sent_size: 1200,
      ..SentPacket::default()
    };
    cubic.on_ack(&mut packet, Instant::now(), true, &rtt, 0);
    assert_eq!(cubic.congestion_window(), window);
    assert_eq!(cubic.pacing_interval, rtt.smoothed_rtt());
  }

  #[test]
  fn cubic_ack() {
    let cubic_cfg = CubicConfig::default();
    let mut cubic = Cubic::new(cubic_cfg);
    let now = Instant::now();
    let mut pkts: Vec<SentPacket> = Vec::new(); // let mut pkts_part3: Vec<SentPacket> = Vec::new();
    let rtt = RttEstimator::new(Duration::from_millis(20));
    let pkt_size: u64 = 240;
    let n_pkts = 6;
    assert_eq!(cubic.min_pacing_rate, None);

    // Packets for sample 1.
    for n in 0..n_pkts {
      pkts.push(SentPacket {
        pkt_num: n,
        frames: Vec::new(),
        // Sent timestamp differs.
        time_sent: now + Duration::from_millis(n),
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

    // In slow start.
    let mut time_acked = now + Duration::from_millis(20);
    let mut cwnd = cubic.congestion_window();
    cubic.begin_ack(time_acked, pkt_size);
    let before_on_ack_pacing_rate = cubic.pacing_rate;
    for i in 0..(n_pkts - 3) {
      cubic.on_ack(&mut pkts[i as usize], time_acked, false, &rtt, 0);
    }
    cubic.end_ack();
    assert!(!cubic.hystart.check_exited());
    assert!(cubic.check_in_slow_start());
    assert_eq!(cubic.congestion_window(), cwnd + (n_pkts - 3) * pkt_size);
    assert!(before_on_ack_pacing_rate < cubic.pacing_rate);
    assert!(cubic.min_pacing_rate() < Some(cubic.pacing_rate));

    // Congestion event.
    cwnd = cubic.congestion_window();
    cubic.on_congestion_event(
      time_acked,
      &pkts[(n_pkts - 3) as usize],
      false,
      pkt_size,
      0,
    );
    assert_eq!(cubic.w_max, cwnd as f64);
    assert_eq!(cubic.ssthresh, (cwnd as f64 * cubic.config.beta) as u64);
    assert_eq!(cubic.cwnd, cubic.ssthresh);

    cwnd = cubic.congestion_window();
    pkts[(n_pkts - 2) as usize].time_sent =
      time_acked + Duration::from_millis(5);
    cubic.on_congestion_event(
      time_acked + Duration::from_millis(20),
      &pkts[(n_pkts - 2) as usize],
      false,
      pkt_size,
      0,
    );
    assert_eq!(cubic.w_max, cwnd as f64 * (1.0 + cubic.config.beta) / 2.0);
    assert_eq!(cubic.ssthresh, (cwnd as f64 * cubic.config.beta) as u64);
    assert_eq!(cubic.cwnd, cubic.ssthresh);

    // In congestion avoidance.
    assert!(!cubic.check_in_slow_start());
    assert!(cubic.hystart.check_exited());
    pkts[(n_pkts - 1) as usize].time_sent =
      time_acked + Duration::from_millis(25);
    time_acked += Duration::from_millis(30);
    cubic.begin_ack(time_acked, 0);
    let before_on_ack_pacing_rate = cubic.pacing_rate;
    cubic.on_ack(&mut pkts[(n_pkts - 1) as usize], time_acked, false, &rtt, 0);
    cubic.end_ack();
    assert!(cubic.cwnd >= cubic.ssthresh);
    assert!(cubic.pacing_rate >= before_on_ack_pacing_rate);
    assert_eq!(cubic.min_pacing_rate, Some(before_on_ack_pacing_rate));
    let prior = cubic.cwnd;
    cubic.on_congestion_event(time_acked, &pkts[5], true, pkt_size, 0);
    assert_eq!(cubic.ssthresh, (prior as f64 * cubic.config.beta) as u64);
    assert_eq!(cubic.cwnd, cubic.config.min_congestion_window);
    assert_eq!(
      cubic.pacing_rate,
      bytes_per_second(cubic.cwnd, rtt.smoothed_rtt())
    );
  }

  #[test]
  fn cubic_in_recovery() {
    let cubic_cfg = CubicConfig::default();
    let mut cubic = Cubic::new(cubic_cfg);
    let now = Instant::now();

    cubic.recovery_epoch_start = Some(now + Duration::from_millis(10));
    assert!(cubic.check_in_recovery(now));
    assert!(!cubic.check_in_recovery(now + Duration::from_millis(15)));
  }

  #[test]
  fn cubic_new_config() {
    let max_datagram_size: u64 = 1000;
    let min_cwnd: u64 = 4 * max_datagram_size;
    let initial_cwnd: u64 = 10 * max_datagram_size;
    let mut cubic_config = CubicConfig::default();

    cubic_config.set_c(0.7);
    assert_eq!(cubic_config.c, 0.7);

    cubic_config.set_beta(0.4);
    assert_eq!(cubic_config.beta, 0.4);

    cubic_config.enable_hystart(true);
    assert!(cubic_config.is_hystart_enabled);

    cubic_config.enable_fast_convergence(true);
    assert!(cubic_config.is_fast_convergence_enabled);

    cubic_config.set_initial_congestion_window(initial_cwnd);
    assert_eq!(cubic_config.initial_congestion_window, initial_cwnd);

    cubic_config.set_min_congestion_window(min_cwnd);
    assert_eq!(cubic_config.min_congestion_window, min_cwnd);

    cubic_config.set_max_datagram_size(max_datagram_size);
    assert_eq!(cubic_config.max_datagram_size, max_datagram_size);
  }
}
