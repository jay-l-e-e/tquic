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

use std::time::Duration;
use std::time::Instant;

use super::CongestionController;
use super::CongestionStats;
use super::HystartPlusPlus;
use super::SEGMENT_SIZE;
use crate::RecoveryConfig;
use crate::connection::rtt::RttEstimator;
use crate::connection::space::SentPacket;

/// Cubic constant C.
///
/// Constant that determines the aggressiveness of CUBIC in competing with
/// other congestion control algorithms in high-BDP networks. Default to 0.4.
///
/// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
const C: f64 = 0.4;

/// Cubic constant beta.
///
/// Beta_cubic is the CUBIC multiplication decrease factor, that
/// is, when a congestion event is detected, CUBIC reduces its cwnd to
/// W_cubic(0) = W_max * beta_cubic. Default to 0.7.
///
/// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
const BETA: f64 = 0.7;

/// Cubic constant alpha.
///
/// CUBIC additive increase factor used in the Reno-friendly region.
/// Default to 3 * (1 - beta) / (1 + beta)
/// as <https://www.rfc-editor.org/rfc/rfc9438.html#Reno-friendly>.
///
/// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
const ALPHA: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);

const SLOW_START_PACING_GAIN: f64 = 2.0;

const CONGESTION_AVOIDANCE_PACING_GAIN: f64 = 1.25;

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

    /// Segment size in bytes, the unit in which the window grows.
    segment_size: u64,

    /// Enable Hystart++, default to true.
    hystart_enabled: bool,

    /// Enable fast convergence, default to true.
    fast_convergence_enabled: bool,

    /// Initial rtt.
    initial_rtt: Option<Duration>,
}

impl CubicConfig {
    pub fn from(conf: &RecoveryConfig) -> Self {
        let min_congestion_window = conf.min_congestion_window.saturating_mul(SEGMENT_SIZE);
        let initial_congestion_window = conf.initial_congestion_window.saturating_mul(SEGMENT_SIZE);
        let slow_start_thresh = conf.slow_start_thresh.saturating_mul(SEGMENT_SIZE);
        let initial_rtt = Some(conf.initial_rtt);

        Self {
            c: C,
            beta: BETA,
            min_congestion_window,
            initial_congestion_window,
            slow_start_thresh,
            initial_rtt,
            segment_size: SEGMENT_SIZE,
            hystart_enabled: true,
            fast_convergence_enabled: true,
        }
    }

    /// Update C.
    fn set_c(&mut self, c: f64) -> &mut Self {
        self.c = c;
        self
    }

    /// Update beta.
    fn set_beta(&mut self, beta: f64) -> &mut Self {
        self.beta = beta;
        self
    }

    /// Enable hystart.
    fn enable_hystart(&mut self, enable: bool) -> &mut Self {
        self.hystart_enabled = enable;
        self
    }

    /// Enable fast_convergence.
    fn enable_fast_convergence(&mut self, enable: bool) -> &mut Self {
        self.fast_convergence_enabled = enable;
        self
    }

    /// Update min congestion window.
    fn set_min_congestion_window(&mut self, min_congestion_window: u64) -> &mut Self {
        self.min_congestion_window = min_congestion_window;
        self
    }

    /// Update initial congestion window.
    fn set_initial_congestion_window(&mut self, initial_congestion_window: u64) -> &mut Self {
        self.initial_congestion_window = initial_congestion_window;
        self
    }

    /// Update segment size.
    fn set_segment_size(&mut self, segment_size: u64) -> &mut Self {
        self.segment_size = segment_size;
        self
    }
}

impl Default for CubicConfig {
    fn default() -> Self {
        Self {
            c: C,
            beta: BETA,
            min_congestion_window: 2 * SEGMENT_SIZE,
            initial_congestion_window: 10 * SEGMENT_SIZE,
            slow_start_thresh: u64::MAX,
            initial_rtt: Some(crate::INITIAL_RTT),
            segment_size: SEGMENT_SIZE,
            hystart_enabled: true,
            fast_convergence_enabled: true,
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

    /// The window size just before the window is reduced in the last congestion event.
    w_max: f64,

    /// The time period that W_cubic takes to increase the current window
    /// size to W_max if there are no further congestion events.
    k: f64,

    /// Estimated window to achieve the same average window size as Standard TCP.
    w_est: f64,

    /// Time of the last congestion event. Packets sent before belong to it.
    recovery_start: Option<Instant>,

    /// Time from which the window grows along the cubic curve, none while the application limits it.
    epoch_start: Option<Instant>,

    /// Congestion statistics.
    stats: CongestionStats,

    /// Pacing rate
    pacing_rate: u64,

    /// Min pacing rate
    min_pacing_rate: Option<u64>,

    /// Initial rtt.
    initial_rtt: Duration,
}

impl Cubic {
    pub fn new(config: CubicConfig) -> Self {
        let initial_cwnd = config.initial_congestion_window;
        let ssthresh = config.slow_start_thresh;
        let initial_rtt = std::cmp::max(
            config.initial_rtt.unwrap_or(crate::INITIAL_RTT),
            Duration::from_micros(1),
        );
        let hystart_enabled = config.hystart_enabled;
        let mut cubic = Self {
            config,
            hystart: HystartPlusPlus::new(hystart_enabled),
            cwnd: initial_cwnd,
            ssthresh,
            w_max: 0_f64,
            k: 0_f64,
            w_est: 0_f64,
            recovery_start: None,
            epoch_start: None,
            stats: Default::default(),
            pacing_rate: 0,
            min_pacing_rate: None,
            initial_rtt,
        };

        cubic.pacing_rate = cubic.compute_pacing_rate(initial_rtt);
        cubic
    }

    fn compute_pacing_rate(&self, smoothed_rtt: Duration) -> u64 {
        let gain = if self.in_slow_start() {
            SLOW_START_PACING_GAIN
        } else {
            CONGESTION_AVOIDANCE_PACING_GAIN
        };

        let rtt = if smoothed_rtt.is_zero() {
            self.initial_rtt
        } else {
            smoothed_rtt
        };

        (self.cwnd as f64 * gain / rtt.as_secs_f64()) as u64
    }

    /// Calculate window increase during congestion avoidance.
    ///
    /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-window-increase-function>.
    fn w_cubic(&self, t: Duration) -> f64 {
        // W_cubic(t) = C*(t-K)^3 + W_max
        self.config.c * (t.as_secs_f64() - self.k).powi(3) * self.config.segment_size as f64
            + self.w_max
    }

    /// Calculate parameter K.
    ///
    /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-window-increase-function>.
    fn cubic_k(&self, cwnd: u64) -> f64 {
        // K = cubic_root((W_max - cwnd_epoch)/C).
        if self.w_max > cwnd as f64 {
            ((self.w_max - cwnd as f64) / self.config.segment_size as f64 / self.config.c).cbrt()
        } else {
            0.0
        }
    }

    /// Return the window after an ACK during congestion avoidance.
    // Chrome grows the window in the same way.
    // https://quiche.googlesource.com/quiche/+/ac027f3065b8dcdf268386040785a5dc759f79a9/quiche/quic/core/congestion_control/cubic_bytes.cc
    fn grow_window(&mut self, now: Instant, acked_bytes: u64, min_rtt: Duration) -> u64 {
        let epoch_start = match self.epoch_start {
            Some(epoch_start) => epoch_start,

            None => {
                self.epoch_start = Some(now);
                self.w_max = self.w_max.max(self.cwnd as f64);
                self.k = self.cubic_k(self.cwnd);
                self.w_est = self.cwnd as f64;

                now
            }
        };
        let elapsed = now.saturating_duration_since(epoch_start);
        let target = self
            .w_cubic(elapsed.saturating_add(min_rtt))
            .min((self.cwnd + acked_bytes / 2) as f64);

        self.w_est += ALPHA * acked_bytes as f64 * self.config.segment_size as f64 / self.w_est;

        target.max(self.w_est) as u64
    }
}

impl CongestionController for Cubic {
    fn name(&self) -> &str {
        "CUBIC"
    }

    fn on_sent(&mut self, now: Instant, packet: &mut SentPacket, bytes_in_flight: u64) {
        self.hystart.on_sent(packet.pkt_num);

        // Statistics.
        let sent_bytes = packet.sent_size as u64;

        self.stats.bytes_in_flight = bytes_in_flight;
        self.stats.bytes_sent_in_total = self.stats.bytes_sent_in_total.saturating_add(sent_bytes);

        if self.in_slow_start() {
            self.stats.bytes_sent_in_slow_start = self
                .stats
                .bytes_sent_in_slow_start
                .saturating_add(sent_bytes);
        }
    }

    fn begin_ack(&mut self, now: Instant, bytes_in_flight: u64) {
        // Do nothing.
    }

    fn on_ack(
        &mut self,
        packet: &mut SentPacket,
        now: Instant,
        app_limited: bool,
        rtt: &RttEstimator,
        bytes_in_flight: u64,
    ) {
        // Statistics.
        let sent_time = packet.time_sent;
        let acked_bytes = packet.sent_size as u64;

        self.stats.bytes_in_flight = bytes_in_flight;
        self.stats.bytes_acked_in_total =
            self.stats.bytes_acked_in_total.saturating_add(acked_bytes);
        if self.in_slow_start() {
            self.stats.bytes_acked_in_slow_start = self
                .stats
                .bytes_acked_in_slow_start
                .saturating_add(acked_bytes);
        }

        if self.in_recovery(sent_time) || rtt.smoothed_rtt().is_zero() {
            return;
        }

        if app_limited {
            self.epoch_start = None;

            return;
        }

        if self.in_slow_start() {
            // In slow start, where Chrome adds a whole segment for each acked packet
            self.cwnd = self.cwnd.saturating_add(
                self.hystart
                    .cwnd_increment(self.config.segment_size, self.config.segment_size),
            );

            self.hystart
                .on_ack(packet.pkt_num, acked_bytes, rtt.latest_rtt());
        } else {
            self.cwnd = self.grow_window(now, acked_bytes, rtt.min_rtt());
        }

        self.pacing_rate = self.compute_pacing_rate(rtt.smoothed_rtt());
        self.min_pacing_rate = match self.min_pacing_rate {
            None => Some(self.pacing_rate),
            Some(min_pacing_rate) => Some(min_pacing_rate.min(self.pacing_rate)),
        }
    }

    fn end_ack(&mut self) {
        if !self.hystart.has_exited() {
            self.hystart.end_ack();

            // Check if hystart++ has exited
            if self.hystart.has_exited() {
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
        self.stats.bytes_lost_in_total = self.stats.bytes_lost_in_total.saturating_add(lost_bytes);
        self.stats.bytes_in_flight = bytes_in_flight;

        if self.in_slow_start() {
            self.stats.bytes_lost_in_slow_start = self
                .stats
                .bytes_lost_in_slow_start
                .saturating_add(lost_bytes);
        }

        let sent_time = packet.time_sent;

        if self.in_recovery(sent_time) {
            return;
        }

        // Enter recovery mode.
        self.recovery_start = Some(now);
        self.epoch_start = None;

        // Fast convergence.
        // See <https://www.rfc-editor.org/rfc/rfc9438.html#name-fast-convergence>.
        if self.config.fast_convergence_enabled {
            self.w_max = if (self.cwnd as f64) < self.w_max {
                self.cwnd as f64 * (1.0 + self.config.beta) / 2.0
            } else {
                self.cwnd as f64
            };
        }

        // Update ssthresh
        // as <https://www.rfc-editor.org/rfc/rfc9438.html#name-multiplicative-decrease>.
        self.ssthresh = (self.cwnd as f64 * self.config.beta) as u64;
        self.ssthresh = self.ssthresh.max(2 * self.config.segment_size);
        self.cwnd = self.ssthresh;

        self.hystart.on_congestion_event();

        // See <https://www.rfc-editor.org/rfc/rfc9002#section-7.6.2>.
        // When persistent congestion is declared, the sender's congestion
        // window MUST be reduced to the minimum congestion window.
        if is_persistent_congestion {
            self.recovery_start = None;
            self.w_max = self.cwnd as f64;
            self.ssthresh = self
                .config
                .min_congestion_window
                .max((self.cwnd as f64 * self.config.beta) as u64);
            self.cwnd = self.config.min_congestion_window;
        }
    }

    fn in_slow_start(&self) -> bool {
        self.cwnd < self.ssthresh
    }

    fn in_recovery(&self, sent_time: Instant) -> bool {
        self.recovery_start.is_some_and(|t| sent_time <= t)
    }

    fn congestion_window(&self) -> u64 {
        self.cwnd.max(self.config.min_congestion_window)
    }

    fn initial_window(&self) -> u64 {
        self.config.initial_congestion_window
    }

    fn minimal_window(&self) -> u64 {
        self.config.min_congestion_window
    }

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
    fn cubic_calc_k() {
        let cubic_cfg = CubicConfig::default();
        let mut cubic = Cubic::new(cubic_cfg);

        cubic.config.set_segment_size(1000);
        cubic.w_max = 10240.0;

        // Default settings.
        assert_eq!(cubic.minimal_window(), 2 * SEGMENT_SIZE);
        assert_eq!(cubic.initial_window(), 10 * SEGMENT_SIZE);

        // Valid cwnd.
        let cwnd = 7040;
        assert_eq!(cubic.cubic_k(cwnd), 2.0);

        // Invalid cwnd (larger than w_max).
        let cwnd = 20000;
        assert_eq!(cubic.cubic_k(cwnd), 0.0);
    }

    #[test]
    fn cubic_on_sent() {
        let cubic_cfg = CubicConfig::default();
        let mut cubic = Cubic::new(cubic_cfg);
        let now = Instant::now();
        let mut pkts: Vec<SentPacket> = Vec::new(); // let mut pkts_part3: Vec<SentPacket> = Vec::new();
        let bytes_lost = 0;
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
            bytes_in_flight += pkt_size;
            cubic.on_sent(now, &mut pkts[i as usize], bytes_in_flight);
        }
        assert!(cubic.in_slow_start());
        assert_eq!(
            cubic.stats().bytes_sent_in_slow_start,
            n_pkts / 2 * pkt_size
        );
        assert_eq!(cubic.stats().bytes_sent_in_total, n_pkts / 2 * pkt_size);
        assert_eq!(cubic.stats().bytes_in_flight, n_pkts / 2 * pkt_size);

        // Assume all sent packets are acked.
        bytes_in_flight = 0;

        for i in (n_pkts / 2)..n_pkts {
            cubic.on_sent(now, &mut pkts[i as usize], bytes_in_flight);
            bytes_in_flight += pkt_size;
        }

        assert!(cubic.in_slow_start());
        assert_eq!(cubic.stats().bytes_sent_in_slow_start, n_pkts * pkt_size);
        assert_eq!(cubic.stats().bytes_sent_in_total, n_pkts * pkt_size);
    }

    #[test]
    fn cubic_ack() {
        let cubic_cfg = CubicConfig::default();
        let mut cubic = Cubic::new(cubic_cfg);
        let now = Instant::now();
        let mut pkts: Vec<SentPacket> = Vec::new(); // let mut pkts_part3: Vec<SentPacket> = Vec::new();
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let bytes_lost = 0;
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
        assert!(!cubic.hystart.has_exited());
        assert!(cubic.in_slow_start());
        assert_eq!(
            cubic.congestion_window(),
            cwnd + (n_pkts - 3) * cubic.config.segment_size
        );
        assert!(before_on_ack_pacing_rate < cubic.pacing_rate);
        assert!(cubic.min_pacing_rate() < Some(cubic.pacing_rate));

        // Congestion event.
        cwnd = cubic.congestion_window();
        cubic.on_congestion_event(time_acked, &pkts[(n_pkts - 3) as usize], false, pkt_size, 0);
        assert_eq!(cubic.w_max, cwnd as f64);
        assert_eq!(cubic.ssthresh, (cwnd as f64 * cubic.config.beta) as u64);
        assert_eq!(cubic.cwnd, cubic.ssthresh);

        cwnd = cubic.congestion_window();
        pkts[(n_pkts - 2) as usize].time_sent = time_acked + Duration::from_millis(5);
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
        assert!(!cubic.in_slow_start());
        assert!(cubic.hystart.has_exited());
        pkts[(n_pkts - 1) as usize].time_sent = time_acked + Duration::from_millis(25);
        time_acked += Duration::from_millis(30);
        cubic.begin_ack(time_acked, 0);
        let before_on_ack_pacing_rate = cubic.pacing_rate;
        cubic.on_ack(&mut pkts[(n_pkts - 1) as usize], time_acked, false, &rtt, 0);
        cubic.end_ack();
        assert!(cubic.cwnd >= cubic.ssthresh);
        assert!(cubic.pacing_rate < before_on_ack_pacing_rate);
        assert_eq!(cubic.min_pacing_rate, Some(cubic.pacing_rate));
    }

    #[test]
    fn cubic_in_recovery() {
        let cubic_cfg = CubicConfig::default();
        let mut cubic = Cubic::new(cubic_cfg);
        let now = Instant::now();

        cubic.recovery_start = Some(now + Duration::from_millis(10));
        assert!(cubic.in_recovery(now));
        assert!(!cubic.in_recovery(now + Duration::from_millis(15)));
    }

    #[test]
    fn cubic_new_config() {
        let segment_size: u64 = 1000;
        let min_cwnd: u64 = 4 * segment_size;
        let initial_cwnd: u64 = 10 * segment_size;
        let mut cubic_config = CubicConfig::default();

        cubic_config.set_c(0.7);
        assert_eq!(cubic_config.c, 0.7);

        cubic_config.set_beta(0.4);
        assert_eq!(cubic_config.beta, 0.4);

        cubic_config.enable_hystart(true);
        assert!(cubic_config.hystart_enabled);

        cubic_config.enable_fast_convergence(true);
        assert!(cubic_config.fast_convergence_enabled);

        cubic_config.set_initial_congestion_window(initial_cwnd);
        assert_eq!(cubic_config.initial_congestion_window, initial_cwnd);

        cubic_config.set_min_congestion_window(min_cwnd);
        assert_eq!(cubic_config.min_congestion_window, min_cwnd);

        cubic_config.set_segment_size(segment_size);
        assert_eq!(cubic_config.segment_size, segment_size);
    }

    #[test]
    fn a_window_grows_along_a_new_curve_after_the_application_limited_it() {
        let now = Instant::now();
        let mut cubic = Cubic::new(CubicConfig::default());
        let rtt = RttEstimator::new(Duration::from_millis(20));
        let mut packet = SentPacket {
            time_sent: now + Duration::from_millis(1),
            sent_size: SEGMENT_SIZE as usize,
            ..SentPacket::default()
        };
        let mut acknowledge = |cubic: &mut Cubic, milliseconds, app_limited| {
            let time_acked = now + Duration::from_millis(milliseconds);

            cubic.on_ack(&mut packet, time_acked, app_limited, &rtt, 0);

            cubic.congestion_window()
        };

        cubic.on_congestion_event(
            now,
            &SentPacket {
                time_sent: now,
                ..Default::default()
            },
            false,
            0,
            0,
        );

        let reduced = cubic.congestion_window();
        let grown = acknowledge(&mut cubic, 20, false);

        assert!((reduced..reduced + SEGMENT_SIZE / 2).contains(&grown));
        assert_eq!(acknowledge(&mut cubic, 60_000, true), grown);

        let resumed = acknowledge(&mut cubic, 60_020, false);

        assert!(
            (grown..grown + SEGMENT_SIZE / 2).contains(&resumed),
            "a minute without data is no minute of growth"
        );
        assert_eq!(
            acknowledge(&mut cubic, 120_000, false),
            resumed + SEGMENT_SIZE / 2,
            "a window never grows by more than half of what was acknowledged"
        );
    }
}
