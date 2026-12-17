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

mod constants;

use core::str::FromStr;
use std::fmt;
use std::time::Instant;

use crate::Error;
use crate::RecoveryConfig;
use crate::Result;
use crate::connection::rtt::RttEstimator;
use crate::connection::space::{SentPacket, SpaceId};
pub use bbr::Bbr;
pub use bbr::BbrConfig;
pub use bbr3::Bbr3;
pub use bbr3::Bbr3Config;
pub use copa::COPA_DELTA;
pub use copa::Copa;
pub use copa::CopaConfig;
pub use cubic::Cubic;
pub use cubic::CubicConfig;
pub use dummy::Dummy;
pub use dummy::DummyConfig;
pub use hystart_plus_plus::HystartPlusPlus;
pub use pacing::Pacer;

/// Available congestion control algorithms.
#[repr(C)]
#[derive(Eq, PartialEq, Debug, Clone, Copy, Default)]
pub enum CongestionControlAlgorithm {
  /// CUBIC uses a cubic function instead of a linear window increase function
  /// of the current TCP standards to improve scalability and stability under
  /// fast and long-distance networks.
  Cubic,

  /// BBR uses recent measurements of a transport connection's delivery rate,
  /// round-trip time, and packet loss rate to build an explicit model of the
  /// network path. The model is then used to control data transmission speed
  /// and the maximum volume of data allowed in flight in the network at any
  /// time.
  #[default]
  Bbr,

  /// BBRv3 is the latest version of BBR, including various fixes and
  /// algorithm updates that reduce packet re-transmit rate and slightly
  /// improve latency. (Experimental)
  Bbr3,

  /// COPA is a tunable delay-based congestion control algorithm. COPA is
  /// based on an objective function where the trade-off between throughput
  /// and delay can be configured via a user-specified parameter.
  /// (Experimental)
  Copa,

  /// Dummy is a simple congestion controller with a static congestion window.
  /// It is intended to be used for testing and experiments.
  Dummy,
}

impl FromStr for CongestionControlAlgorithm {
  type Err = Error;

  fn from_str(algor: &str) -> Result<CongestionControlAlgorithm> {
    if algor.eq_ignore_ascii_case("cubic") {
      Ok(CongestionControlAlgorithm::Cubic)
    } else if algor.eq_ignore_ascii_case("bbr") {
      Ok(CongestionControlAlgorithm::Bbr)
    } else if algor.eq_ignore_ascii_case("bbr3") {
      Ok(CongestionControlAlgorithm::Bbr3)
    } else if algor.eq_ignore_ascii_case("copa") {
      Ok(CongestionControlAlgorithm::Copa)
    } else if algor.eq_ignore_ascii_case("dummy") {
      Ok(CongestionControlAlgorithm::Dummy)
    } else {
      Err(Error::InvalidConfig("unknown".into()))
    }
  }
}

/// Congestion control statistics.
#[derive(Debug, Default, Clone)]
pub struct CongestionStats {
  /// Bytes in flight.
  pub bytes_in_flight: u64,

  /// Total bytes sent in slow start.
  pub bytes_sent_in_slow_start: u64,

  /// Total bytes acked in slow start.
  pub bytes_acked_in_slow_start: u64,

  /// Total bytes lost in slow start.
  pub bytes_lost_in_slow_start: u64,

  /// Total bytes sent.
  pub bytes_sent_in_total: u64,

  /// Total bytes acked.
  pub bytes_acked_in_total: u64,

  /// Total bytes lost.
  pub bytes_lost_in_total: u64,
}

impl CongestionStats {
  pub(super) fn record_sent(&mut self, size: u64, is_slow_start: bool) {
    self.bytes_sent_in_total = self.bytes_sent_in_total.saturating_add(size);
    self.bytes_in_flight = self.bytes_in_flight.saturating_add(size);
    if is_slow_start {
      self.bytes_sent_in_slow_start =
        self.bytes_sent_in_slow_start.saturating_add(size);
    }
  }

  pub(super) fn record_loss(&mut self, size: u64, is_slow_start: bool) {
    self.bytes_lost_in_total = self.bytes_lost_in_total.saturating_add(size);
    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(size);
    if is_slow_start {
      self.bytes_lost_in_slow_start =
        self.bytes_lost_in_slow_start.saturating_add(size);
    }
  }
}

fn resize_windows(
  datagram_size: &mut u64,
  minimum: &mut u64,
  initial: &mut u64,
  current: &mut u64,
  size: u64,
) {
  let previous = (*datagram_size).max(1);
  *minimum = (*minimum / previous).saturating_mul(size);
  *initial = (*initial / previous).saturating_mul(size);
  *datagram_size = size;
  *current = (*current).max(*minimum);
}

/// Congestion control interfaces shared by different algorithms.
pub trait CongestionController {
  /// Name of congestion control algorithm.
  fn name(&self) -> &str;

  /// Callback after packet was sent out.
  fn on_sent(
    &mut self,
    now: Instant,
    packet: &mut SentPacket,
    bytes_in_flight: u64,
  );

  fn record_lost_packet(&mut self, _space_id: SpaceId, _packet: &SentPacket) {}

  fn update_datagram_size(&mut self, _size: u64) {}

  fn on_discarded(&mut self, bytes: u64) {
    let stats = self.stats_mut();
    stats.bytes_in_flight = stats.bytes_in_flight.saturating_sub(bytes);
  }

  /// Callback for ack packets preprocessing.
  fn begin_ack(&mut self, now: Instant, bytes_in_flight: u64);

  /// Callback for processing each ack packet.
  fn on_ack(
    &mut self,
    packet: &mut SentPacket,
    now: Instant,
    app_limited: bool,
    rtt: &RttEstimator,
    bytes_in_flight: u64,
  );

  /// Callback for Updating states after all ack packets are processed.
  fn end_ack(&mut self);

  /// Congestion event.
  fn on_congestion_event(
    &mut self,
    now: Instant,
    packet: &SentPacket,
    is_persistent_congestion: bool,
    lost_bytes: u64,
    bytes_in_flight: u64,
  );

  /// Check if in slow start.
  fn check_in_slow_start(&self) -> bool {
    true
  }

  fn check_recovery_active(&self) -> bool {
    false
  }

  /// Check if in recovery mode.
  fn check_in_recovery(&self, _sent_time: Instant) -> bool {
    false
  }

  /// Current congestion window.
  fn congestion_window(&self) -> u64;

  /// Current pacing rate estimated by Congestion Control Algorithm (CCA).
  /// If CCA does not estimate pacing rate, return None.
  fn pacing_rate(&self) -> Option<u64> {
    None
  }

  /// Initial congestion window.
  #[cfg(test)]
  fn initial_window(&self) -> u64;

  /// Minimal congestion window.
  #[cfg(test)]
  fn minimal_window(&self) -> u64;

  /// Congestion stats.
  #[cfg(test)]
  fn stats(&self) -> &CongestionStats;
  fn stats_mut(&mut self) -> &mut CongestionStats;

  fn min_pacing_rate(&self) -> Option<u64> {
    None
  }
}

impl fmt::Debug for dyn CongestionController {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "congestion controller.")
  }
}

/// Build a congestion controller.
pub fn build_congestion_controller(
  conf: &RecoveryConfig,
) -> Box<dyn CongestionController> {
  match conf.congestion_control_algorithm {
    CongestionControlAlgorithm::Cubic => {
      Box::new(Cubic::new(CubicConfig::from(conf)))
    }
    CongestionControlAlgorithm::Bbr => {
      Box::new(Bbr::new(BbrConfig::from(conf)))
    }
    CongestionControlAlgorithm::Bbr3 => {
      Box::new(Bbr3::new(Bbr3Config::from(conf)))
    }
    CongestionControlAlgorithm::Copa => {
      Box::new(Copa::new(CopaConfig::from(conf)))
    }
    CongestionControlAlgorithm::Dummy => {
      Box::new(Dummy::new(DummyConfig::from(conf)))
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::Config;
  use crate::Result;

  #[test]
  fn congestion_control_name() {
    use super::*;

    let cases = [
      ("cubic", Ok(CongestionControlAlgorithm::Cubic)),
      ("Cubic", Ok(CongestionControlAlgorithm::Cubic)),
      ("CUBIC", Ok(CongestionControlAlgorithm::Cubic)),
      ("bbr", Ok(CongestionControlAlgorithm::Bbr)),
      ("Bbr", Ok(CongestionControlAlgorithm::Bbr)),
      ("BBR", Ok(CongestionControlAlgorithm::Bbr)),
      ("bbr3", Ok(CongestionControlAlgorithm::Bbr3)),
      ("Bbr3", Ok(CongestionControlAlgorithm::Bbr3)),
      ("BBR3", Ok(CongestionControlAlgorithm::Bbr3)),
      ("copa", Ok(CongestionControlAlgorithm::Copa)),
      ("Copa", Ok(CongestionControlAlgorithm::Copa)),
      ("COPA", Ok(CongestionControlAlgorithm::Copa)),
      ("dummy", Ok(CongestionControlAlgorithm::Dummy)),
      ("Dummy", Ok(CongestionControlAlgorithm::Dummy)),
      ("DUMMY", Ok(CongestionControlAlgorithm::Dummy)),
      ("cubci", Err(Error::InvalidConfig("unknown".into()))),
    ];

    for (name, algor) in cases {
      assert_eq!(CongestionControlAlgorithm::from_str(name), algor);
    }
  }

  #[test]
  fn congestion_control_build_congestion_controller() -> Result<()> {
    let mut config = Config::new()?;

    let cc = build_congestion_controller(&config.recovery);
    assert_eq!(cc.name(), "BBR");
    assert!(cc.check_in_slow_start());
    assert!(!cc.check_in_recovery(Instant::now()));
    assert_eq!(
      cc.initial_window(),
      config.recovery.initial_congestion_window
        * config.recovery.max_datagram_size as u64
    );
    assert_eq!(
      cc.minimal_window(),
      config.recovery.min_congestion_window
        * config.recovery.max_datagram_size as u64
    );
    assert_eq!(
      cc.congestion_window(),
      cc.minimal_window().max(cc.initial_window())
    );
    assert!(cc.pacing_rate().is_some());
    assert!(cc.min_pacing_rate().is_some());
    assert_eq!(format!("{:?}", cc), "congestion controller.");

    config.set_congestion_control_algorithm(CongestionControlAlgorithm::Bbr);
    let cc = build_congestion_controller(&config.recovery);
    assert_eq!(cc.name(), "BBR");

    config.set_congestion_control_algorithm(CongestionControlAlgorithm::Bbr3);
    let cc = build_congestion_controller(&config.recovery);
    assert_eq!(cc.name(), "BBRv3");

    config.set_congestion_control_algorithm(CongestionControlAlgorithm::Copa);
    let cc = build_congestion_controller(&config.recovery);
    assert_eq!(cc.name(), "COPA");

    Ok(())
  }
}

mod bbr;
mod bbr3;
mod copa;
mod cubic;
mod delivery_rate;
mod dummy;
mod hystart_plus_plus;
mod minmax;
mod pacing;
