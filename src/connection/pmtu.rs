// Copyright (c) 2024 The TQUIC Authors.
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

use crate::connection::constants::pmtu::*;
use std::cmp;

/// A simple implementation for Packetization Layer Path MTU Discovery for
/// Datagram Transports.
/// See RFC 9000 Section 14.3 and RFC 8899
#[derive(Default)]
pub(super) struct Dplpmtud {
  /// Whether a new probe packet should be sent.
  should_probe: bool,

  /// The current path MTU.
  current_size: usize,

  /// The size of the current probe packet, which is awaiting confirmation by
  /// an acknowledgment.
  probe_size: Option<usize>,

  /// The number of successive unsuccessful probe packets that have been sent.
  /// Each time a probe packet is acknowledged, the value is set to zero.
  probe_count: u8,

  /// The size of last probe packet which is declared as lost.
  failed_size: usize,

  /// It corresponds to the maximum datagram size.
  max_pmtu: usize,
}

impl Dplpmtud {
  /// Whether it is an IPv6 path.
  pub(super) fn new(
    should_probe: bool,
    limit: Option<usize>,
    is_ipv6: bool,
  ) -> Self {
    let max_pmtu = limit.unwrap_or(if is_ipv6 {
      MAX_PACKET_SIZE_IPV6
    } else {
      MAX_PACKET_SIZE_IPV4
    });

    Self {
      should_probe: should_probe
        && max_pmtu > crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE,
      current_size: crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE.min(max_pmtu),
      probe_size: None,
      max_pmtu,
      ..Self::default()
    }
  }

  pub(super) fn send_buffer_size(&self, limit: usize) -> usize {
    let size = if self.should_probe {
      self
        .probe_size
        .unwrap_or_else(|| self.cal_probe_size(limit))
    } else {
      self.current_size
    };

    size.max(self.current_size).min(limit).max(1200)
  }

  pub(super) fn apply_peer_limit(&mut self, limit: usize) {
    self.current_size = self.current_size.min(limit);
    if self.current_size == limit {
      self.should_probe = false;
      self.probe_size = None;
      self.probe_count = 0;
    }
  }

  /// Return whether a PMTU probe should be scheduled
  pub(super) fn check_probe_required(&self) -> bool {
    self.should_probe
  }

  /// Return the current size of probe packet
  pub(super) fn get_probe_size(
    &mut self,
    peer_max_udp_payload: usize,
  ) -> usize {
    self.apply_peer_limit(peer_max_udp_payload);
    if !self.should_probe {
      return self.current_size;
    }
    if let Some(probe_size) = self.probe_size {
      let limited = probe_size.min(peer_max_udp_payload);
      self.probe_size = Some(limited);
      return limited;
    }

    let probe_size = self.cal_probe_size(peer_max_udp_payload);
    self.probe_size = Some(probe_size);
    probe_size
  }

  /// Return the current validated PMTU
  pub(super) fn get_current_size(&self) -> usize {
    self.current_size
  }

  /// Handle sent event of PMTU probe
  pub(super) fn on_pmtu_probe_sent(&mut self, _pkt_size: usize) {
    self.should_probe = false;
  }

  /// Handle acknowledgement of PMTU probe
  pub(super) fn on_pmtu_probe_acked(
    &mut self,
    pkt_size: usize,
    peer_max_udp_payload: usize,
  ) {
    self.current_size =
      cmp::max(self.current_size, pkt_size).min(peer_max_udp_payload);
    self.probe_count = 0;
    self.probe_size = Some(self.cal_probe_size(peer_max_udp_payload));
    self.should_probe = !self.check_finish(peer_max_udp_payload);
  }

  /// Handle loss of PMTU probe
  pub(super) fn on_pmtu_probe_lost(
    &mut self,
    pkt_size: usize,
    peer_max_udp_payload: usize,
  ) {
    self.apply_peer_limit(peer_max_udp_payload);
    if Some(pkt_size) != self.probe_size {
      return;
    }

    self.probe_count += 1;
    if self.probe_count < MAX_PROBE_COUNT {
      self.should_probe = true;
      return;
    }

    self.failed_size = pkt_size;
    self.probe_size = Some(self.cal_probe_size(peer_max_udp_payload));
    self.probe_count = 0;
    self.should_probe = !self.check_finish(peer_max_udp_payload);
  }

  /// Calculate the size of probe packet
  fn cal_probe_size(&self, peer_max_udp_payload: usize) -> usize {
    let mtu_ceiling = self.cal_mtu_ceiling(peer_max_udp_payload);

    // Try the largest ethernet MTU immediately
    if self.failed_size == 0 && mtu_ceiling < 1500 {
      return mtu_ceiling;
    }

    // Pick the half-way point
    (self.current_size + mtu_ceiling) / 2
  }

  /// Calculate the upper limit of probe size
  fn cal_mtu_ceiling(&self, peer_max_udp_payload: usize) -> usize {
    let mut mtu_ceiling = if self.failed_size > 0 {
      self.failed_size
    } else {
      self.max_pmtu
    };
    if mtu_ceiling > peer_max_udp_payload {
      mtu_ceiling = peer_max_udp_payload;
    }
    mtu_ceiling
  }

  /// Check whether PMTU discovery should be stopped
  fn check_finish(&self, peer_max_udp_payload: usize) -> bool {
    let mtu_ceiling = self.cal_mtu_ceiling(peer_max_udp_payload);
    self.current_size >= mtu_ceiling
      || self.current_size as f64 / mtu_ceiling as f64 >= 0.99
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn dplpmtud_default() {
    let d = Dplpmtud::new(false, Some(1500), true);
    assert!(!d.check_probe_required());
    assert_eq!(d.get_current_size(), crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE);

    let mut d = Dplpmtud::new(true, Some(1500), false);
    let peer_max_udp_payload = 1400;
    assert!(d.check_probe_required());
    assert_eq!(d.get_current_size(), crate::DEFAULT_SEND_UDP_PAYLOAD_SIZE);
    assert_eq!(d.get_probe_size(peer_max_udp_payload), peer_max_udp_payload);
  }

  #[test]
  fn peer_limit_caps_cached_and_acknowledged_probes() {
    let mut discovery = Dplpmtud::new(true, Some(1472), false);
    let previous = discovery.get_probe_size(1472);
    assert_eq!(discovery.get_probe_size(1200), 1200);
    discovery.on_pmtu_probe_acked(previous, 1200);
    assert_eq!(discovery.get_current_size(), 1200);
    assert!(!discovery.check_probe_required());
  }

  #[test]
  fn a_peer_limit_at_the_current_size_stops_pending_probes() {
    for limit in [1200, 1250] {
      let mut discovery = Dplpmtud::new(true, Some(9000), false);
      let requested = discovery.get_probe_size(9000);
      assert_eq!(discovery.get_probe_size(limit), limit);
      assert!(!discovery.check_probe_required());
      discovery.on_pmtu_probe_lost(requested, limit);
      assert!(!discovery.check_probe_required());
      assert_eq!(discovery.get_current_size(), limit);
    }
  }

  #[test]
  fn send_buffer_tracks_the_current_size_and_next_probe() {
    let disabled = Dplpmtud::new(false, Some(65527), false);
    assert_eq!(
      disabled.send_buffer_size(65527),
      disabled.get_current_size()
    );

    let mut discovery = Dplpmtud::new(true, Some(65527), false);
    let needed = discovery.send_buffer_size(65527);
    assert!(needed < 65527);
    assert_eq!(discovery.get_probe_size(65527), needed);
    discovery.on_pmtu_probe_sent(needed);
    assert_eq!(
      discovery.send_buffer_size(65527),
      discovery.get_current_size()
    );
    discovery.on_pmtu_probe_lost(needed, 65527);
    assert_eq!(discovery.send_buffer_size(65527), needed);
  }

  #[test]
  fn explicit_datagram_limit_disables_larger_probes() {
    for limit in [1200, 1250] {
      for is_ipv6 in [true, false] {
        let discovery = Dplpmtud::new(true, Some(limit), is_ipv6);
        assert_eq!(discovery.send_buffer_size(65527), limit);
        assert_eq!(discovery.get_current_size(), limit);
        assert!(!discovery.check_probe_required());
      }
    }
  }

  #[test]
  fn dplpmtud_max() {
    let mut d = Dplpmtud::new(true, None, false);
    let peer_max_udp_payload = 60000;
    assert!(d.check_probe_required());

    // Fake sending a PMTU probe
    let probe_size = d.get_probe_size(peer_max_udp_payload);
    d.on_pmtu_probe_sent(probe_size);
    assert!(!d.check_probe_required());

    // Fake receiving its acknowledgement
    d.on_pmtu_probe_acked(probe_size, peer_max_udp_payload);
    assert_eq!(d.get_current_size(), 1472);
    assert!(!d.check_probe_required());
  }

  #[test]
  fn dplpmtud_min() {
    let mut d = Dplpmtud::new(true, None, true);
    let peer_max_udp_payload = 60000;
    assert!(d.check_probe_required());

    for _i in 0..10 {
      let probe_size = d.get_probe_size(peer_max_udp_payload);

      // Fake failing to probe with size `probe_size`
      for _i in 0..MAX_PROBE_COUNT {
        // Fake sending a PMTU probe
        d.on_pmtu_probe_sent(probe_size);
        // Fake lost the PMTU porbe
        d.on_pmtu_probe_lost(probe_size, peer_max_udp_payload);
      }
      assert_eq!(d.failed_size, probe_size);

      if !d.check_probe_required() {
        break;
      }
    }

    assert_eq!(d.get_current_size(), 1250);
    assert!(!d.check_probe_required());
  }

  #[test]
  fn dplpmtud_mid() {
    let mut d = Dplpmtud::new(true, None, true);
    let peer_max_udp_payload = 60000;
    assert!(d.check_probe_required());

    let pmtu = 1350;
    for _i in 0..10 {
      let probe_size = d.get_probe_size(peer_max_udp_payload);

      if probe_size > pmtu {
        for _i in 0..MAX_PROBE_COUNT {
          d.on_pmtu_probe_sent(probe_size);
          d.on_pmtu_probe_lost(probe_size, peer_max_udp_payload);
        }
        assert_eq!(d.failed_size, probe_size);
      } else {
        d.on_pmtu_probe_sent(probe_size);
        d.on_pmtu_probe_acked(probe_size, peer_max_udp_payload);
        assert_eq!(d.get_current_size(), probe_size);
      }

      if !d.check_probe_required() {
        break;
      }
    }

    assert_eq!(d.get_current_size(), 1338);
    assert!(!d.check_probe_required());
  }
}
