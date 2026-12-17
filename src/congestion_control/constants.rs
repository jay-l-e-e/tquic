pub(crate) mod bbr {
  use std::time::Duration;

  /// BtlBwFilterLen: A constant specifying the length of the BBR.BtlBw max
  /// filter window for BBR.BtlBwFilter, BtlBwFilterLen is `10` packet-timed
  /// round trips.
  pub(crate) const BTLBW_FILTER_LEN: u64 = 10;

  /// RTpropFilterLen: A constant specifying the length of the RTProp min
  /// filter window, RTpropFilterLen is `10` secs.
  pub(crate) const RTPROP_FILTER_LEN: Duration = PROBE_RTT_INTERVAL;

  /// BBRHighGain: A constant specifying the minimum gain value that will
  /// allow the sending rate to double each round (`2/ln(2)` ~= `2.89`), used
  /// in Startup mode for both BBR.pacing_gain and BBR.cwnd_gain.
  pub(crate) const HIGH_GAIN: f64 = 2.89;

  /// Bandwidth growth rate before pipe got filled.
  pub(crate) const BTLBW_GROWTH_RATE: f64 = 0.25;

  /// Max count of full bandwidth reached, before pipe is supposed to be filled.
  /// This three-round threshold was validated by YouTube experimental data.
  pub(crate) const FULL_BW_COUNT_THRESHOLD: u64 = 3;

  /// BBRGainCycleLen: the number of phases in the BBR ProbeBW gain cycle:
  /// 8.
  pub(crate) const GAIN_CYCLE_LEN: usize = 8;

  /// Pacing Gain Cycles. Each phase normally lasts for roughly BBR.RTprop.
  pub(crate) const PACING_GAIN_CYCLE: [f64; GAIN_CYCLE_LEN] =
    [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

  /// ProbeRTTInterval: A constant specifying the minimum time interval
  /// between ProbeRTT states: 10 secs.
  pub(crate) const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(10);

  /// ProbeRTTDuration: A constant specifying the minimum duration for
  /// which ProbeRTT state holds inflight to BBRMinPipeCwnd or fewer
  /// packets: 200 ms.
  pub(crate) const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);

  /// Pacing rate threshold for select different send quantum. Default `1.2Mbps`.
  pub(crate) const SEND_QUANTUM_THRESHOLD_PACING_RATE: u64 = 1_200_000 / 8;
}

pub(crate) mod bbr3 {
  use std::time::Duration;

  /// A constant specifying the minimum gain value
  /// for calculating the pacing rate that will allow the sending rate to
  /// double each round (`4*ln(2)` ~= `2.77`) [BBRStartupPacingGain]; used in
  /// Startup mode for BBR.pacing_gain.
  pub(crate) const STARTUP_PACING_GAIN: f64 = 2.77;

  /// The static discount factor of `1%` used to scale BBR.bw to produce BBR.pacing_rate.
  pub(crate) const PACING_MARGIN_PERCENT: f64 = 0.01;

  /// BBRLossThresh: The maximum tolerated per-round-trip packet loss rate when probing
  /// for bandwidth (the default is `2%`).
  pub(crate) const LOSS_THRESH: f64 = 0.02;

  /// Exit STARTUP if number of loss marking events in a Recovery round is >= N,
  /// and loss rate is higher than bbr_loss_thresh. Disabled if `0`.
  // Default to `6` rather than `8`, According to BBRv3 performance tuning in
  // <https://datatracker.ietf.org/meeting/117/materials/slides-117-ccwg-bbrv3-algorithm-bug-fixes-and-public-internet-deployment-00>.
  pub(crate) const FULL_LOSS_COUNT: u64 = 6;

  /// BBRBeta: The default multiplicative decrease to make upon each round trip during
  /// which the connection detects packet loss (the value is `0.7`).
  pub(crate) const BETA: f64 = 0.7;

  /// BBRHeadroom: The multiplicative factor to apply to BBR.inflight_hi when attempting
  /// to leave free headroom in the path (e.g. free space in the bottleneck buffer or
  /// free time slots in the bottleneck link) that can be used by cross traffic (the value
  /// is `0.85`).
  pub(crate) const HEADROOM: f64 = 0.85;

  /// BBRMinPipeCwnd: The minimal cwnd value BBR targets, to allow pipelining with TCP
  /// endpoints that follow an "ACK every other packet" delayed-ACK policy: 4 * SMSS.
  pub(crate) const MIN_PIPE_CWND_IN_SMSS: u64 = 4;

  /// BBRExtraAckedFilterLen = The window length of the BBR.ExtraACKedFilter max filter window.
  /// Default to 10 (in units of packet-timed round trips).
  pub(crate) const EXTRA_ACKED_FILTER_LEN: u64 = 10;

  /// MinRTTFilterLen: A constant specifying the length of the BBR.min_rtt min filter window,
  /// MinRTTFilterLen is `10` secs.
  pub(crate) const MIN_RTT_FILTER_LEN: Duration = Duration::from_secs(10);

  /// ProbeRTTDuration: A constant specifying the minimum duration for which ProbeRTT state
  /// holds inflight to BBRMinPipeCwnd or fewer packets: `200 ms`.
  pub(crate) const PROBE_RTT_DURATION: Duration = Duration::from_millis(200);

  /// ProbeRTTInterval: A constant specifying the minimum time interval between ProbeRTT states: `5` secs.
  pub(crate) const PROBE_RTT_INTERVAL: Duration = Duration::from_secs(5);

  /// Max count of full bandwidth reached, before pipe is supposed to be filled.
  /// This three-round threshold was validated by YouTube experimental data.
  pub(crate) const FULL_BW_COUNT_THRESHOLD: u64 = 3;

  /// Bandwidth growth rate before pipe got filled. (Percentage)
  pub(crate) const FULL_BW_GROWTH_RATE: f64 = 0.25;

  /// Max number of packet-timed rounds to wait before probing for bandwidth.
  /// See <https://www.ietf.org/archive/id/draft-cardwell-iccrg-bbr-congestion-control-02.html#name-time-scale-for-bandwidth-pr>.
  //
  // If we want to tolerate 1% random loss per round, and not have this cut our
  // inflight too much, we must probe for bw periodically on roughly this scale.
  // If low, limits Reno/CUBIC coexistence; if high, limits loss tolerance.
  // We aim to be fair with Reno/CUBIC up to a BDP of at least:
  //  `BDP = 25Mbps * .030sec /(1514bytes) = 61.9 packets`
  pub(crate) const PROBE_BW_MAX_ROUNDS: u64 = 63;

  // Max amount of randomness to inject in round counting for Reno-coexistence.
  pub(crate) const PROBE_BW_RAND_ROUNDS: u64 = 2;

  /// Lower bound of ProbeBW time scale.
  /// See <https://www.ietf.org/archive/id/draft-cardwell-iccrg-bbr-congestion-control-02.html#name-design-considerations-for-c>
  pub(crate) const PROBE_BW_MIN_WAIT_TIME_IN_MSEC: u64 = 2000;

  /// Upper bound of ProbeBW time scale.
  /// See <https://www.ietf.org/archive/id/draft-cardwell-iccrg-bbr-congestion-control-02.html#name-design-considerations-for-c>.
  pub(crate) const PROBE_BW_MAX_WAIT_TIME_IN_MSEC: u64 = 3000;

  /// Pacing rate threshold for select different send quantum. Default `1.2Mbps`.
  /// See <https://www.ietf.org/archive/id/draft-cardwell-iccrg-bbr-congestion-control-02.html#name-send-quantum-bbrsend_quantu>.
  pub(crate) const SEND_QUANTUM_THRESHOLD_PACING_RATE: u64 = 1_200_000 / 8;
}

pub(crate) mod copa {
  use std::time::Duration;

  /// Delta: determines how much to weigh delay compared to throughput.
  pub const COPA_DELTA: f64 = 0.04;

  /// Max count while cwnd grows with the same direction. Speed up if
  /// the count exceeds threshold.
  pub(crate) const SPEED_UP_THRESHOLD: u64 = 3;

  /// Default standing rtt filter length.
  pub(crate) const STANDING_RTT_FILTER_WINDOW: Duration =
    Duration::from_millis(100);

  /// Default min rtt filter length.
  pub(crate) const MIN_RTT_FILTER_WINDOW: Duration = Duration::from_secs(10);

  /// Pacing gain to cope with ack compression.
  pub(crate) const PACING_GAIN: u64 = 2;

  /// Delay oscillation rate to check if queueing delay is nearly empty:
  /// queueing_delay < 0.1 * (Rtt_max - Rtt_min)
  /// Where Rtt_max and Rtt_min is the max and min RTT in the last 4 rounds.
  #[cfg(test)]
  pub(crate) const DELAY_OSCILLATION_THRESHOLD: f64 = 0.1;

  /// Max loss rate in one round. If the loss rate exceeds the threshold, switch
  /// the mode to competitive mode.
  pub(crate) const LOSS_RATE_THRESHOLD: f64 = 0.1;
}

pub(crate) mod cubic {

  /// Cubic constant C.
  ///
  /// Constant that determines the aggressiveness of CUBIC in competing with
  /// other congestion control algorithms in high-BDP networks. Default to 0.4.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
  pub(crate) const C: f64 = 0.4;

  /// Cubic constant beta.
  ///
  /// Beta_cubic is the CUBIC multiplication decrease factor, that
  /// is, when a congestion event is detected, CUBIC reduces its cwnd to
  /// W_cubic(0) = W_max * beta_cubic. Default to 0.7.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
  pub(crate) const BETA: f64 = 0.7;

  /// Cubic constant alpha.
  ///
  /// CUBIC additive increase factor used in the Reno-friendly region.
  /// Default to 3 * (1 - beta) / (1 + beta)
  /// as <https://www.rfc-editor.org/rfc/rfc9438.html#Reno-friendly>.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9438.html#name-constants-of-interest>.
  pub(crate) const ALPHA: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);
}

pub(crate) mod hystart_plus_plus {
  use std::time::Duration;

  /// Tuning constants. Lower bound of the delay increase sensitivity.
  ///
  /// Smaller values of `MIN_RTT_THRESH` may cause spurious exits from slow start.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub(crate) const MIN_RTT_THRESH: Duration = Duration::from_millis(4);

  /// Tuning constants. Upper bound of the delay increase sensitivity.
  ///
  /// Larger values of `MAX_RTT_THRESH` may result in slow start not exiting until loss is
  /// encountered for connections on large RTT paths.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub(crate) const MAX_RTT_THRESH: Duration = Duration::from_millis(16);

  /// Tuning constants. A fraction of RTT to compute the delay threshold.
  ///
  /// A smaller value would mean a larger threshold and thus less sensitivity to delay
  /// increase, and vice versa.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub(crate) const MIN_RTT_DIVISOR: u32 = 8;

  /// Tuning constants. The least sample counts in one round.
  ///
  /// Using lower values of `N_RTT_SAMPLE` will lower the accuracy of the measured RTT for
  /// the round; higher values will improve accuracy at the cost of more processing.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub const N_RTT_SAMPLE: u32 = 8;

  /// Tuning constants. A divisor factor to make slow start less aggressive.
  ///
  /// MUST be at least `2`.
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub const CSS_GROWTH_DIVISOR: u32 = 4;

  /// Tuning constants. The max lasting rounds in Conservative Slow Start (CSS).
  ///
  /// Smaller values may miss detecting jitter, and larger values may limit performance.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub const CSS_ROUNDS: u32 = 5;

  /// Tuning constants. The max congestion window growth in MSS.
  ///
  /// `L` values smaller than infinity may suffer performance problems due to slow cwnd growth in
  /// high-speed networks. For non-paced implementations, `L` values smaller than `8` may suffer
  /// performance problems due to slow cwnd growth in high-speed networks; `L` values larger than
  /// `8` may cause an increase in burstiness and thereby loss rates, and result in poor performance.
  ///
  /// See <https://www.rfc-editor.org/rfc/rfc9406.html#name-tuning-constants-and-other->.
  pub(crate) const HYSTART_L: u32 = 64;
}

pub(crate) mod pacing {
  #[cfg(test)]
  use std::time::Duration;

  /// The pacing granurality in milliseconds
  ///
  /// Packet is sendable if it can be sent out in a gralarity
  /// from now, or it should be blocked
  #[cfg(test)]
  pub(crate) const PACING_GRANULARITY: Duration = Duration::from_millis(1);

  /// The lower bound of burst packet number.
  ///
  /// A lower bound is necessary to enable GSO and to avoid extremely small capacity.
  pub(crate) const MIN_BURST_PACKET_NUM: u64 = 10;

  /// The upper bound of burst packet number.
  ///
  /// Used to restrict capacity. An extremely large capacity is meaningless.
  pub(crate) const MAX_BURST_PACKET_NUM: u64 = 128;
}
