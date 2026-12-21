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
use std::time::Duration;

const SMOOTHED_RTT_GAIN: f64 = 0.125;

const MEAN_DEVIATION_GAIN: f32 = 0.25;

const NANOSECONDS_PER_MICROSECOND: u32 = 1_000;

pub struct RttEstimator {
    initial_rtt: Duration,

    latest_rtt: Duration,

    smoothed_rtt: Option<Duration>,

    mean_deviation: Duration,

    min_rtt: Duration,

    max_rtt: Duration,
}

impl RttEstimator {
    pub fn new(initial_rtt: Duration) -> Self {
        Self {
            initial_rtt,
            latest_rtt: initial_rtt,
            smoothed_rtt: None,
            mean_deviation: Duration::ZERO,
            min_rtt: initial_rtt,
            max_rtt: initial_rtt,
        }
    }

    pub fn smoothed_rtt(&self) -> Duration {
        self.smoothed_rtt.unwrap_or(self.initial_rtt)
    }

    pub fn sampled_smoothed_rtt(&self) -> Option<Duration> {
        self.smoothed_rtt
    }

    pub fn initial_rtt(&self) -> Duration {
        self.initial_rtt
    }

    pub fn latest_rtt(&self) -> Duration {
        self.latest_rtt
    }

    pub fn min_rtt(&self) -> Duration {
        self.min_rtt
    }

    pub fn read_sampled_min_rtt(&self) -> Duration {
        if self.smoothed_rtt.is_some() {
            self.min_rtt
        } else {
            Duration::ZERO
        }
    }

    pub fn mean_deviation(&self) -> Duration {
        self.mean_deviation
    }

    pub fn max_rtt(&self) -> Duration {
        self.max_rtt
    }

    pub fn try_set_init_rtt(&mut self, init_rtt: Duration) {
        if self.smoothed_rtt.is_some() {
            return;
        }

        self.initial_rtt = init_rtt;
        self.latest_rtt = init_rtt;
        self.min_rtt = init_rtt;
        self.max_rtt = init_rtt;
    }

    pub fn update(&mut self, ack_delay: Duration, send_delta: Duration) {
        let send_delta = truncate_to_microseconds(send_delta);
        if send_delta.is_zero() {
            return;
        }

        let Some(smoothed_rtt) = self.smoothed_rtt else {
            self.latest_rtt = send_delta;
            self.min_rtt = send_delta;
            self.max_rtt = send_delta;
            self.smoothed_rtt = Some(send_delta);
            self.mean_deviation = truncate_to_microseconds(send_delta / 2);
            return;
        };

        self.min_rtt = cmp::min(self.min_rtt, send_delta);
        self.max_rtt = cmp::max(self.max_rtt, send_delta);
        let rtt_sample = if send_delta > ack_delay && send_delta - self.min_rtt >= ack_delay {
            send_delta - ack_delay
        } else {
            send_delta
        };
        self.latest_rtt = rtt_sample;
        self.mean_deviation =
            blend_mean_deviation(self.mean_deviation, smoothed_rtt.abs_diff(rtt_sample));
        self.smoothed_rtt = Some(
            multiply_rounded(smoothed_rtt, 1.0 - SMOOTHED_RTT_GAIN)
                + multiply_rounded(rtt_sample, SMOOTHED_RTT_GAIN),
        );
    }
}

pub(crate) fn multiply_rounded(duration: Duration, factor: f64) -> Duration {
    Duration::from_micros((duration.as_micros() as f64 * factor).round() as u64)
}

fn blend_mean_deviation(mean_deviation: Duration, deviation: Duration) -> Duration {
    let microseconds = (1.0 - MEAN_DEVIATION_GAIN) * mean_deviation.as_micros() as f32
        + MEAN_DEVIATION_GAIN * deviation.as_micros() as f32;
    Duration::from_micros(microseconds as u64)
}

fn truncate_to_microseconds(duration: Duration) -> Duration {
    Duration::new(
        duration.as_secs(),
        duration.subsec_micros() * NANOSECONDS_PER_MICROSECOND,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time;

    #[test]
    fn initial() {
        let initial_rtt = time::Duration::from_millis(200);
        let r = RttEstimator::new(initial_rtt);
        assert_eq!(r.latest_rtt(), initial_rtt);
        assert_eq!(r.min_rtt(), initial_rtt);
        assert_eq!(r.max_rtt(), initial_rtt);
        assert_eq!(r.mean_deviation(), time::Duration::ZERO);
        assert_eq!(r.smoothed_rtt(), initial_rtt);
        assert_eq!(r.sampled_smoothed_rtt(), None);
        assert_eq!(r.read_sampled_min_rtt(), time::Duration::ZERO);
    }

    #[test]
    fn update() {
        let initial_rtt = time::Duration::from_millis(200);
        let mut r = RttEstimator::new(initial_rtt);

        let initial_rtt_before_sample = time::Duration::from_millis(100);
        r.try_set_init_rtt(initial_rtt_before_sample);
        assert_eq!(r.initial_rtt(), initial_rtt_before_sample);
        assert_eq!(r.latest_rtt(), initial_rtt_before_sample);
        assert_eq!(r.min_rtt(), initial_rtt_before_sample);
        assert_eq!(r.max_rtt(), initial_rtt_before_sample);
        assert_eq!(r.smoothed_rtt(), initial_rtt_before_sample);

        let rtt_sample = time::Duration::from_millis(400);
        let ack_delay = time::Duration::from_millis(100);
        r.update(ack_delay, rtt_sample);
        assert_eq!(r.latest_rtt(), rtt_sample);
        assert_eq!(r.min_rtt(), rtt_sample);
        assert_eq!(r.max_rtt(), rtt_sample);
        assert_eq!(r.mean_deviation(), rtt_sample / 2);
        assert_eq!(r.sampled_smoothed_rtt(), Some(rtt_sample));

        let initial_rtt_after_sample = time::Duration::from_millis(300);
        r.try_set_init_rtt(initial_rtt_after_sample);
        assert_eq!(r.initial_rtt(), initial_rtt_before_sample);
        assert_eq!(r.latest_rtt(), rtt_sample);
        assert_eq!(r.min_rtt(), rtt_sample);
        assert_eq!(r.max_rtt(), rtt_sample);
        assert_eq!(r.mean_deviation(), rtt_sample / 2);
        assert_eq!(r.smoothed_rtt(), rtt_sample);

        let rtt_sample = time::Duration::from_millis(700);
        let ack_delay = time::Duration::from_millis(100);
        r.update(ack_delay, rtt_sample);
        assert_eq!(r.latest_rtt(), time::Duration::from_millis(600));
        assert_eq!(r.min_rtt(), time::Duration::from_millis(400));
        assert_eq!(r.max_rtt(), time::Duration::from_millis(700));
        assert_eq!(r.mean_deviation(), time::Duration::from_millis(200));
        assert_eq!(r.smoothed_rtt(), time::Duration::from_millis(425));

        let rtt_sample = time::Duration::from_millis(225);
        let ack_delay = time::Duration::from_millis(100);
        r.update(ack_delay, rtt_sample);
        assert_eq!(r.latest_rtt(), rtt_sample);
        assert_eq!(r.min_rtt(), time::Duration::from_millis(225));
        assert_eq!(r.max_rtt(), time::Duration::from_millis(700));
        assert_eq!(r.mean_deviation(), time::Duration::from_millis(200));
        assert_eq!(r.smoothed_rtt(), time::Duration::from_millis(400));
    }

    #[test]
    fn samples_follow_the_quiche_microsecond_arithmetic() {
        let mut r = RttEstimator::new(time::Duration::from_millis(100));
        let mut outcomes = Vec::new();
        for send_delta in [
            time::Duration::from_nanos(999),
            time::Duration::from_nanos(1_001_999),
            time::Duration::from_micros(2_000),
            time::Duration::from_micros(4),
        ] {
            r.update(time::Duration::ZERO, send_delta);
            outcomes.push((
                r.sampled_smoothed_rtt(),
                r.mean_deviation(),
                r.latest_rtt(),
                r.min_rtt(),
            ));
        }

        assert_eq!(
            outcomes,
            [
                (
                    None,
                    time::Duration::ZERO,
                    time::Duration::from_millis(100),
                    time::Duration::from_millis(100)
                ),
                (
                    Some(time::Duration::from_micros(1_001)),
                    time::Duration::from_micros(500),
                    time::Duration::from_micros(1_001),
                    time::Duration::from_micros(1_001)
                ),
                (
                    Some(time::Duration::from_micros(1_126)),
                    time::Duration::from_micros(624),
                    time::Duration::from_micros(2_000),
                    time::Duration::from_micros(1_001)
                ),
                (
                    Some(time::Duration::from_micros(986)),
                    time::Duration::from_micros(748),
                    time::Duration::from_micros(4),
                    time::Duration::from_micros(4)
                ),
            ],
            "RttStats::UpdateRtt ignores a send_delta of zero microseconds, starts mean_deviation_ at half the first sample, then adds kBeta of the deviation to kOneMinusBeta of mean_deviation_ in float and truncates, and rounds kOneMinusAlpha * smoothed_rtt_ and kAlpha * rtt_sample each with llround"
        );
    }

    #[test]
    fn the_ack_delay_is_subtracted_only_when_the_sample_stays_at_or_above_the_minimum() {
        let mut r = RttEstimator::new(time::Duration::from_millis(100));
        r.update(
            time::Duration::from_millis(30),
            time::Duration::from_millis(150),
        );
        let first_sample = r.latest_rtt();
        r.update(
            time::Duration::from_millis(30),
            time::Duration::from_millis(200),
        );
        let second_sample = r.latest_rtt();
        r.update(
            time::Duration::from_millis(60),
            time::Duration::from_millis(190),
        );
        let third_sample = r.latest_rtt();
        r.update(
            time::Duration::from_millis(300),
            time::Duration::from_millis(250),
        );

        assert_eq!(
            [first_sample, second_sample, third_sample, r.latest_rtt()],
            [
                time::Duration::from_millis(150),
                time::Duration::from_millis(170),
                time::Duration::from_millis(190),
                time::Duration::from_millis(250),
            ],
            "RttStats::UpdateRtt takes min_rtt_ from the raw send_delta, including the first one, and subtracts ack_delay only when the send_delta exceeds it and stays at least ack_delay above min_rtt_"
        );
    }
}
