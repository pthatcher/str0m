//! Clean-room congestion window pushback controller (`MIT OR Apache-2.0`).
//!
//! Tracks bytes currently in flight across TWCC-acknowledged packets and derives:
//! - A `max_data_in_flight` ceiling for [`LeakyBucketPacer`] so bursts cannot overflow
//!   bottleneck drop-tail queues.
//! - A pushed-back target bitrate when in-flight bytes exceed the BDP window.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::rtp_::{Bitrate, DataSize, TwccSeq};

/// Minimum congestion window in bytes (10 MTU-sized packets) so startup probing never stalls.
const MIN_DATA_WINDOW_BYTES: f64 = 12_000.0;

/// Minimum pushed-back target bitrate floor.
const MIN_PUSHBACK_BITRATE: Bitrate = Bitrate::kbps(30);

/// Default RTT before the first feedback measurement (seconds).
const INITIAL_RTT_SECS: f64 = 0.05;

/// Default feedback interval before the second feedback report (seconds).
const INITIAL_FB_INTERVAL_SECS: f64 = 0.05;

struct InFlightEntry {
    seq: TwccSeq,
    sent_at: Instant,
    size: usize,
}

/// Tracks in-flight bytes and computes CWND pushback for send-side BWE.
pub(crate) struct CongestionWindowPushbackController {
    in_flight: VecDeque<InFlightEntry>,
    bytes_in_flight: usize,
    highest_acked_seq: Option<TwccSeq>,
    s_rtt_secs: f64,
    has_rtt: bool,
    fb_interval_secs: f64,
    last_feedback_time: Option<Instant>,
    last_send_time: Option<Instant>,
    active: bool,
}

impl CongestionWindowPushbackController {
    pub fn new() -> Self {
        Self {
            in_flight: VecDeque::new(),
            bytes_in_flight: 0,
            highest_acked_seq: None,
            s_rtt_secs: INITIAL_RTT_SECS,
            has_rtt: false,
            fb_interval_secs: INITIAL_FB_INTERVAL_SECS,
            last_feedback_time: None,
            last_send_time: None,
            active: false,
        }
    }

    pub fn on_packet_sent(&mut self, seq: TwccSeq, size: DataSize, now: Instant) {
        let bytes = size.as_bytes_usize();
        if bytes == 0 {
            return;
        }
        self.active = true;
        self.in_flight.push_back(InFlightEntry {
            seq,
            sent_at: now,
            size: bytes,
        });
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
        self.last_send_time = Some(now);
    }

    pub fn on_feedback(
        &mut self,
        max_acked_seq: Option<TwccSeq>,
        rtt_sample: Option<Duration>,
        now: Instant,
    ) {
        self.age_out(now);

        if let Some(prev) = self.last_feedback_time {
            let dt = now.saturating_duration_since(prev).as_secs_f64();
            if dt > 0.001 && dt < 0.5 {
                self.fb_interval_secs = (0.8 * self.fb_interval_secs + 0.2 * dt).clamp(0.005, 0.06);
            }
        }
        self.last_feedback_time = Some(now);

        if let Some(rtt) = rtt_sample {
            let rtt_s = rtt.as_secs_f64().clamp(0.002, 2.0);
            if !self.has_rtt {
                self.s_rtt_secs = rtt_s;
                self.has_rtt = true;
            } else {
                self.s_rtt_secs = 0.875 * self.s_rtt_secs + 0.125 * rtt_s;
            }
        }

        let Some(new_high) = max_acked_seq else {
            return;
        };
        let advanced = self.highest_acked_seq.is_none_or(|prev| new_high > prev);
        if !advanced {
            return;
        }
        self.highest_acked_seq = Some(new_high);

        while let Some(front) = self.in_flight.front() {
            if front.seq <= new_high {
                if let Some(pkt) = self.in_flight.pop_front() {
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                }
            } else {
                break;
            }
        }
    }

    pub fn handle_timeout(&mut self, now: Instant) {
        self.age_out(now);
    }

    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    /// Maximum bytes allowed in flight for the given target bitrate.
    ///
    /// Returns `None` if no packets have been tracked yet or when stall-recovery
    /// permits a single probe packet after prolonged send silence.
    pub fn max_data_in_flight(&self, target_bitrate: Bitrate, now: Instant) -> Option<usize> {
        if !self.active {
            return None;
        }

        let window_bytes = self.data_window_bytes(target_bitrate) as usize;
        if self.bytes_in_flight >= window_bytes {
            let stall_threshold = Duration::from_secs_f64(self.s_rtt_secs.max(0.05));
            let stalled = self
                .last_send_time
                .is_some_and(|t| now.saturating_duration_since(t) >= stall_threshold);
            if stalled {
                return None;
            }
        }

        Some(window_bytes)
    }

    /// Adjust the encoder target bitrate downward when bytes in flight exceed the window.
    pub fn pushback_target_rate(&self, target_bitrate: Bitrate) -> Bitrate {
        if !self.active {
            return target_bitrate;
        }
        let window = self.data_window_bytes(target_bitrate);
        let bif = self.bytes_in_flight as f64;
        if bif <= window {
            return target_bitrate;
        }
        let ratio = (window / bif).clamp(0.25, 1.0);
        (target_bitrate * ratio).max(MIN_PUSHBACK_BITRATE)
    }

    fn data_window_bytes(&self, target_bitrate: Bitrate) -> f64 {
        let time_window = (2.0 * self.s_rtt_secs + 1.5 * self.fb_interval_secs).clamp(0.15, 0.35);
        let bdp_bytes = target_bitrate.as_f64() * time_window / 8.0;
        bdp_bytes.max(MIN_DATA_WINDOW_BYTES)
    }

    fn age_out(&mut self, now: Instant) {
        let max_age = Duration::from_secs_f64((4.0 * self.s_rtt_secs).max(0.5));
        while let Some(front) = self.in_flight.front() {
            if now.saturating_duration_since(front.sent_at) >= max_age {
                if let Some(pkt) = self.in_flight.pop_front() {
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                }
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn tracks_in_flight_and_pushes_back_when_exceeding_window() {
        let start = Instant::now();
        let mut cwnd = CongestionWindowPushbackController::new();
        let rate = Bitrate::mbps(1);

        // Inactive before any packet is sent.
        assert_eq!(cwnd.max_data_in_flight(rate, start), None);
        assert_eq!(cwnd.pushback_target_rate(rate), rate);

        // Send 20 x 1200B = 24,000B (exceeds 1 Mbps * 175ms / 8 = 21,875B).
        for i in 1..=20u64 {
            cwnd.on_packet_sent(i.into(), DataSize::bytes(1200), start);
        }
        assert_eq!(cwnd.bytes_in_flight(), 24_000);
        let limit = cwnd.max_data_in_flight(rate, start).expect("active limit");
        assert!(limit < 24_000, "limit {limit} should be below 24000");

        let pushed = cwnd.pushback_target_rate(rate);
        assert!(pushed < rate, "pushed {pushed} should be below {rate}");

        // Acking all 20 packets clears in_flight and restores target rate.
        cwnd.on_feedback(
            Some(20u64.into()),
            Some(Duration::from_millis(40)),
            start + Duration::from_millis(40),
        );
        assert_eq!(cwnd.bytes_in_flight(), 0);
        assert_eq!(cwnd.pushback_target_rate(rate), rate);
    }

    #[test]
    fn stall_recovery_releases_after_rtt_silence() {
        let start = Instant::now();
        let mut cwnd = CongestionWindowPushbackController::new();
        let rate = Bitrate::kbps(500);
        for i in 1..=15u64 {
            cwnd.on_packet_sent(i.into(), DataSize::bytes(1200), start);
        }
        assert!(cwnd.max_data_in_flight(rate, start).is_some());
        // After >= 50ms with no send, stall recovery temporarily allows a probe packet.
        assert_eq!(
            cwnd.max_data_in_flight(rate, start + Duration::from_millis(60)),
            None
        );
    }
}
