//! Clean-room Self-Clocked Rate Adaptation for Multimedia v2 (SCReAM v2).
//!
//! Implemented strictly from the public IETF specifications under `MIT OR Apache-2.0`:
//! - `draft-johansson-ccwg-rfc8298bis-screamv2-04`
//! - RFC 9330 (L4S ECN architecture)
//! - RFC 6817 (LEDBAT base one-way delay estimation)
//! - RFC 6298 (Smoothed RTT estimation)

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::bwe::{BweController, BwePacingConfig, BwePacketFeedback};
use crate::rtp_::Bitrate;

/// Maximum segment size assumed by SCReAM v2 (bytes, Section 4.2.2).
const MSS: f64 = 1000.0;

/// Minimum reference window (bytes, Section 4.2.2).
const MIN_REF_WND: f64 = 3000.0;

/// Minimum queue delay target (seconds, Section 4.2.2).
const QDELAY_TARGET_LO: f64 = 0.06;

/// Maximum queue delay target for competing loss-based flows (seconds, Section 4.2.2).
const QDELAY_TARGET_HI: f64 = 0.40;

/// Slow-attack EWMA factor for `qdelay_avg` (Section 4.2.1.4).
const QDELAY_AVG_G: f64 = 0.25;

/// EWMA factor for L4S CE fraction `l4s_alpha` (Section 4.2.1.3, tuned for 50 ms TWCC).
const L4S_AVG_G: f64 = 1.0 / 8.0;

/// Reference window scale factor on congestion loss (Section 4.2.2).
const BETA_LOSS: f64 = 0.7;

/// Gentler reference window scale factor for isolated random wireless loss on an empty queue.
const BETA_WIRELESS_LOSS: f64 = 0.95;

/// Extra headroom for `ref_wnd` growth relative to `max_bytes_in_flight` (Section 4.2.2).
const BYTES_IN_FLIGHT_HEAD_ROOM: f64 = 2.0;

/// RTTs after congestion before full multiplicative increase resumes (Section 4.2.2).
const POST_CONGESTION_DELAY_RTT: f64 = 100.0;

/// Multiplicative increase factor per RTT (Section 4.2.2).
const MUL_INCREASE_FACTOR: f64 = 0.02;

/// Virtual RTT for Prague-style RTT fairness (seconds, Section 4.2.2).
const VIRTUAL_RTT: f64 = 0.025;

/// Minimum pacing bitrate (bps, Section 4.3.3).
const RATE_PACE_MIN_BPS: f64 = 50_000.0;

/// Pacing headroom above `target_bitrate` (Section 4.3.3).
const PACKET_PACING_HEADROOM: f64 = 1.20;

/// Tighter pacing headroom when queue delay is elevated or L4S is active.
const PACKET_PACING_HEADROOM_CONGESTED: f64 = 1.05;

/// Estimated per-packet overhead (bytes, Section 4.4).
const PACKET_OVERHEAD: f64 = 20.0;

/// Bytes-in-flight ratio threshold for target bitrate compensation (Section 4.4).
const BYTES_IN_FLIGHT_LIMIT: f64 = 1.0;

/// Maximum divisor for bytes-in-flight target bitrate compensation (Section 4.4).
const BYTES_IN_FLIGHT_LIMIT_COMPENSATION: f64 = 2.0;

/// Default initial smoothed RTT before the first feedback report (seconds).
const INITIAL_SRTT: f64 = 0.05;

/// Default minimum target bitrate floor.
const DEFAULT_MIN_BITRATE: Bitrate = Bitrate::kbps(50);

/// Default maximum target bitrate ceiling.
const DEFAULT_MAX_BITRATE: Bitrate = Bitrate::mbps(50);

/// Periodic maintenance timeout interval for aging in-flight state and stall recovery.
const TIMEOUT_INTERVAL: Duration = Duration::from_millis(25);

/// Number of 1-second buckets kept for LEDBAT base one-way delay (RFC 6817).
const BASE_OWD_WINDOW_SECS: usize = 60;

/// Maximum normalized qdelay history length for variance calculation (Section 4.2.1.4.1).
const QDELAY_NORM_HISTORY_LEN: usize = 200;

/// Short window length for normalized qdelay average (Section 4.2.1.4.1).
const QDELAY_NORM_AVG_LEN: usize = 50;

/// Minimum CWND pushback ceiling (bytes) so startup and low-rate flows never starve.
const MIN_CWND_BYTES: f64 = 9_000.0;

/// Clean-room SCReAM v2 congestion controller (`draft-johansson-ccwg-rfc8298bis-screamv2-04`).
///
/// Implements [`BweController`] in sans-I/O Rust with self-clocked `ref_wnd` CWND pushback,
/// LEDBAT queue-delay estimation, native RFC 9330 L4S ECN-CE support, and competing-flow
/// TCP-contention protection.
pub struct ScreamV2 {
    initial_bitrate: Bitrate,
    min_bitrate: Bitrate,
    max_bitrate: Bitrate,

    /// Reference window in bytes (Section 4.2.2).
    ref_wnd: f64,
    /// Reference window inflection point (last known pre-congestion max, bytes).
    ref_wnd_i: f64,
    /// Current target media bitrate.
    target_bitrate: Bitrate,

    /// Smoothed RTT in seconds (RFC 6298).
    s_rtt: f64,
    /// Whether at least one RTT measurement has been observed.
    has_rtt: bool,
    /// Minimum observed RTT in seconds.
    min_rtt: f64,

    /// LEDBAT base one-way delay estimator (RFC 6817).
    owd_estimator: BaseOwdEstimator,
    /// Latest queue delay sample (seconds).
    qdelay: f64,
    /// Slow-attack, fast-decay EWMA of queue delay (seconds, Section 4.2.1.4).
    qdelay_avg: f64,
    /// Adaptive queue delay target in `[QDELAY_TARGET_LO, QDELAY_TARGET_HI]`.
    qdelay_target: f64,
    /// History of `qdelay / QDELAY_TARGET_LO` for competing-flows compensation.
    qdelay_norm_history: VecDeque<f64>,
    /// Last time `qdelay_avg` was updated.
    last_qdelay_avg_update: Option<Instant>,

    /// Transmitted packets currently in flight.
    in_flight: VecDeque<InFlightPacket>,
    /// Total bytes currently in flight.
    bytes_in_flight: usize,
    /// Highest acknowledged TWCC sequence number.
    highest_acked_seq: Option<u64>,
    /// Maximum bytes in flight in the current RTT window.
    max_bytes_in_flight: usize,
    /// Maximum bytes in flight in the previous RTT window.
    max_bytes_in_flight_prev: usize,
    /// Last time `max_bytes_in_flight` rotated to `max_bytes_in_flight_prev`.
    last_max_bif_reset: Option<Instant>,
    /// Last time a packet was transmitted.
    last_send_time: Option<Instant>,
    /// Whether any TWCC packet has been tracked via `on_twcc_packet_sent`.
    cwnd_active: bool,

    /// L4S ECN state (Section 4.2.1.3 & RFC 9330).
    l4s_active: bool,
    l4s_alpha: f64,
    data_units_delivered_this_rtt: u64,
    data_units_marked_this_rtt: u64,
    last_l4s_alpha_update: Option<Instant>,
    pending_ce_packets: u32,

    /// Loss tracking and competing-flow contention state.
    loss_event_rate: f64,
    last_congestion_time: Option<Instant>,
    last_loss_backoff_time: Option<Instant>,
    last_ref_wnd_i_update: Option<Instant>,
    last_feedback_time: Option<Instant>,
    observed_fb_interval: f64,

    /// Throughput tracking for TCP-contention guard.
    acked_rate_bps: f64,
    max_good_rate_bps: f64,
    last_good_rate_decay: Option<Instant>,

    /// Next maintenance timeout.
    next_timeout: Option<Instant>,
}

struct InFlightPacket {
    seq: u64,
    sent_at: Instant,
    size: usize,
}

struct BaseOwdEstimator {
    anchor: Option<(Instant, Instant)>,
    buckets: VecDeque<(u64, f64)>,
}

impl ScreamV2 {
    /// Create a new SCReAM v2 congestion controller starting at `initial_bitrate`.
    pub fn new(initial_bitrate: Bitrate) -> Self {
        let clamped_init = initial_bitrate.clamp(DEFAULT_MIN_BITRATE, DEFAULT_MAX_BITRATE);
        let init_ref_wnd = (clamped_init.as_f64() * INITIAL_SRTT / 8.0).max(MIN_REF_WND);

        Self {
            initial_bitrate: clamped_init,
            min_bitrate: DEFAULT_MIN_BITRATE,
            max_bitrate: DEFAULT_MAX_BITRATE,
            ref_wnd: init_ref_wnd,
            ref_wnd_i: 1.0,
            target_bitrate: clamped_init,
            s_rtt: INITIAL_SRTT,
            has_rtt: false,
            min_rtt: INITIAL_SRTT,
            owd_estimator: BaseOwdEstimator::new(),
            qdelay: 0.0,
            qdelay_avg: 0.0,
            qdelay_target: QDELAY_TARGET_LO,
            qdelay_norm_history: VecDeque::with_capacity(QDELAY_NORM_HISTORY_LEN),
            last_qdelay_avg_update: None,
            in_flight: VecDeque::new(),
            bytes_in_flight: 0,
            highest_acked_seq: None,
            max_bytes_in_flight: 0,
            max_bytes_in_flight_prev: 0,
            last_max_bif_reset: None,
            last_send_time: None,
            cwnd_active: false,
            l4s_active: false,
            l4s_alpha: 0.0,
            data_units_delivered_this_rtt: 0,
            data_units_marked_this_rtt: 0,
            last_l4s_alpha_update: None,
            pending_ce_packets: 0,
            loss_event_rate: 0.0,
            last_congestion_time: None,
            last_loss_backoff_time: None,
            last_ref_wnd_i_update: None,
            last_feedback_time: None,
            observed_fb_interval: 0.05,
            acked_rate_bps: clamped_init.as_f64(),
            max_good_rate_bps: clamped_init.as_f64(),
            last_good_rate_decay: None,
            next_timeout: None,
        }
    }

    /// Current estimated forward queue delay (seconds).
    pub fn qdelay(&self) -> f64 {
        self.qdelay
    }

    /// Current adaptive queue delay target (seconds).
    pub fn qdelay_target(&self) -> f64 {
        self.qdelay_target
    }

    /// Current EWMA L4S ECN-CE marking fraction `l4s_alpha`.
    pub fn l4s_alpha(&self) -> f64 {
        self.l4s_alpha
    }

    /// Whether L4S ECN mode has been activated by observed CE marks.
    pub fn is_l4s_active(&self) -> bool {
        self.l4s_active
    }

    /// Current reference window in bytes.
    pub fn ref_wnd(&self) -> f64 {
        self.ref_wnd
    }

    /// Pacing bitrate per Section 4.3.3 (`max(RATE_PACE_MIN, target_bitrate) * headroom`).
    fn pacing_rate(&self) -> Bitrate {
        let base = self.target_bitrate.as_f64().max(RATE_PACE_MIN_BPS);
        let headroom = if self.l4s_active || self.is_overusing() {
            PACKET_PACING_HEADROOM_CONGESTED
        } else {
            PACKET_PACING_HEADROOM
        };
        Bitrate::from(base * headroom)
    }

    /// Congestion-window pushback ceiling for the pacer (bytes, Section 4.3.1).
    ///
    /// Allows `ref_wnd` to be exceeded by `overhead` so periodic video frames and IDRs
    /// drain smoothly from `StreamTx` without tripping sender-side backlog droppers,
    /// while still acting as an emergency brake before drop-tail queues overflow.
    fn max_bytes_in_flight(&self, now: Instant) -> Option<usize> {
        if !self.cwnd_active {
            return None;
        }

        let overhead = if self.l4s_active {
            1.4
        } else if self.is_overusing() {
            1.25
        } else {
            1.6
        };
        let fb_slack = self.target_bitrate.as_f64() * (1.25 * self.observed_fb_interval) / 8.0;
        let limit = (self.ref_wnd * overhead + fb_slack).max(MIN_CWND_BYTES) as usize;

        if self.bytes_in_flight >= limit {
            let stall_threshold = Duration::from_secs_f64(self.s_rtt.max(0.05));
            let stalled = self
                .last_send_time
                .is_some_and(|t| now.saturating_duration_since(t) >= stall_threshold);
            if stalled {
                return None;
            }
        }

        Some(limit)
    }

    fn arm_timeout(&mut self, now: Instant) {
        if self.next_timeout.is_none() {
            self.next_timeout = Some(now + TIMEOUT_INTERVAL);
        }
    }

    fn age_out_in_flight(&mut self, now: Instant) {
        let max_age = Duration::from_secs_f64((4.0 * self.s_rtt).max(0.5));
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

    fn advance_acked_seq(&mut self, max_acked: Option<u64>, acked_bytes: usize) -> usize {
        let Some(new_high) = max_acked else {
            return 0;
        };

        let advanced = self.highest_acked_seq.is_none_or(|prev| new_high > prev);
        if !advanced {
            return 0;
        }
        self.highest_acked_seq = Some(new_high);

        let mut newly_acked = 0usize;
        while let Some(front) = self.in_flight.front() {
            if front.seq <= new_high {
                if let Some(pkt) = self.in_flight.pop_front() {
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(pkt.size);
                    newly_acked = newly_acked.saturating_add(pkt.size);
                }
            } else {
                break;
            }
        }

        if newly_acked == 0 {
            acked_bytes
        } else {
            newly_acked
        }
    }

    fn update_rtt_and_qdelay(&mut self, acked: &[BwePacketFeedback], now: Instant) {
        let Some(latest_remote) = acked.iter().filter_map(|r| r.remote_recv_time).max() else {
            return;
        };

        let mut best_rtt: Option<f64> = None;
        let mut qdelay_samples: Vec<f64> = Vec::with_capacity(acked.len());

        for rec in acked {
            let Some(remote_rx) = rec.remote_recv_time else {
                continue;
            };
            let receiver_wait = latest_remote.saturating_duration_since(remote_rx);
            let raw_rtt = rec
                .local_recv_time
                .saturating_duration_since(rec.local_send_time)
                .saturating_sub(receiver_wait)
                .as_secs_f64()
                .clamp(0.002, 2.0);
            best_rtt = Some(match best_rtt {
                Some(prev) => prev.min(raw_rtt),
                None => raw_rtt,
            });

            let qd = self.owd_estimator.sample(rec.local_send_time, remote_rx);
            qdelay_samples.push(qd);
        }

        if let Some(rtt_sample) = best_rtt {
            if !self.has_rtt {
                self.s_rtt = rtt_sample;
                self.min_rtt = rtt_sample;
                self.has_rtt = true;
                if self.last_congestion_time.is_none() {
                    self.ref_wnd =
                        (self.initial_bitrate.as_f64() * self.s_rtt / 8.0).max(MIN_REF_WND);
                }
            } else {
                self.s_rtt = (0.875 * self.s_rtt + 0.125 * rtt_sample).clamp(0.002, 2.0);
                self.min_rtt = self.min_rtt.min(rtt_sample);
            }
        }

        if !qdelay_samples.is_empty() {
            let tail_start = qdelay_samples.len().saturating_sub(3);
            let qd = qdelay_samples[tail_start..]
                .iter()
                .copied()
                .fold(f64::INFINITY, f64::min);
            self.qdelay = qd;

            // Slow-attack, fast-decay EWMA updated at most once per s_rtt (Section 4.2.1.4).
            let rtt_dur = Duration::from_secs_f64(self.s_rtt.max(0.005));
            let can_update = self
                .last_qdelay_avg_update
                .is_none_or(|t| now.saturating_duration_since(t) >= rtt_dur);
            if can_update {
                if self.qdelay < self.qdelay_avg {
                    self.qdelay_avg = self.qdelay;
                } else {
                    self.qdelay_avg =
                        QDELAY_AVG_G * self.qdelay + (1.0 - QDELAY_AVG_G) * self.qdelay_avg;
                }
                self.last_qdelay_avg_update = Some(now);
            }
        }
    }

    /// Competing flows compensation (Section 4.2.1.4.1) + TCP-contention standing-queue guard.
    fn adjust_qdelay_target(&mut self) {
        let qdelay_norm = self.qdelay / QDELAY_TARGET_LO;
        if self.qdelay_norm_history.len() == QDELAY_NORM_HISTORY_LEN {
            self.qdelay_norm_history.pop_front();
        }
        self.qdelay_norm_history.push_back(qdelay_norm);

        let n_all = self.qdelay_norm_history.len() as f64;
        if n_all < 2.0 {
            return;
        }

        let mean_all = self.qdelay_norm_history.iter().sum::<f64>() / n_all;
        let var_all = self
            .qdelay_norm_history
            .iter()
            .map(|x| {
                let d = *x - mean_all;
                d * d
            })
            .sum::<f64>()
            / n_all;

        let short_len = self.qdelay_norm_history.len().min(QDELAY_NORM_AVG_LEN);
        let start = self.qdelay_norm_history.len() - short_len;
        let mean_short =
            self.qdelay_norm_history.iter().skip(start).sum::<f64>() / short_len as f64;

        let new_target = (mean_short + var_all.sqrt()) * QDELAY_TARGET_LO;

        if self.loss_event_rate > 0.002 {
            self.qdelay_target = 1.5 * new_target;
        } else if var_all < 0.2 {
            self.qdelay_target = new_target;
        } else if new_target < QDELAY_TARGET_LO {
            self.qdelay_target = (self.qdelay_target * 0.5).max(new_target);
        } else {
            self.qdelay_target *= 0.9;
        }

        // TCP-contention guard: when persistent standing queue builds on a non-L4S FIFO
        // bottleneck with low loss and our send rate is depressed below 70% of max_good_rate,
        // adapt qdelay_target upward so video retains a healthy share against TCP CUBIC.
        let persistent_standing_queue = !self.l4s_active
            && self.qdelay_avg > QDELAY_TARGET_LO * 0.65
            && self.loss_event_rate < 0.05
            && self.acked_rate_bps < 0.7 * self.max_good_rate_bps;
        if persistent_standing_queue {
            let adaptive_ceiling = (self.qdelay_avg * 1.35).min(QDELAY_TARGET_HI);
            self.qdelay_target = self.qdelay_target.max(adaptive_ceiling);
        }

        self.qdelay_target = self.qdelay_target.clamp(QDELAY_TARGET_LO, QDELAY_TARGET_HI);
    }

    fn decay_max_good_rate(&mut self, now: Instant) {
        let should_decay = self
            .last_good_rate_decay
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1));
        if should_decay {
            self.max_good_rate_bps = (self.max_good_rate_bps * 0.97).max(self.acked_rate_bps);
            self.last_good_rate_decay = Some(now);
        }
    }

    fn congestion_cooldown_elapsed(&self, now: Instant) -> bool {
        let cooldown = Duration::from_secs_f64(VIRTUAL_RTT.max(self.s_rtt));
        self.last_congestion_time
            .is_none_or(|t| now.saturating_duration_since(t) >= cooldown)
    }

    fn ref_wnd_scl(&self) -> f64 {
        if self.ref_wnd_i <= 1.0 {
            return 1.0;
        }
        let mut scl = (self.ref_wnd - self.ref_wnd_i) / self.ref_wnd_i;
        scl *= 8.0;
        scl *= scl;
        scl.clamp(0.1, 1.0)
    }

    fn maybe_update_ref_wnd_i(&mut self, now: Instant) {
        let interval = Duration::from_secs_f64((10.0 * self.s_rtt).max(0.1));
        let can_update = self
            .last_ref_wnd_i_update
            .is_none_or(|t| now.saturating_duration_since(t) > interval);
        if can_update {
            self.last_ref_wnd_i_update = Some(now);
            self.ref_wnd_i = self.ref_wnd;
        }
    }

    /// Reference window reduction on loss, ECN-CE, or virtual CE (Section 4.2.2.1).
    fn update_ref_wnd_reduction(
        &mut self,
        now: Instant,
        is_loss: bool,
        lost_count: usize,
        report_loss_fraction: f64,
    ) -> bool {
        if !self.congestion_cooldown_elapsed(now) {
            return false;
        }

        let is_ce = self.pending_ce_packets > 0;

        let mut is_virtual_ce = false;
        let mut l4s_alpha_v = 0.0;
        if self.qdelay_avg > self.qdelay_target * 0.5 {
            let tb = self.target_bitrate.as_f64().max(RATE_PACE_MIN_BPS);
            let l4s_alpha_lim = (2.0 / tb) * MSS * 8.0 / self.s_rtt.max(0.005);
            if !self.l4s_active || self.l4s_alpha < l4s_alpha_lim {
                let half_target = (self.qdelay_target * 0.5).max(0.001);
                l4s_alpha_v = ((self.qdelay_avg - half_target) / half_target).clamp(0.0, 1.0);
                is_virtual_ce = l4s_alpha_v > 0.0;
            }
        }

        if !is_loss && !is_ce && !is_virtual_ce {
            return false;
        }

        self.maybe_update_ref_wnd_i(now);

        if is_loss {
            let isolated_wireless_loss = self.qdelay_avg < self.qdelay_target * 0.35
                && report_loss_fraction < 0.15
                && lost_count <= 2;
            let loss_cooldown = Duration::from_secs_f64(if isolated_wireless_loss {
                (2.0 * self.s_rtt).max(0.15)
            } else {
                self.s_rtt.max(0.05)
            });
            let can_backoff = self
                .last_loss_backoff_time
                .is_none_or(|t| now.saturating_duration_since(t) >= loss_cooldown);
            if can_backoff {
                let beta = if isolated_wireless_loss {
                    BETA_WIRELESS_LOSS
                } else {
                    BETA_LOSS
                };
                self.ref_wnd *= beta;
                self.last_loss_backoff_time = Some(now);
            }
        }

        if is_ce {
            self.apply_ecn_backoff_inner(now);
        }

        if is_virtual_ce {
            let ref_wnd_ratio = (MSS / self.ref_wnd.max(1.0)).min(1.0);
            let backoff = (l4s_alpha_v * 0.5 * (1.0 - ref_wnd_ratio).max(0.5)).min(0.35);
            self.ref_wnd *= 1.0 - backoff;
        }

        self.ref_wnd = self.ref_wnd.max(MIN_REF_WND);
        self.last_congestion_time = Some(now);
        true
    }

    fn apply_ecn_backoff(&mut self, now: Instant) {
        self.maybe_update_ref_wnd_i(now);
        self.apply_ecn_backoff_inner(now);
        self.ref_wnd = self.ref_wnd.max(MIN_REF_WND);
        self.last_congestion_time = Some(now);
    }

    fn apply_ecn_backoff_inner(&mut self, now: Instant) {
        let ref_wnd_ratio = (MSS / self.ref_wnd.max(1.0)).min(1.0);
        let scl = self.ref_wnd_scl();

        let mut backoff = self.l4s_alpha * 0.5;
        backoff *= (1.0 - ref_wnd_ratio).max(0.5);

        // Per Section 4.2.2.1: scale down backoff when close to last known max ref_wnd
        // as long as queue delay remains low.
        if self.qdelay < self.qdelay_target * 0.25 {
            backoff *= scl.max(0.25);
        }

        let long_uncongested_window = Duration::from_secs_f64(100.0 * VIRTUAL_RTT.max(self.s_rtt));
        let long_since_congestion = self
            .last_congestion_time
            .is_some_and(|t| now.saturating_duration_since(t) > long_uncongested_window);
        if long_since_congestion && self.max_bytes_in_flight_prev > 0 {
            self.ref_wnd = self.ref_wnd.min(self.max_bytes_in_flight_prev as f64);
            backoff = backoff.max(0.25);
            self.l4s_alpha = self.l4s_alpha.max(0.25);
        }

        self.ref_wnd *= (1.0 - backoff).clamp(0.5, 1.0);
    }

    /// Reference window increase (Section 4.2.2.2).
    fn update_ref_wnd_increase(
        &mut self,
        now: Instant,
        bytes_newly_acked: usize,
        bytes_newly_acked_ce: usize,
    ) {
        let bytes_non_ce = bytes_newly_acked.saturating_sub(bytes_newly_acked_ce) as f64;
        if bytes_non_ce <= 0.0 {
            return;
        }

        let ref_wnd_ratio = (MSS / self.ref_wnd.max(1.0)).min(1.0);
        let scl = self.ref_wnd_scl();

        let post_congestion_scale = match self.last_congestion_time {
            None => 1.0,
            Some(last) => {
                let elapsed = now.saturating_duration_since(last).as_secs_f64();
                let denom = POST_CONGESTION_DELAY_RTT * VIRTUAL_RTT.max(self.s_rtt);
                (elapsed / denom.max(0.001)).clamp(0.0, 1.0)
            }
        };

        let ref_wnd_scale_factor = 1.0 + (MUL_INCREASE_FACTOR * self.ref_wnd) / MSS;

        let mut increment = bytes_non_ce * ref_wnd_ratio;

        // Reduce increment for small RTTs below VIRTUAL_RTT (Section 4.2.2.2).
        let rtt_ratio = (self.s_rtt / VIRTUAL_RTT).min(1.0);
        increment *= rtt_ratio * rtt_ratio;

        if self.l4s_active {
            increment *= scl.max(0.25);
        } else {
            increment *= scl;
        }

        increment *= (1.0 - ref_wnd_ratio).max(0.5);

        let mut mul_scale = ref_wnd_scale_factor;
        if mul_scale > 1.0 {
            mul_scale = 1.0 + (mul_scale - 1.0) * post_congestion_scale * scl;
        }
        increment *= mul_scale;

        let peak_bif = self.max_bytes_in_flight.max(self.max_bytes_in_flight_prev) as f64;
        let max_allowed = (MSS + peak_bif * BYTES_IN_FLIGHT_HEAD_ROOM).max(self.ref_wnd + MSS);
        let candidate = self.ref_wnd + increment;

        if candidate <= max_allowed && self.target_bitrate < self.max_bitrate {
            self.ref_wnd = candidate;
        }
    }

    /// Media rate control: derive `target_bitrate` from `ref_wnd` and `s_rtt` (Section 4.4).
    fn update_target_bitrate(&mut self, bytes_in_flight_ratio: f64) {
        let mut scale = 1.0;

        let queue_elevated = self.qdelay / self.qdelay_target.max(0.001) > 0.5;
        if queue_elevated && bytes_in_flight_ratio > BYTES_IN_FLIGHT_LIMIT {
            let comp = (bytes_in_flight_ratio / BYTES_IN_FLIGHT_LIMIT)
                .min(BYTES_IN_FLIGHT_LIMIT_COMPENSATION);
            scale /= comp;
        }

        let ref_wnd_ratio = (MSS / self.ref_wnd.max(1.0)).min(1.0);
        scale *= 1.0 - (ref_wnd_ratio - 0.1).clamp(0.0, 0.2);

        scale *= MSS / (MSS + PACKET_OVERHEAD);

        let raw_bps = scale * 8.0 * self.ref_wnd / self.s_rtt.max(0.005);
        self.target_bitrate = Bitrate::from(raw_bps).clamp(self.min_bitrate, self.max_bitrate);
    }
}

impl BweController for ScreamV2 {
    fn on_feedback(&mut self, packets: &[BwePacketFeedback], now: Instant) {
        if packets.is_empty() {
            return;
        }

        self.arm_timeout(now);
        self.age_out_in_flight(now);

        // Compute bytes_in_flight_ratio BEFORE advancing highest_acked_seq (Section 4.1.1).
        let bytes_in_flight_ratio = self.bytes_in_flight as f64 / self.ref_wnd.max(1.0);

        if let Some(prev_fb) = self.last_feedback_time {
            let dt = now.saturating_duration_since(prev_fb).as_secs_f64();
            if dt > 0.001 && dt < 0.5 {
                self.observed_fb_interval =
                    (0.8 * self.observed_fb_interval + 0.2 * dt).clamp(0.005, 0.06);
            }
        }
        let fb_dt = self
            .last_feedback_time
            .map(|t| now.saturating_duration_since(t).as_secs_f64())
            .unwrap_or(self.observed_fb_interval)
            .clamp(0.005, 1.0);
        self.last_feedback_time = Some(now);

        let mut acked: Vec<BwePacketFeedback> = Vec::with_capacity(packets.len());
        let mut lost_count: usize = 0;
        let mut acked_bytes: usize = 0;
        let mut max_acked_seq: Option<u64> = None;

        for &rec in packets {
            if rec.remote_recv_time.is_some() {
                acked.push(rec);
                acked_bytes = acked_bytes.saturating_add(rec.size);
                max_acked_seq = Some(match max_acked_seq {
                    Some(prev) => prev.max(rec.seq),
                    None => rec.seq,
                });
            } else {
                lost_count += 1;
            }
        }

        let bytes_newly_acked = self.advance_acked_seq(max_acked_seq, acked_bytes);

        let rtt_dur = Duration::from_secs_f64(self.s_rtt.max(0.01));
        let should_rotate_bif = self
            .last_max_bif_reset
            .is_none_or(|t| now.saturating_duration_since(t) >= rtt_dur);
        if should_rotate_bif {
            self.max_bytes_in_flight_prev = self.max_bytes_in_flight;
            self.max_bytes_in_flight = self.bytes_in_flight;
            self.last_max_bif_reset = Some(now);
        }

        if !acked.is_empty() {
            self.update_rtt_and_qdelay(&acked, now);
        }

        if acked_bytes > 0 {
            let inst_rate = (acked_bytes as f64 * 8.0) / fb_dt;
            self.acked_rate_bps = 0.75 * self.acked_rate_bps + 0.25 * inst_rate;
            if self.loss_event_rate < 0.02 && self.qdelay_avg < QDELAY_TARGET_LO {
                self.max_good_rate_bps = self.max_good_rate_bps.max(self.acked_rate_bps);
            }
        }
        self.decay_max_good_rate(now);

        let total_count = packets.len();
        let report_loss_fraction = if total_count > 0 {
            lost_count as f64 / total_count as f64
        } else {
            0.0
        };
        let is_loss = lost_count > 0;
        self.loss_event_rate = 0.9 * self.loss_event_rate + 0.1 * if is_loss { 1.0 } else { 0.0 };

        if !acked.is_empty() {
            self.adjust_qdelay_target();
        }

        let had_congestion =
            self.update_ref_wnd_reduction(now, is_loss, lost_count, report_loss_fraction);

        let ce_bytes = if self.pending_ce_packets > 0 && !acked.is_empty() {
            let avg_pkt = (acked_bytes as f64 / acked.len() as f64).max(1.0);
            ((self.pending_ce_packets as f64 * avg_pkt) as usize).min(bytes_newly_acked)
        } else {
            0
        };
        self.pending_ce_packets = 0;

        // Per Section 4.2.2.2: always grow ref_wnd on unmarked acknowledged bytes
        // (`bytes_newly_acked - bytes_newly_acked_ce`) unless a loss or virtual-CE
        // reduction occurred on this feedback report.
        if (!had_congestion || self.l4s_active) && bytes_newly_acked > ce_bytes {
            self.update_ref_wnd_increase(now, bytes_newly_acked, ce_bytes);
        }

        self.update_target_bitrate(bytes_in_flight_ratio);
    }

    fn handle_timeout(&mut self, _desired_bitrate: Bitrate, now: Instant) {
        self.age_out_in_flight(now);
        if self.in_flight.is_empty() {
            self.next_timeout = None;
        } else {
            self.next_timeout = Some(now + TIMEOUT_INTERVAL);
        }
    }

    fn poll_timeout(&self) -> Option<Instant> {
        self.next_timeout
    }

    fn last_estimate(&self) -> Option<Bitrate> {
        Some(self.target_bitrate)
    }

    fn is_overusing(&self) -> bool {
        self.qdelay_avg > self.qdelay_target * 0.5 || (self.l4s_active && self.l4s_alpha > 0.1)
    }

    fn on_twcc_packet_sent(&mut self, seq: u64, bytes: usize, now: Instant) {
        if bytes == 0 {
            return;
        }
        self.cwnd_active = true;
        self.in_flight.push_back(InFlightPacket {
            seq,
            sent_at: now,
            size: bytes,
        });
        self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
        self.max_bytes_in_flight = self.max_bytes_in_flight.max(self.bytes_in_flight);
        self.last_send_time = Some(now);
        self.arm_timeout(now);
    }

    fn on_ecn_ce(&mut self, ce_packets: u32, delivered_packets: u32, now: Instant) {
        if delivered_packets == 0 && ce_packets == 0 {
            return;
        }

        if ce_packets > 0 {
            self.l4s_active = true;
            self.pending_ce_packets = self.pending_ce_packets.saturating_add(ce_packets);
        }

        let delivered = delivered_packets.max(ce_packets) as u64;
        self.data_units_delivered_this_rtt =
            self.data_units_delivered_this_rtt.saturating_add(delivered);
        self.data_units_marked_this_rtt = self
            .data_units_marked_this_rtt
            .saturating_add(ce_packets as u64);

        let alpha_interval = Duration::from_secs_f64(self.s_rtt.min(0.01));
        let should_update_alpha = self
            .last_l4s_alpha_update
            .is_none_or(|t| now.saturating_duration_since(t) >= alpha_interval);

        if should_update_alpha && self.data_units_delivered_this_rtt > 0 {
            let fraction_marked = (self.data_units_marked_this_rtt as f64
                / self.data_units_delivered_this_rtt as f64)
                .clamp(0.0, 1.0);
            // Section 4.2.1.3: exact EWMA with L4S_AVG_G = 1/16 updated at most every 10 ms.
            self.l4s_alpha = L4S_AVG_G * fraction_marked + (1.0 - L4S_AVG_G) * self.l4s_alpha;
            self.last_l4s_alpha_update = Some(now);
            self.data_units_delivered_this_rtt = 0;
            self.data_units_marked_this_rtt = 0;
        }

        if ce_packets > 0 && self.congestion_cooldown_elapsed(now) {
            let bif_ratio = self.bytes_in_flight as f64 / self.ref_wnd.max(1.0);
            self.apply_ecn_backoff(now);
            self.update_target_bitrate(bif_ratio);
        }
    }

    fn set_bitrate(&mut self, minimum: Bitrate, desired: Bitrate) {
        self.min_bitrate = if minimum > Bitrate::ZERO {
            minimum.max(Bitrate::kbps(20))
        } else {
            DEFAULT_MIN_BITRATE
        };
        self.max_bitrate = if desired > Bitrate::ZERO {
            desired.max(self.min_bitrate)
        } else {
            DEFAULT_MAX_BITRATE
        };
        self.target_bitrate = self
            .target_bitrate
            .clamp(self.min_bitrate, self.max_bitrate);
    }

    fn reset(&mut self, initial_bitrate: Bitrate) {
        let min_b = self.min_bitrate;
        let max_b = self.max_bitrate;
        *self = Self::new(initial_bitrate);
        self.min_bitrate = min_b;
        self.max_bitrate = max_b;
        self.target_bitrate = self.target_bitrate.clamp(min_b, max_b);
    }

    fn pacing_config(&self, now: Instant) -> BwePacingConfig {
        BwePacingConfig {
            pacing_rate: Some(self.pacing_rate()),
            max_data_in_flight: self.max_bytes_in_flight(now),
            bytes_in_flight: self.bytes_in_flight,
            max_burst_interval: Some(Duration::ZERO),
        }
    }
}

impl BaseOwdEstimator {
    fn new() -> Self {
        Self {
            anchor: None,
            buckets: VecDeque::with_capacity(BASE_OWD_WINDOW_SECS),
        }
    }

    fn sample(&mut self, local_send: Instant, remote_recv: Instant) -> f64 {
        let (anchor_local, anchor_remote) = *self.anchor.get_or_insert((local_send, remote_recv));

        let dt_local = signed_duration_secs(local_send, anchor_local);
        let dt_remote = signed_duration_secs(remote_recv, anchor_remote);
        let owd = dt_remote - dt_local;

        let bucket_sec = dt_local.max(0.0) as u64;
        if let Some(back) = self.buckets.back_mut() {
            if back.0 == bucket_sec {
                back.1 = back.1.min(owd);
            } else {
                self.buckets.push_back((bucket_sec, owd));
            }
        } else {
            self.buckets.push_back((bucket_sec, owd));
        }

        while let Some(front) = self.buckets.front() {
            if bucket_sec.saturating_sub(front.0) >= BASE_OWD_WINDOW_SECS as u64 {
                self.buckets.pop_front();
            } else {
                break;
            }
        }

        let base_owd = self
            .buckets
            .iter()
            .map(|(_, v)| *v)
            .fold(f64::INFINITY, f64::min);

        (owd - base_owd).max(0.0)
    }
}

fn signed_duration_secs(a: Instant, b: Instant) -> f64 {
    if a >= b {
        a.duration_since(b).as_secs_f64()
    } else {
        -b.duration_since(a).as_secs_f64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal deterministic sans-I/O link simulator for unit-testing SCReAM v2.
    struct SimLink {
        cap_bps: f64,
        prop_us: u64,
        tx_free_us: u64,
        l4s_ecn: bool,
    }

    impl SimLink {
        fn new(cap_bps: f64, prop_us: u64, l4s_ecn: bool) -> Self {
            Self {
                cap_bps,
                prop_us,
                tx_free_us: 0,
                l4s_ecn,
            }
        }

        /// Enqueue a packet; returns `(recv_us, qdelay_us, ecn_ce)`.
        fn send(&mut self, send_us: u64, bytes: usize) -> (u64, u64, bool) {
            let tx_start = send_us.max(self.tx_free_us);
            let qdelay_us = tx_start - send_us;
            let ser_us = ((bytes as f64 * 8.0 * 1_000_000.0) / self.cap_bps).max(1.0) as u64;
            self.tx_free_us = tx_start + ser_us;
            let ce = self.l4s_ecn && qdelay_us >= 2_000;
            (self.tx_free_us + self.prop_us, qdelay_us, ce)
        }
    }

    #[test]
    fn startup_ramp_converges_without_overflow() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(300));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut link = SimLink::new(1_500_000.0, 20_000, false);

        let mut seq = 1u64;
        let mut max_qdelay_ms = 0.0f64;

        for round in 0..80u64 {
            let t_us = round * 50_000;
            let now = epoch + Duration::from_micros(t_us);
            let rate = ctrl.last_estimate().unwrap().as_f64();
            let pkts = ((rate * 0.05 / 8.0) / 1200.0).clamp(1.0, 20.0) as u64;
            let mut fb = Vec::new();

            for i in 0..pkts {
                let send_us = t_us + i * (50_000 / pkts.max(1));
                let send_t = epoch + Duration::from_micros(send_us);
                let pc = ctrl.pacing_config(send_t);
                if pc
                    .max_data_in_flight
                    .is_some_and(|lim| pc.bytes_in_flight >= lim)
                {
                    break;
                }
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                let (recv_us, qd_us, _) = link.send(send_us, 1200);
                max_qdelay_ms = max_qdelay_ms.max(qd_us as f64 / 1000.0);
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(recv_us + 20_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(recv_us)),
                    cluster_id: None,
                });
                seq += 1;
            }
            if !fb.is_empty() {
                let fb_time = fb.last().unwrap().local_recv_time;
                ctrl.on_feedback(&fb, fb_time);
            }
            ctrl.handle_timeout(Bitrate::mbps(4), now);
        }

        let final_bps = ctrl.last_estimate().unwrap().as_f64();
        assert!(
            final_bps > 900_000.0,
            "expected ramp above 900 kbps, got {final_bps} (ref_wnd={}, s_rtt={}, qd={}, qd_avg={}, qd_tgt={}, bif={})",
            ctrl.ref_wnd(),
            ctrl.s_rtt,
            ctrl.qdelay(),
            ctrl.qdelay_avg,
            ctrl.qdelay_target(),
            ctrl.bytes_in_flight
        );
        assert!(
            max_qdelay_ms < 150.0,
            "expected bounded queue delay, got {max_qdelay_ms} ms"
        );
    }

    #[test]
    fn idr_burst_is_capped_by_cwnd_pushback() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::mbps(1));
        let mut sent_before_block = 0usize;
        for seq in 1..=60u64 {
            let pc = ctrl.pacing_config(epoch);
            if pc
                .max_data_in_flight
                .is_some_and(|lim| pc.bytes_in_flight >= lim)
            {
                break;
            }
            ctrl.on_twcc_packet_sent(seq, 1200, epoch);
            sent_before_block += 1;
        }
        assert!(
            sent_before_block < 40,
            "CWND pushback should cap IDR burst, sent {sent_before_block} pkts"
        );
    }

    #[test]
    fn step_down_and_step_up_adapt_rate() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(1_200));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut link = SimLink::new(1_500_000.0, 25_000, false);
        let mut seq = 1u64;

        let mut run_phase = |rounds: u64, start_round: u64, cap_bps: f64| -> f64 {
            link.cap_bps = cap_bps;
            for r in start_round..(start_round + rounds) {
                let t_us = r * 50_000;
                let rate = ctrl.last_estimate().unwrap().as_f64();
                let pkts = ((rate * 0.05 / 8.0) / 1200.0).clamp(1.0, 20.0) as u64;
                let mut fb = Vec::new();
                for i in 0..pkts {
                    let send_us = t_us + i * (50_000 / pkts.max(1));
                    let send_t = epoch + Duration::from_micros(send_us);
                    ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                    let (recv_us, _, _) = link.send(send_us, 1200);
                    fb.push(BwePacketFeedback {
                        seq,
                        size: 1200,
                        local_send_time: send_t,
                        local_recv_time: epoch + Duration::from_micros(recv_us + 25_000),
                        remote_recv_time: Some(epoch + Duration::from_micros(recv_us)),
                        cluster_id: None,
                    });
                    seq += 1;
                }
                if let Some(last) = fb.last() {
                    ctrl.on_feedback(&fb, last.local_recv_time);
                }
            }
            ctrl.last_estimate().unwrap().as_f64()
        };

        let high = run_phase(30, 0, 1_500_000.0);
        let low = run_phase(50, 30, 300_000.0);
        let recovered = run_phase(80, 80, 1_200_000.0);

        assert!(
            low < high * 0.65,
            "expected step-down: high={high}, low={low}"
        );
        assert!(
            recovered > low * 1.3,
            "expected step-up recovery: low={low}, recovered={recovered}"
        );
    }

    #[test]
    fn wireless_5pct_random_loss_retains_healthy_bitrate() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(1_500));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut seq = 1u64;

        for round in 0..80u64 {
            let t_us = round * 50_000;
            let mut fb = Vec::new();
            for i in 0..10u64 {
                let send_us = t_us + i * 5_000;
                let send_t = epoch + Duration::from_micros(send_us);
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                // Deterministic 5% isolated loss (1 in 20 packets) with zero queue delay.
                let is_lost = seq.is_multiple_of(20);
                let recv_us = send_us + 20_000;
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(recv_us + 20_000),
                    remote_recv_time: (!is_lost).then(|| epoch + Duration::from_micros(recv_us)),
                    cluster_id: None,
                });
                seq += 1;
            }
            ctrl.on_feedback(&fb, fb.last().unwrap().local_recv_time);
        }

        let final_bps = ctrl.last_estimate().unwrap().as_f64();
        assert!(
            final_bps > 1_000_000.0,
            "expected >1 Mbps retention under 5% random loss, got {final_bps}"
        );
    }

    #[test]
    fn alr_idle_to_motion_recovers_quickly() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(400));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut seq = 1u64;

        // 2 seconds of low-rate idle screen-share (1 pkt / 50ms = 192 kbps).
        for round in 0..40u64 {
            let t_us = round * 50_000;
            let send_t = epoch + Duration::from_micros(t_us);
            ctrl.on_twcc_packet_sent(seq, 1200, send_t);
            let fb = [BwePacketFeedback {
                seq,
                size: 1200,
                local_send_time: send_t,
                local_recv_time: epoch + Duration::from_micros(t_us + 40_000),
                remote_recv_time: Some(epoch + Duration::from_micros(t_us + 20_000)),
                cluster_id: None,
            }];
            ctrl.on_feedback(&fb, fb[0].local_recv_time);
            seq += 1;
        }

        // Sudden motion burst: ramp up over 3 seconds of clean 1.8 Mbps traffic.
        let mut link = SimLink::new(1_800_000.0, 20_000, false);
        let mut peak_after_motion = 0.0f64;
        for round in 40..100u64 {
            let t_us = round * 50_000;
            let rate = ctrl.last_estimate().unwrap().as_f64();
            peak_after_motion = peak_after_motion.max(rate);
            let pkts = ((rate * 0.05 / 8.0) / 1200.0).clamp(2.0, 15.0) as u64;
            let mut fb = Vec::new();
            for i in 0..pkts {
                let send_us = t_us + i * (50_000 / pkts);
                let send_t = epoch + Duration::from_micros(send_us);
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                let (recv_us, _, _) = link.send(send_us, 1200);
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(recv_us + 20_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(recv_us)),
                    cluster_id: None,
                });
                seq += 1;
            }
            ctrl.on_feedback(&fb, fb.last().unwrap().local_recv_time);
        }

        let after_motion = ctrl.last_estimate().unwrap().as_f64();
        peak_after_motion = peak_after_motion.max(after_motion);
        assert!(
            peak_after_motion > 1_000_000.0 && after_motion > 800_000.0,
            "expected ALR motion recovery, peak={peak_after_motion}, final={after_motion}"
        );
    }

    #[test]
    fn l4s_ecn_keeps_queue_delay_ultra_low() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(1_000));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut link = SimLink::new(1_500_000.0, 20_000, true);
        let mut seq = 1u64;
        let mut delays_ms = Vec::new();

        for round in 0..200u64 {
            let t_us = round * 10_000;
            let rate = ctrl.last_estimate().unwrap().as_f64();
            let pkts = ((rate * 0.01 / 8.0) / 1200.0).round().clamp(1.0, 6.0) as u64;
            let mut fb = Vec::new();
            let mut ce_count = 0u32;

            for i in 0..pkts {
                let send_us = t_us + i * (10_000 / pkts);
                let send_t = epoch + Duration::from_micros(send_us);
                let pc = ctrl.pacing_config(send_t);
                if pc
                    .max_data_in_flight
                    .is_some_and(|lim| pc.bytes_in_flight >= lim)
                {
                    break;
                }
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                let (recv_us, qd_us, ce) = link.send(send_us, 1200);
                if round >= 60 {
                    delays_ms.push(qd_us as f64 / 1000.0);
                }
                if ce {
                    ce_count += 1;
                }
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(recv_us + 20_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(recv_us)),
                    cluster_id: None,
                });
                seq += 1;
            }
            if let Some(last) = fb.last() {
                let fb_t = last.local_recv_time;
                ctrl.on_ecn_ce(ce_count, fb.len() as u32, fb_t);
                ctrl.on_feedback(&fb, fb_t);
            }
        }

        assert!(ctrl.is_l4s_active(), "L4S should activate on CE marks");
        assert!(ctrl.l4s_alpha() > 0.0, "l4s_alpha should be positive");
        delays_ms.sort_by(|a, b| a.total_cmp(b));
        let p95 = delays_ms[(delays_ms.len() * 95) / 100];
        assert!(p95 < 25.0, "expected low L4S p95 delay, got {p95} ms");
    }

    #[test]
    fn two_flow_fairness_converges_cleanly() {
        let epoch = Instant::now();
        let mut f1 = ScreamV2::new(Bitrate::kbps(800));
        let mut f2 = ScreamV2::new(Bitrate::kbps(300));
        f1.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        f2.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut link = SimLink::new(1_600_000.0, 20_000, false);
        let (mut s1, mut s2) = (1u64, 1u64);

        for round in 0..120u64 {
            let t_us = round * 50_000;
            let p1 = ((f1.last_estimate().unwrap().as_f64() * 0.05 / 8.0) / 1200.0).clamp(1.0, 12.0)
                as u64;
            let p2 = ((f2.last_estimate().unwrap().as_f64() * 0.05 / 8.0) / 1200.0).clamp(1.0, 12.0)
                as u64;
            let mut events: Vec<(u64, usize)> = Vec::new();
            for i in 0..p1 {
                events.push((t_us + i * (50_000 / p1), 0));
            }
            for i in 0..p2 {
                events.push((t_us + i * (50_000 / p2) + 500, 1));
            }
            events.sort_by_key(|&(ts, _)| ts);

            let (mut fb1, mut fb2) = (Vec::new(), Vec::new());
            for (send_us, flow) in events {
                let send_t = epoch + Duration::from_micros(send_us);
                let (recv_us, _, _) = link.send(send_us, 1200);
                let (ctrl, seq, fb) = if flow == 0 {
                    (&mut f1, &mut s1, &mut fb1)
                } else {
                    (&mut f2, &mut s2, &mut fb2)
                };
                ctrl.on_twcc_packet_sent(*seq, 1200, send_t);
                fb.push(BwePacketFeedback {
                    seq: *seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(recv_us + 20_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(recv_us)),
                    cluster_id: None,
                });
                *seq += 1;
            }
            if let Some(last) = fb1.last() {
                f1.on_feedback(&fb1, last.local_recv_time);
            }
            if let Some(last) = fb2.last() {
                f2.on_feedback(&fb2, last.local_recv_time);
            }
        }

        let r1 = f1.last_estimate().unwrap().as_f64();
        let r2 = f2.last_estimate().unwrap().as_f64();
        let jain = (r1 + r2).powi(2) / (2.0 * (r1 * r1 + r2 * r2));
        assert!(
            jain > 0.85,
            "expected Jain fairness > 0.85, got {jain:.3} (r1={r1:.0}, r2={r2:.0})"
        );
    }

    #[test]
    fn competing_tcp_standing_queue_adapts_qdelay_target() {
        let epoch = Instant::now();
        let mut ctrl = ScreamV2::new(Bitrate::kbps(1_500));
        ctrl.set_bitrate(Bitrate::kbps(50), Bitrate::mbps(4));
        let mut seq = 1u64;

        // First establish a clean max_good_rate at ~1.5 Mbps.
        for round in 0..20u64 {
            let t_us = round * 50_000;
            let mut fb = Vec::new();
            for i in 0..8u64 {
                let send_us = t_us + i * 6_000;
                let send_t = epoch + Duration::from_micros(send_us);
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(send_us + 40_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(send_us + 20_000)),
                    cluster_id: None,
                });
                seq += 1;
            }
            ctrl.on_feedback(&fb, fb.last().unwrap().local_recv_time);
        }

        // Now simulate a competing TCP CUBIC standing queue of 120ms while our throughput drops.
        for round in 20..80u64 {
            let t_us = round * 50_000;
            let mut fb = Vec::new();
            for i in 0..3u64 {
                let send_us = t_us + i * 16_000;
                let send_t = epoch + Duration::from_micros(send_us);
                ctrl.on_twcc_packet_sent(seq, 1200, send_t);
                fb.push(BwePacketFeedback {
                    seq,
                    size: 1200,
                    local_send_time: send_t,
                    local_recv_time: epoch + Duration::from_micros(send_us + 160_000),
                    remote_recv_time: Some(epoch + Duration::from_micros(send_us + 140_000)),
                    cluster_id: None,
                });
                seq += 1;
            }
            ctrl.on_feedback(&fb, fb.last().unwrap().local_recv_time);
        }

        assert!(
            ctrl.qdelay_target() > QDELAY_TARGET_LO * 1.5,
            "expected qdelay_target to adapt upward under TCP standing queue, got {}",
            ctrl.qdelay_target()
        );
    }
}
