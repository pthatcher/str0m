//! Bandwidth estimation.

use std::panic::{RefUnwindSafe, UnwindSafe};
use std::time::{Duration, Instant};

use crate::poll::RtcMut;
use crate::{Rtc, rtp_::Mid};

pub use crate::bwe_::scream::ScreamV2;
pub use crate::rtp_::Bitrate;

/// Built-in send-side bandwidth estimation algorithm selectable in [`crate::RtcConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum BweAlgorithm {
    /// Default Google Congestion Control (GoogCC) estimator.
    #[default]
    GoogCc,
    /// Clean-room SCReAM v2 (`draft-johansson-ccwg-rfc8298bis-screamv2-04`) with L4S ECN.
    ScreamV2,
}

/// Feedback for a single TWCC-tracked packet passed to a [`BweController`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BwePacketFeedback {
    /// Transport-wide sequence number.
    pub seq: u64,
    /// Payload size in bytes.
    pub size: usize,
    /// Local time when the packet was sent.
    pub local_send_time: Instant,
    /// Local time when the feedback report arrived.
    pub local_recv_time: Instant,
    /// Remote arrival time reported in TWCC, or `None` if the packet was lost.
    pub remote_recv_time: Option<Instant>,
    /// Optional probe cluster identifier.
    pub cluster_id: Option<u64>,
}

/// Pacing and congestion-window directives produced by a [`BweController`].
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct BwePacingConfig {
    /// Target pacing bitrate. `None` uses str0m's default pacing calculation.
    pub pacing_rate: Option<Bitrate>,
    /// Maximum bytes allowed in flight before the pacer holds paced media packets.
    /// `None` disables congestion-window pushback.
    pub max_data_in_flight: Option<usize>,
    /// Current tracked bytes in flight (used together with `max_data_in_flight`).
    pub bytes_in_flight: usize,
    /// Optional cap on the pacer's burst interval. `Some(Duration::ZERO)` enables
    /// smooth per-packet pacing (`t_pace = packet_size / pacing_rate`), as required
    /// by SCReAM v2 (Section 4.3.3) and L4S. `None` keeps str0m's 40 ms default.
    pub max_burst_interval: Option<Duration>,
}

/// Pluggable send-side bandwidth estimation and congestion controller.
///
/// Implementations are sans-I/O: all timestamps come from `now: Instant` arguments.
pub trait BweController: Send + Sync + UnwindSafe + RefUnwindSafe {
    /// Process a batch of TWCC packet feedback records.
    fn on_feedback(&mut self, packets: &[BwePacketFeedback], now: Instant);

    /// Advance periodic controller state at `now`.
    fn handle_timeout(&mut self, desired_bitrate: Bitrate, now: Instant);

    /// Next deadline at which [`Self::handle_timeout`] should be called, if any.
    fn poll_timeout(&self) -> Option<Instant>;

    /// Latest target bitrate estimate, if available.
    fn last_estimate(&self) -> Option<Bitrate>;

    /// Whether the controller is currently signaling congestion / overuse.
    fn is_overusing(&self) -> bool {
        false
    }

    /// Notify the controller that a media or padding packet was transmitted.
    fn on_media_sent(&mut self, _bytes: usize, _is_padding: bool, _now: Instant) {}

    /// Notify the controller that a TWCC-tracked packet was transmitted.
    fn on_twcc_packet_sent(&mut self, _seq: u64, _bytes: usize, _now: Instant) {}

    /// Notify the controller of L4S / ECN-CE marks observed on the path.
    fn on_ecn_ce(&mut self, _ce_packets: u32, _delivered_packets: u32, _now: Instant) {}

    /// Configure minimum and desired bitrate bounds.
    fn set_bitrate(&mut self, _minimum: Bitrate, _desired: Bitrate) {}

    /// Reset controller state to a new initial bitrate.
    fn reset(&mut self, initial_bitrate: Bitrate);

    /// Optional pacing and congestion-window pushback directives.
    fn pacing_config(&self, _now: Instant) -> BwePacingConfig {
        BwePacingConfig::default()
    }
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
/// Bandwidth estimation kind.
pub enum BweKind {
    /// Transport wide congestion control.
    ///
    /// Emits the current estimate with `can_probe: true` when probing becomes
    /// available, initially using the configured starting bitrate. Estimate
    /// updates follow while probing is available. On loss of probing capability,
    /// emits the last reported estimate once with `can_probe: false`, then
    /// suppresses updates until probing becomes available again.
    Twcc {
        /// Estimated available bitrate. Initially this is the configured starting bitrate.
        /// When probing becomes unavailable, this retains the last estimate.
        estimate: Bitrate,
        /// Whether the local BWE can currently probe for capacity.
        ///
        /// Requires BWE to be enabled, SRTP keys, and a sending media section
        /// supporting TWCC feedback and the transport sequence extension.
        /// This does not guarantee that feedback is arriving.
        can_probe: bool,
    },
    /// REMB (Receiver Estimated Maximum Bitrate)
    Remb {
        /// Bitrate reported by the remote receiver.
        estimate: Bitrate,
        /// Media section associated with the report.
        mid: Mid,
    },
}

/// Access to the Bandwidth Estimate subsystem.
///
// The inner `RtcMut` arms the readiness on mutable deref only; see `crate::poll`.
pub struct Bwe<'a>(pub(crate) RtcMut<'a>);

impl<'a> Bwe<'a> {
    pub(crate) fn new(rtc: &'a mut Rtc) -> Self {
        Bwe(RtcMut::new(rtc))
    }

    /// Configure the minimum transmit bitrate and desired bandwidth.
    ///
    /// `minimum` is the total outgoing rate to sustain with media and padding. When
    /// media sends less, padding fills the gap, capped by the current bandwidth
    /// estimate. Padding is suppressed during overuse and requires an active sending
    /// media section with TWCC feedback and a usable padding source. This is not guaranteed bandwidth.
    /// The automatic 50 kbit/s padding target remains a floor, even with a zero
    /// minimum, and is also capped by the estimate. The minimum is clamped to
    /// `desired`; it does not force a probe or raise the estimate.
    ///
    /// `desired` is the bitrate you would like to eventually send at. BWE tries to
    /// discover this capacity through probing. It is not a hard ceiling: probes
    /// may exceed it, and the network may not sustain it. Allocate media using the
    /// estimates from [`Event::EgressBitrateEstimate`][crate::Event::EgressBitrateEstimate].
    ///
    /// Increasing the desired bitrate above the current estimate can trigger an allocation
    /// probe, whether or not the application is currently sending below its estimated capacity.
    /// Initial probing and congestion conditions can suppress this probe. Repeating or reducing
    /// the desired bitrate does not request an allocation probe.
    ///
    /// An SFU can set `minimum` to the rate needed to start its next video layer,
    /// and `desired` to the rate needed for its preferred quality. As the estimate
    /// grows, more padding is allowed until media can take its place. Lower the
    /// minimum when sustained traffic is no longer wanted.
    ///
    /// This only has an effect when BWE is enabled via
    /// [`RtcConfig::enable_bwe`][crate::RtcConfig::enable_bwe]. Both rates are retained
    /// across [`reset`][Self::reset].
    ///
    /// # Example
    ///
    /// ```
    /// # use str0m::{Rtc, bwe::Bitrate};
    /// # let mut rtc = Rtc::builder().enable_bwe(Some(Bitrate::kbps(300))).build(std::time::Instant::now());
    /// // Sustain traffic toward the next layer while probing for the preferred rate.
    /// rtc.bwe().set_bitrate(Bitrate::kbps(800), Bitrate::mbps(3));
    /// ```
    pub fn set_bitrate(&mut self, minimum: Bitrate, desired: Bitrate) {
        let mut m = self.0.mutate();
        m.session.set_bwe_bitrate(minimum, desired);
        // Reconfiguring BWE only re-arms the estimator/pacer timers; any probing
        // padding is produced later from the timeout path, so no event is queued.
        m.no_events();
    }

    /// Reset the BWE with a new init_bitrate
    ///
    /// This discards the current estimator state and starts estimation again
    /// from `init_bitrate`. Normal transitions from audio-only to video sending
    /// do not require a reset: with TWCC negotiated, probing can discover
    /// capacity before video starts. The desired bitrate controls the capacity
    /// the estimator attempts to discover.
    pub fn reset(&mut self, init_bitrate: Bitrate) {
        let mut m = self.0.mutate();
        m.session.reset_bwe(init_bitrate);
        // Resetting the estimator moves no output, only timers.
        m.no_events();
    }

    /// Report L4S / ECN-CE marks observed on the forward path.
    ///
    /// Controllers that support RFC 9330 L4S ECN (such as SCReAM v2) use this
    /// feedback to update their CE marking fraction and congestion window.
    pub fn report_ecn_ce(&mut self, ce_packets: u32, delivered_packets: u32, now: Instant) {
        let mut m = self.0.mutate();
        m.session.report_ecn_ce(ce_packets, delivered_packets, now);
    }
}
