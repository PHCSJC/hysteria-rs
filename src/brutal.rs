use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::any::Any;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PKT_INFO_SLOT_COUNT: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MIN_ACK_RATE: f64 = 0.8;
const UPDATE_STRIDE: u32 = 16;
const DEBUG_PRINT_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Default)]
struct PktInfo {
    sec: u64,
    ack: u64,
    loss: u64,
}

#[derive(Clone)]
pub struct BrutalController {
    shared_bps: Arc<AtomicU64>, // live target bytes/sec (updated on control handshake)
    cwnd_mult: f64,
    mtu: u16,
    rtt: Duration,
    ack_rate: f64,
    epoch: Instant,
    slots: [PktInfo; PKT_INFO_SLOT_COUNT],
    since_update: u32,
    debug: bool,
    last_print: Instant,
}

impl BrutalController {
    pub fn new(shared_bps: Arc<AtomicU64>, cwnd_mult: f64, mtu: u16, now: Instant) -> Self {
        let debug = std::env::var("HYSTERIA_BRUTAL_DEBUG")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        Self {
            shared_bps,
            cwnd_mult: cwnd_mult.clamp(0.5, 4.0),
            mtu,
            rtt: Duration::from_millis(100),
            ack_rate: 1.0,
            epoch: now,
            slots: [PktInfo::default(); PKT_INFO_SLOT_COUNT],
            since_update: 0,
            debug,
            last_print: now,
        }
    }

    #[inline]
    fn target_bps(&self) -> u64 {
        self.shared_bps.load(Ordering::Relaxed).max(128 * 1024)
    }

    #[inline]
    fn sec_of(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.epoch).as_secs() + 1
    }

    #[inline]
    fn record(&mut self, now: Instant, is_loss: bool) {
        let sec = self.sec_of(now);
        let idx = (sec as usize) % PKT_INFO_SLOT_COUNT;
        let rolled = self.slots[idx].sec != sec;
        if rolled {
            self.slots[idx] = PktInfo {
                sec,
                ack: if is_loss { 0 } else { 1 },
                loss: if is_loss { 1 } else { 0 },
            };
        } else if is_loss {
            self.slots[idx].loss += 1;
        } else {
            self.slots[idx].ack += 1;
        }
        self.since_update += 1;
        if rolled || self.since_update >= UPDATE_STRIDE {
            self.since_update = 0;
            self.update_ack_rate(sec, now);
        }
    }

    fn update_ack_rate(&mut self, cur_sec: u64, now: Instant) {
        let min_sec = cur_sec.saturating_sub(PKT_INFO_SLOT_COUNT as u64);
        let mut ack_cnt = 0u64;
        let mut loss_cnt = 0u64;
        for s in &self.slots {
            if s.sec >= min_sec && s.sec != 0 {
                ack_cnt += s.ack;
                loss_cnt += s.loss;
            }
        }
        let total = ack_cnt + loss_cnt;
        if total < MIN_SAMPLE_COUNT {
            self.ack_rate = 1.0;
            if self.debug {
                self.maybe_debug(now, total, ack_cnt, loss_cnt, "low-samples");
            }
            return;
        }
        let rate = ack_cnt as f64 / total as f64;
        if rate < MIN_ACK_RATE {
            self.ack_rate = MIN_ACK_RATE;
            if self.debug {
                self.maybe_debug(now, total, ack_cnt, loss_cnt, "clamped-0.80");
            }
            return;
        }
        self.ack_rate = rate;
        if self.debug {
            self.maybe_debug(now, total, ack_cnt, loss_cnt, "tracked");
        }
    }

    fn maybe_debug(&mut self, now: Instant, total: u64, ack: u64, loss: u64, tag: &str) {
        if now.duration_since(self.last_print) >= DEBUG_PRINT_INTERVAL {
            self.last_print = now;
            tracing::info!(
                "[Brutal] {} ack_rate={:.2} total={} ack={} loss={} rtt={}ms target_mbps={:.1} mult={:.2}",
                tag,
                self.ack_rate,
                total,
                ack,
                loss,
                self.rtt.as_millis(),
                (self.target_bps() as f64 * 8.0) / 1e6,
                self.cwnd_mult
            );
        }
    }
}

impl Controller for BrutalController {
    #[inline]
    fn on_ack(
        &mut self,
        now: Instant,
        _sent: Instant,
        _bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        let srtt = rtt.get();
        if srtt > Duration::from_millis(1) {
            self.rtt = srtt;
        }
        self.record(now, false);
    }

    #[inline]
    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            self.record(now, true);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu.max(1200);
    }

    #[inline]
    fn window(&self) -> u64 {
        let rtt_s = self.rtt.as_secs_f64().max(0.005);
        let cwnd = (self.target_bps() as f64 * rtt_s * self.cwnd_mult / self.ack_rate) as u64;
        cwnd.max(u64::from(self.mtu))
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.window();
        m.pacing_rate = Some(((self.target_bps() as f64 * 8.0) / self.ack_rate) as u64);
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.window().max(10 * u64::from(self.mtu))
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

pub struct BrutalFactory {
    cap_bps: u64,
    shared_bps: Arc<AtomicU64>,
    cwnd_mult: f64,
    active_clients: AtomicUsize,
}

impl BrutalFactory {
    pub fn new(bps: u64, cwnd_mult: f64) -> Self {
        let cap = bps.max(128 * 1024);
        Self {
            cap_bps: cap,
            shared_bps: Arc::new(AtomicU64::new(cap)),
            cwnd_mult,
            active_clients: AtomicUsize::new(0),
        }
    }

    pub fn set_bps(&self, bps: u64) {
        let v = bps.max(128 * 1024);
        self.shared_bps.store(v, Ordering::Relaxed);
    }

    /// Updates target rate immediately for a single active client; when multiple
    /// clients are connected concurrently, falls back to the configured cap.
    pub fn on_client_negotiated(&self, negotiated_bps: u64) {
        let n = self.active_clients.fetch_add(1, Ordering::Relaxed) + 1;
        if n == 1 && negotiated_bps > 0 {
            self.set_bps(negotiated_bps.min(self.cap_bps));
        } else {
            self.set_bps(self.cap_bps);
        }
    }

    pub fn on_client_disconnected(&self) {
        let prev = self.active_clients.fetch_sub(1, Ordering::Relaxed);
        if prev <= 1 {
            self.set_bps(self.cap_bps);
        }
    }
}

impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController::new(
            self.shared_bps.clone(),
            self.cwnd_mult,
            current_mtu,
            now,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_rate_bounds_and_cwnd_floor() {
        let now = Instant::now();
        let bps = Arc::new(AtomicU64::new(1_000_000));
        let mut c = BrutalController::new(bps.clone(), 1.0, 1200, now);

        // Single loss before MIN_SAMPLE_COUNT must keep ack_rate = 1.0 (never 0 / +Inf).
        c.record(now, true);
        c.update_ack_rate(c.sec_of(now), now);
        assert_eq!(c.ack_rate, 1.0);

        // Heavy loss (>20%) with enough samples must clamp at MIN_ACK_RATE.
        for _ in 0..20 {
            c.record(now, false);
        }
        for _ in 0..40 {
            c.record(now, true);
        }
        c.update_ack_rate(c.sec_of(now), now);
        assert_eq!(c.ack_rate, MIN_ACK_RATE);

        // Live rate update takes effect immediately on window().
        let w1 = c.window();
        bps.store(2_000_000, Ordering::Relaxed);
        assert!(c.window() > w1);

        // Low bps still respects mtu floor.
        let low = BrutalController::new(Arc::new(AtomicU64::new(100)), 1.0, 1280, now);
        assert!(low.window() >= 1280);
    }
}
