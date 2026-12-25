//! The bounded mark, as the enclave reports it.
//!
//! The enclave caps how far the mark may move per second of ledger time. During a fast move (or when
//! the quotes are wrong) the mark trails the quote median: it is "clamped", and lags in the direction
//! of the median. This module polls the enclave's price status, keeps the latest reading for the
//! public market data, and warns when the mark stays clamped across consecutive polls. It changes
//! nothing about trading.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tracing::{info, warn};

use crate::types::FP8;

/// One reading of the bounded mark.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub clamped: bool,
    /// The unbounded quote median (FP8 raw).
    pub median: i64,
    /// The bounded mark of the head batch (FP8 raw).
    pub pin: i64,
    /// The head batch's ledger time (ripple epoch seconds).
    pub pin_time: u64,
}

/// The reading out of a price status, or `None` when the enclave reports none (a build without the
/// mark bound, or no pin yet).
pub fn parse_reading(st: &Value) -> Option<Reading> {
    if st.get("log_pin_set").and_then(Value::as_bool) != Some(true) {
        return None;
    }
    let fp8 = |k: &str| {
        st.get(k)
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<FP8>().ok())
            .map(|f| f.raw())
    };
    Some(Reading {
        clamped: st.get("log_clamped").and_then(Value::as_bool)?,
        median: fp8("log_median")?,
        pin: fp8("log_pin")?,
        pin_time: st
            .get("log_pin_time_ripple_epoch")
            .and_then(Value::as_u64)?,
    })
}

/// The latest reading, shared with the API.
#[derive(Debug, Default)]
pub struct MarkClampState {
    known: AtomicBool,
    clamped: AtomicBool,
    median: AtomicI64,
    pin: AtomicI64,
    pin_time: AtomicU64,
    /// Consecutive polls the mark has been clamped.
    run: AtomicU32,
}

impl MarkClampState {
    pub fn store(&self, r: Option<Reading>, run: u32) {
        match r {
            Some(r) => {
                self.clamped.store(r.clamped, Ordering::Relaxed);
                self.median.store(r.median, Ordering::Relaxed);
                self.pin.store(r.pin, Ordering::Relaxed);
                self.pin_time.store(r.pin_time, Ordering::Relaxed);
                self.run.store(run, Ordering::Relaxed);
                self.known.store(true, Ordering::Relaxed);
            }
            None => self.known.store(false, Ordering::Relaxed),
        }
    }

    /// The fields for the market data: all null when nothing is known.
    pub fn to_json(&self) -> Value {
        if !self.known.load(Ordering::Relaxed) {
            return json!({
                "mark_clamped": Value::Null,
                "mark_median": Value::Null,
                "mark_pin": Value::Null,
                "mark_pin_time_ripple_epoch": Value::Null,
                "mark_clamped_polls": Value::Null,
            });
        }
        json!({
            "mark_clamped": self.clamped.load(Ordering::Relaxed),
            "mark_median": FP8(self.median.load(Ordering::Relaxed)).to_string(),
            "mark_pin": FP8(self.pin.load(Ordering::Relaxed)).to_string(),
            "mark_pin_time_ripple_epoch": self.pin_time.load(Ordering::Relaxed),
            "mark_clamped_polls": self.run.load(Ordering::Relaxed),
        })
    }
}

/// What one poll means for the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunEvent {
    None,
    /// The mark has now been clamped for `polls` consecutive polls (the threshold).
    Raised {
        polls: u32,
    },
    /// Still clamped: repeated every `threshold` polls after it was raised.
    Still {
        polls: u32,
    },
    /// Clamped for `polls` polls (at least the threshold), now released.
    Cleared {
        polls: u32,
    },
}

/// Counts consecutive clamped polls.
#[derive(Debug, Clone)]
pub struct ClampRun {
    threshold: u32,
    run: u32,
}

impl ClampRun {
    /// `threshold` is at least 1.
    pub fn new(threshold: u32) -> Self {
        Self {
            threshold: threshold.max(1),
            run: 0,
        }
    }

    pub fn run(&self) -> u32 {
        self.run
    }

    pub fn observe(&mut self, clamped: bool) -> RunEvent {
        if !clamped {
            let prev = self.run;
            self.run = 0;
            return if prev >= self.threshold {
                RunEvent::Cleared { polls: prev }
            } else {
                RunEvent::None
            };
        }
        self.run = self.run.saturating_add(1);
        if self.run == self.threshold {
            RunEvent::Raised { polls: self.run }
        } else if self.run > self.threshold && (self.run - self.threshold) % self.threshold == 0 {
            RunEvent::Still { polls: self.run }
        } else {
            RunEvent::None
        }
    }
}

/// Poll the price status every `every`; publish the reading; warn on a run of clamped polls.
pub async fn run_monitor(
    perp: crate::perp_client::PerpClient,
    state: Arc<MarkClampState>,
    every: Duration,
    threshold: u32,
) {
    let mut run = ClampRun::new(threshold);
    loop {
        if let Ok(st) = perp.price_status().await {
            let r = parse_reading(&st);
            // no reading: the run cannot be judged, so it restarts
            let ev = run.observe(r.map(|r| r.clamped).unwrap_or(false));
            state.store(r, run.run());
            match (ev, r) {
                (RunEvent::Raised { polls }, Some(r)) | (RunEvent::Still { polls }, Some(r)) => {
                    warn!(
                        polls,
                        mark = %FP8(r.pin),
                        median = %FP8(r.median),
                        "the mark is held back by its per-second bound: it lags the quote median \
                         (a fast market, or wrong quotes)"
                    )
                }
                (RunEvent::Cleared { polls }, _) => {
                    info!(polls, "the mark caught up with the quote median")
                }
                _ => {}
            }
        }
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(pin_set: bool, clamped: bool) -> Value {
        json!({
            "status": "success",
            "mark_price": "0.50000000",
            "fill_band_bp": 200,
            "log_pin_set": pin_set,
            "log_pin": "0.50000000",
            "log_median": "0.52000000",
            "log_clamped": clamped,
            "log_pin_time_ripple_epoch": 820_000_000u64,
        })
    }

    #[test]
    fn a_reading_needs_a_pin() {
        let r = parse_reading(&status(true, true)).unwrap();
        assert!(r.clamped);
        assert_eq!(r.pin, 50_000_000);
        assert_eq!(r.median, 52_000_000);
        assert_eq!(r.pin_time, 820_000_000);
        assert_eq!(parse_reading(&status(false, true)), None);
        // an enclave without the mark bound reports no log_* fields
        assert_eq!(
            parse_reading(&json!({"status": "success", "fill_band_bp": 200})),
            None
        );
    }

    #[test]
    fn the_alert_rises_at_the_threshold_repeats_and_clears() {
        let mut r = ClampRun::new(3);
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::Raised { polls: 3 });
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::Still { polls: 6 });
        assert_eq!(r.observe(false), RunEvent::Cleared { polls: 6 });
        assert_eq!(r.run(), 0);
    }

    #[test]
    fn a_short_run_never_alerts() {
        let mut r = ClampRun::new(3);
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::None);
        assert_eq!(r.observe(false), RunEvent::None);
        assert_eq!(r.observe(true), RunEvent::None);
    }

    #[test]
    fn a_zero_threshold_means_one() {
        let mut r = ClampRun::new(0);
        assert_eq!(r.observe(true), RunEvent::Raised { polls: 1 });
        assert_eq!(r.observe(true), RunEvent::Still { polls: 2 });
    }

    #[test]
    fn the_market_data_shows_nulls_until_a_reading() {
        let s = MarkClampState::default();
        assert_eq!(s.to_json()["mark_clamped"], Value::Null);
        s.store(parse_reading(&status(true, true)), 4);
        let j = s.to_json();
        assert_eq!(j["mark_clamped"], true);
        assert_eq!(j["mark_median"], "0.52000000");
        assert_eq!(j["mark_pin"], "0.50000000");
        assert_eq!(j["mark_clamped_polls"], 4);
        s.store(None, 0);
        assert_eq!(s.to_json()["mark_clamped"], Value::Null);
    }
}
