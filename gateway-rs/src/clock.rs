//! Sleep-advancing monotonic clock abstraction (`CLOCK_MONOTONIC`) and
//! deterministic virtual clock for Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Per `docs/M-1-ARCHITECTURE-DECISIONS.md` (§0, §8, §9.1), all production
//! lease and deadline checks MUST read `libc::clock_gettime(libc::CLOCK_MONOTONIC)`
//! in exact integer nanoseconds ([`MonotonicNs`] / `u64`). On macOS,
//! `CLOCK_MONOTONIC` advances across system sleep, whereas `std::time::Instant`
//! (`CLOCK_UPTIME_RAW`) pauses during sleep and would dangerously preserve
//! expired security leases after wake.

use crate::types::{secs_to_ns, MonotonicNs, NS_PER_MS, NS_PER_SEC};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Monotonic clock source returning exact integer nanoseconds (`u64`).
///
/// Production code uses [`SystemMonotonicClock`] backed by
/// `libc::clock_gettime(libc::CLOCK_MONOTONIC)`. Deterministic unit and
/// integration tests use [`VirtualClock`].
pub trait Clock: Send + Sync + fmt::Debug {
    /// Return the current monotonic timestamp in exact integer nanoseconds.
    fn now_ns(&self) -> u64;

    /// Return the current monotonic timestamp in floating-point seconds.
    ///
    /// Intended for diagnostics and display only; security-critical lease and
    /// deadline checks MUST compare exact integer nanoseconds from [`Self::now_ns`].
    fn now_secs_f64(&self) -> f64 {
        ns_to_secs_f64(self.now_ns())
    }
}

impl<T: Clock + ?Sized> Clock for &T {
    #[inline]
    fn now_ns(&self) -> u64 {
        (**self).now_ns()
    }
}

impl<T: Clock + ?Sized> Clock for Box<T> {
    #[inline]
    fn now_ns(&self) -> u64 {
        (**self).now_ns()
    }
}

impl<T: Clock + ?Sized> Clock for Arc<T> {
    #[inline]
    fn now_ns(&self) -> u64 {
        (**self).now_ns()
    }
}

/// Convert a POSIX `timespec` pair into exact integer nanoseconds (`u64`).
///
/// Rejects negative seconds, negative nanoseconds, `tv_nsec >= 1_000_000_000`,
/// and arithmetic overflow.
fn timespec_to_ns(tv_sec: libc::time_t, tv_nsec: libc::c_long) -> Option<MonotonicNs> {
    let secs = u64::try_from(tv_sec).ok()?;
    let nsecs = u64::try_from(tv_nsec).ok()?;
    if nsecs >= NS_PER_SEC {
        return None;
    }
    secs.checked_mul(NS_PER_SEC)?.checked_add(nsecs)
}

/// Read the OS sleep-advancing monotonic clock in exact integer nanoseconds.
///
/// Calls `libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)` directly and NEVER
/// uses `std::time::Instant` (`CLOCK_UPTIME_RAW` on macOS, which stops ticking
/// during system sleep).
///
/// # Panics
/// Panics if `libc::clock_gettime(libc::CLOCK_MONOTONIC, ...)` fails or returns
/// an out-of-range `timespec`.
pub fn monotonic_now_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a properly aligned, writable `libc::timespec` on the stack,
    // and `CLOCK_MONOTONIC` is a valid POSIX/Darwin clock identifier.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    assert_eq!(
        rc,
        0,
        "libc::clock_gettime(CLOCK_MONOTONIC) failed: {}",
        std::io::Error::last_os_error()
    );
    timespec_to_ns(ts.tv_sec, ts.tv_nsec)
        .expect("libc::clock_gettime(CLOCK_MONOTONIC) returned invalid timespec")
}

/// Convert an exact integer nanosecond timestamp or duration to floating-point seconds.
///
/// Intended for diagnostics, logging, and legacy float compatibility; lease
/// boundary comparisons MUST stay in integer nanoseconds (`MonotonicNs`).
#[inline]
pub fn ns_to_secs_f64(ns: u64) -> f64 {
    (ns as f64) / (NS_PER_SEC as f64)
}

/// Production monotonic clock backed by `libc::clock_gettime(libc::CLOCK_MONOTONIC)`.
///
/// Advances continuously across macOS system sleep so expired leases fail closed
/// immediately on wake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMonotonicClock;

impl SystemMonotonicClock {
    /// Construct a new [`SystemMonotonicClock`].
    #[inline]
    pub const fn new() -> Self {
        Self
    }
}

impl Clock for SystemMonotonicClock {
    #[inline]
    fn now_ns(&self) -> u64 {
        monotonic_now_ns()
    }
}

/// Deterministic atomic virtual clock (`AtomicU64`) for unit and integration tests.
///
/// Share across threads/tasks via `Arc<VirtualClock>` (intentionally not `Clone`
/// so callers cannot accidentally fork independent time counters).
#[derive(Debug, Default)]
pub struct VirtualClock {
    now_ns: AtomicU64,
}

impl VirtualClock {
    /// Create a virtual clock initialized to `initial_ns` nanoseconds.
    #[inline]
    pub const fn new(initial_ns: u64) -> Self {
        Self {
            now_ns: AtomicU64::new(initial_ns),
        }
    }

    /// Create a virtual clock initialized to `initial_secs` whole seconds
    /// (saturating at `u64::MAX` nanoseconds).
    #[inline]
    pub const fn from_secs(initial_secs: u64) -> Self {
        Self::new(initial_secs.saturating_mul(NS_PER_SEC))
    }

    /// Create a virtual clock from a finite, non-negative timestamp in seconds.
    ///
    /// Returns `None` for `NaN`, infinite, negative, or overflowing values.
    pub fn from_secs_f64(initial_secs: f64) -> Option<Self> {
        secs_to_ns(initial_secs).map(Self::new)
    }

    /// Read the current virtual timestamp in nanoseconds.
    #[inline]
    pub fn now_ns(&self) -> u64 {
        self.now_ns.load(Ordering::SeqCst)
    }

    /// Set the virtual clock to an exact nanosecond timestamp `ns`.
    #[inline]
    pub fn set_ns(&self, ns: u64) {
        self.now_ns.store(ns, Ordering::SeqCst);
    }

    /// Set the virtual clock to `secs` whole seconds (saturating at `u64::MAX` ns).
    #[inline]
    pub fn set_secs(&self, secs: u64) {
        self.set_ns(secs.saturating_mul(NS_PER_SEC));
    }

    /// Atomically advance the virtual clock by `delta_ns` nanoseconds using
    /// saturating addition (never wraps around `u64::MAX`), returning the new timestamp.
    pub fn advance_ns(&self, delta_ns: u64) -> u64 {
        let mut cur = self.now_ns.load(Ordering::SeqCst);
        loop {
            let next = cur.saturating_add(delta_ns);
            match self.now_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return next,
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically advance the virtual clock by `delta_ms` milliseconds, returning the new timestamp.
    pub fn advance_ms(&self, delta_ms: u64) -> u64 {
        self.advance_ns(delta_ms.saturating_mul(NS_PER_MS))
    }

    /// Atomically advance the virtual clock by `delta_secs` seconds, returning the new timestamp.
    pub fn advance_secs(&self, delta_secs: u64) -> u64 {
        self.advance_ns(delta_secs.saturating_mul(NS_PER_SEC))
    }

    /// Atomically advance the virtual clock by a [`Duration`], saturating at `u64::MAX` ns,
    /// returning the new timestamp.
    pub fn advance(&self, delta: Duration) -> u64 {
        let delta_ns = u64::try_from(delta.as_nanos()).unwrap_or(u64::MAX);
        self.advance_ns(delta_ns)
    }
}

impl Clock for VirtualClock {
    #[inline]
    fn now_ns(&self) -> u64 {
        VirtualClock::now_ns(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AUDIT_LEASE_NS, RECHECK_LIMIT_NS};
    use std::thread;

    #[test]
    fn monotonic_now_ns_is_positive_and_advances() {
        let t0 = monotonic_now_ns();
        assert!(t0 > 0, "CLOCK_MONOTONIC should return positive nanoseconds");

        let mut prev = t0;
        for _ in 0..64 {
            let cur = monotonic_now_ns();
            assert!(cur >= prev, "CLOCK_MONOTONIC moved backward: {cur} < {prev}");
            prev = cur;
        }

        thread::sleep(Duration::from_millis(10));
        let t1 = monotonic_now_ns();
        let elapsed = t1.saturating_sub(t0);
        assert!(
            elapsed >= 5 * NS_PER_MS,
            "expected >= 5ms elapsed in nanoseconds, got {elapsed}ns"
        );
        assert!(
            elapsed < 30 * NS_PER_SEC,
            "unexpectedly huge monotonic delta: {elapsed}ns"
        );
    }

    #[test]
    fn system_monotonic_clock_works_directly_and_via_trait_wrappers() {
        let clock = SystemMonotonicClock::new();
        let default_clock = SystemMonotonicClock::default();
        let ref_clock: &dyn Clock = &clock;
        let boxed_clock: Box<dyn Clock> = Box::new(default_clock);
        let arc_clock: Arc<dyn Clock> = Arc::new(SystemMonotonicClock);

        let a = monotonic_now_ns();
        let b = clock.now_ns();
        let c = ref_clock.now_ns();
        let d = boxed_clock.now_ns();
        let e = arc_clock.now_ns();
        let secs = arc_clock.now_secs_f64();

        assert!(b >= a);
        assert!(c >= b);
        assert!(d >= c);
        assert!(e >= d);
        assert!(secs.is_finite() && secs > 0.0);
    }

    #[test]
    fn virtual_clock_constructors_set_and_advance() {
        let zero = VirtualClock::default();
        assert_eq!(zero.now_ns(), 0);
        assert_eq!(zero.now_secs_f64(), 0.0);

        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let dyn_clock: Arc<dyn Clock> = clock.clone();
        assert_eq!(dyn_clock.now_ns(), 1_000 * NS_PER_SEC);
        assert_eq!(dyn_clock.now_secs_f64(), 1_000.0);

        // Exact integer arithmetic avoids IEEE-754 f64 drift at 1000.1 -> 1000.3.
        let t_pause = clock.advance_ms(100);
        assert_eq!(t_pause, 1_000 * NS_PER_SEC + 100 * NS_PER_MS);
        let t_deadline = clock.advance_ns(RECHECK_LIMIT_NS);
        assert_eq!(t_deadline - t_pause, RECHECK_LIMIT_NS);
        assert_eq!(dyn_clock.now_ns(), 1_000 * NS_PER_SEC + 300 * NS_PER_MS);

        // Simulated macOS sleep jump past AUDIT_LEASE_NS (2.5s).
        let after_sleep = clock.advance(Duration::from_millis(2_500));
        assert_eq!(after_sleep - t_deadline, AUDIT_LEASE_NS);

        let after_secs = clock.advance_secs(5);
        assert_eq!(after_secs - after_sleep, 5 * NS_PER_SEC);

        clock.set_ns(42);
        assert_eq!(dyn_clock.now_ns(), 42);
        clock.set_secs(7);
        assert_eq!(dyn_clock.now_ns(), 7 * NS_PER_SEC);

        assert_eq!(
            VirtualClock::from_secs_f64(2.5).unwrap().now_ns(),
            2_500_000_000
        );
        assert!(VirtualClock::from_secs_f64(-0.1).is_none());
        assert!(VirtualClock::from_secs_f64(f64::NAN).is_none());
        assert!(VirtualClock::from_secs_f64(f64::INFINITY).is_none());
    }

    #[test]
    fn virtual_clock_saturates_instead_of_wrapping() {
        let clock = VirtualClock::new(u64::MAX - 10);
        assert_eq!(clock.advance_ns(25), u64::MAX);
        assert_eq!(clock.now_ns(), u64::MAX);
        assert_eq!(clock.advance_secs(1), u64::MAX);
        assert_eq!(clock.advance(Duration::MAX), u64::MAX);
    }

    #[test]
    fn virtual_clock_is_thread_safe_under_concurrent_advances() {
        let clock = Arc::new(VirtualClock::new(1_000));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = clock.clone();
            handles.push(thread::spawn(move || {
                for _ in 0..250 {
                    c.advance_ns(10);
                }
            }));
        }
        for handle in handles {
            handle.join().expect("worker thread panicked");
        }
        assert_eq!(clock.now_ns(), 1_000 + 8 * 250 * 10);
    }

    #[test]
    fn ns_to_secs_f64_converts_accurately() {
        assert_eq!(ns_to_secs_f64(0), 0.0);
        assert_eq!(ns_to_secs_f64(NS_PER_SEC), 1.0);
        assert_eq!(ns_to_secs_f64(2_500_000_000), 2.5);
        assert_eq!(ns_to_secs_f64(200_000_000), 0.2);
        assert!((ns_to_secs_f64(1) - 1e-9).abs() < 1e-18);
    }

    #[test]
    fn timespec_to_ns_validates_bounds_and_overflow() {
        assert_eq!(timespec_to_ns(0, 0), Some(0));
        assert_eq!(timespec_to_ns(1, 500_000_000), Some(1_500_000_000));
        assert_eq!(
            timespec_to_ns(12, 999_999_999),
            Some(12_999_999_999)
        );

        // Negative values and tv_nsec >= 1s must be rejected.
        assert_eq!(timespec_to_ns(-1, 0), None);
        assert_eq!(timespec_to_ns(0, -1), None);
        assert_eq!(timespec_to_ns(0, NS_PER_SEC as libc::c_long), None);
        assert_eq!(timespec_to_ns(0, (NS_PER_SEC + 1) as libc::c_long), None);

        // Overflowing seconds multiplication must be rejected.
        assert_eq!(timespec_to_ns(libc::time_t::MAX, 0), None);
    }
}
