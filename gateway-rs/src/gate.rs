//! M2 linearizable revocation fence, cancellation-safe Tokio forwarder, waiting
//! queue, route admission coalescer, and fenced Layer-2 upstream dispatcher for
//! Claude Monitor 0.7 (`cfc-gateway`).
//!
//! Implements the exact contracts in `docs/M-1-ARCHITECTURE-DECISIONS.md` (§2.1,
//! §2.2, §9.1–§9.4):
//!
//! 1. **Linearizable revocation fence** ([`Gate`], [`FencePhase`], [`FenceState`]):
//!    - Protected by a `!Send` [`std::sync::RwLock`] that is NEVER held across
//!      any `.await` point (all lock acquisitions live strictly inside sync
//!      methods).
//!    - Paired with a lock-free `packed_gate: AtomicU64` encoding
//!      `(generation << 2) | (phase as u64)`.
//!    - [`Gate::block`], [`Gate::block_if_generation`], [`Gate::enter_audit_pause`],
//!      and [`Gate::close`] flip `packed_gate` with `Ordering::Release` FIRST and
//!      THEN acquire `fence.write()`, ensuring newly arriving readers bail out
//!      lock-free without starving the writer and establishing a strict
//!      happens-before barrier: **zero user-space writes can occur after
//!      `block()` or `enter_audit_pause()` returns**.
//!    - Every write/half-close checks `phase == Permitted && generation == conn_gen
//!      && clock.now_ns() < valid_until_ns` INSIDE `fence.read()` against
//!      `CLOCK_MONOTONIC` ([`Clock`]) so macOS sleep wakeups fail closed on the
//!      very first I/O attempt without waiting for an async tick.
//! 2. **Level-triggered watch & single deadline watchdog**:
//!    - Broadcasts [`WatchState`] over `tokio::sync::watch` ONLY on phase or
//!      generation transitions — routine lease renewals ([`Gate::renew_lease`])
//!      never wake active or waiting connections.
//!    - A single [`Gate::run_deadline_watchdog`] task sleeps passively on a
//!      [`tokio::sync::Notify`] when `Blocked` (zero idle polling wakeups!) and
//!      checks `CLOCK_MONOTONIC` when armed.
//! 3. **Cancellation-safe single-task bidirectional pump** ([`PumpState`], [`PumpBuffer`]):
//!    - Allocates `Box<[u8; 65536]>` ONLY after route admission and upstream
//!      connection succeed.
//!    - Explicit `pos`/`len` offsets; NEVER uses `AsyncWriteExt::write_all` or
//!      `tokio::io::copy_bidirectional`.
//!    - Handles `AuditPaused` cleanly without losing or retransmitting partially
//!      written bytes, preserves HTTP half-close EOF, and isolates per-connection
//!      client RST/errors from `Gate` state while failing closed on upstream
//!      connect failures via `block_if_generation(conn_gen, ...)`.
//! 4. **Waiting queue & zero-cache coalescer**:
//!    - `Arc<Semaphore>` capped at [`MAX_PENDING`] (`128`) with non-blocking
//!      `try_acquire_owned` (129th connection immediately EOF-closed), fixed
//!      [`RECOVERY_WAIT_NS`] (`120s`) wait deadline, and lazy [`MAX_PREBUF`]
//!      (`16 KiB`) pre-read with immediate dead-client/RST slot reclamation.
//!    - [`RouteAdmissionCoalescer`] coalesces ONLY concurrent callers already
//!      waiting before a live route check starts (clears `next_batch` before
//!      invoking the probe -> zero timed cache, isolated from individual caller
//!      cancellation).
//! 5. **Layer-2 upstream dispatch** (`crate::layer2::UpstreamMode`):
//!    - `ExternalPlain`: transparent L4 loopback forwarding.
//!    - `ManagedAuth`: minimal HTTP `CONNECT` (`httparse`, `<= 16 KiB`, strict
//!      CRLF, strips client `Proxy-Authorization`, rejects `Content-Length` /
//!      `Transfer-Encoding`, returns `405` on plaintext HTTP, rejects loopback /
//!      private / link-local targets, zero local DNS) -> RFC 1928/1929 SOCKS5
//!      (`0x02` auth only, rejects `0x00`, `CMD=0x01`, `ATYP=0x03` for domains,
//!      never forwards `407`) under the EXACT SAME `audit_pause`/fence barrier.

use crate::clock::{monotonic_now_ns, Clock, SystemMonotonicClock};
use crate::layer2::{
    parse_connect_request, validate_target_addr, volatile_zeroize_bytes, Layer2Error,
    ParseConnectOutcome, ProxyCredentials, TargetAddr, TargetHost, UpstreamMode, ZeroizingArray,
    ZeroizingBuf, HTTP_200_ESTABLISHED, MAX_CONNECT_HEADER_BYTES, SOCKS5_ATYP_DOMAIN,
    SOCKS5_ATYP_IPV4, SOCKS5_ATYP_IPV6, SOCKS5_AUTH_NONE, SOCKS5_AUTH_NO_ACCEPTABLE,
    SOCKS5_AUTH_STATUS_OK, SOCKS5_AUTH_USERPASS, SOCKS5_CMD_CONNECT, SOCKS5_REP_GENERAL_FAILURE,
    SOCKS5_REP_SUCCEEDED, SOCKS5_USERPASS_VERSION, SOCKS5_VERSION,
};
use crate::types::{
    MonotonicNs, ENTRY_PROBE_TIMEOUT_NS, MAX_PENDING, NS_PER_MS, NS_PER_SEC, RECOVERY_WAIT_NS,
};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::{AsRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock};
use std::time::Duration;
use tokio::net::tcp::{OwnedWriteHalf, WriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify, OwnedSemaphorePermit, Semaphore};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Bidirectional relay buffer size (`64 KiB`), allocated ONLY after admission
/// and upstream connection succeed.
pub const PUMP_BUF_SIZE: usize = 65_536;

/// Maximum lazy pre-read buffer per pending connection while queued offline
/// (`16 KiB`, worst-case `128 * 16 KiB = 2 MiB`). Bytes are NEVER parsed before
/// admission.
pub const MAX_PREBUF: usize = 16 * 1024;

/// Loopback upstream TCP dial timeout (`2s`, matching `Sources/guard.py`).
pub const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// End-to-end timeout for the built-in `ManagedAuth` CONNECT -> SOCKS5
/// handshake (`5s`, matching §2.2).
pub const LAYER2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum HTTP headers accepted in a client `CONNECT` request (`64`, §9.4).
pub const MAX_CONNECT_HEADERS: usize = 64;

/// Backoff duration after transient `EMFILE` / `ENFILE` accept errors.
pub const ACCEPT_EMFILE_BACKOFF: Duration = Duration::from_millis(50);

/// Maximum hostname length in RFC 1928 SOCKS5 `ATYP=0x03` (`255` bytes).
const MAX_SOCKS5_DOMAIN_LEN: usize = 255;

/// Bitmask for the 2-bit [`FencePhase`] tag inside `packed_gate`.
const PHASE_MASK: u64 = 0b11;

/// Maximum generation encodable in the upper 62 bits of `packed_gate`.
const MAX_PACKED_GENERATION: u64 = u64::MAX >> 2;

const REASON_DEFAULT_BLOCKED: &str = "启动时默认阻断";
const REASON_LEASE_EXPIRED: &str = "代理或保护租约已过期 · 网关已阻断";
const REASON_AUDIT_PAUSE_TIMEOUT: &str = "系统 ps 身份复核超时 · 保持阻断";

// ---------------------------------------------------------------------------
// 1. Linearizable Revocation Fence Types
// ---------------------------------------------------------------------------

/// Two-bit phase tag packed into `packed_gate: AtomicU64`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FencePhase {
    /// Hard blocked: no new upstreams may open and all existing streams close.
    Blocked = 0,
    /// Bounded transient `/bin/ps` audit recheck pause: existing streams of the
    /// current generation pause writes without losing buffered bytes or bumping
    /// `generation`.
    AuditPaused = 1,
    /// Traffic permitted for streams pinned to `generation` while
    /// `clock.now_ns() < valid_until_ns`.
    Permitted = 2,
    /// Gateway permanently closed.
    Closed = 3,
}

impl FencePhase {
    #[inline]
    pub const fn from_bits(bits: u64) -> Self {
        match bits & PHASE_MASK {
            0 => Self::Blocked,
            1 => Self::AuditPaused,
            2 => Self::Permitted,
            _ => Self::Closed,
        }
    }
}

/// Pack `(generation, phase)` into the lock-free `AtomicU64` fast-path word.
#[inline]
pub const fn pack_gate(generation: u64, phase: FencePhase) -> u64 {
    (generation << 2) | (phase as u64 & PHASE_MASK)
}

/// Unpack `(generation, phase)` from `packed_gate`.
#[inline]
pub const fn unpack_gate(packed: u64) -> (u64, FencePhase) {
    (packed >> 2, FencePhase::from_bits(packed))
}

/// Fixed loopback upstream configuration held inside [`FenceState`].
#[derive(Debug, Clone)]
pub struct UpstreamTarget {
    pub mode: UpstreamMode,
}

impl UpstreamTarget {
    /// Wrap a [`crate::layer2::UpstreamMode`] in an [`UpstreamTarget`].
    pub fn new(mode: UpstreamMode) -> Self {
        Self { mode }
    }

    /// Fixed loopback TCP port (`127.0.0.1:<port>`) for this upstream mode.
    pub const fn port(&self) -> u16 {
        self.mode.port()
    }

    /// Loopback socket address (`127.0.0.1:<port>`). Never non-loopback.
    pub const fn loopback_addr(&self) -> SocketAddr {
        self.mode.socket_addr()
    }
}

/// Authoritative gate state protected by `!Send` [`std::sync::RwLock`].
///
/// Lock guards are NEVER held across `.await` points: all accesses live inside
/// synchronous methods on [`Gate`].
#[derive(Debug, Clone)]
pub struct FenceState {
    pub phase: FencePhase,
    pub generation: u64,
    pub valid_until_ns: MonotonicNs,
    pub pause_deadline_ns: Option<MonotonicNs>,
    pub pause_id: u64,
    pub upstream: Arc<UpstreamTarget>,
    pub last_reason: String,
}

/// Level-triggered phase/generation state published over `tokio::sync::watch`.
///
/// Published ONLY when `phase` or `generation` changes — never on routine
/// `valid_until_ns` lease renewals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    Blocked {
        generation: u64,
    },
    AuditPaused {
        generation: u64,
        pause_id: u64,
        deadline_ns: MonotonicNs,
    },
    Permitted {
        generation: u64,
    },
    Closed,
}

/// Traffic direction used for atomic byte accounting in [`Gate::fenced_try_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Client -> Upstream loopback proxy.
    Upload,
    /// Upstream loopback proxy -> Client.
    Download,
}

/// Non-blocking write target accepted by [`Gate::fenced_try_write`] and
/// [`Gate::fenced_shutdown_write`].
///
/// Implemented for [`TcpStream`], [`WriteHalf`], and [`OwnedWriteHalf`] using
/// direct non-blocking `try_write` and `libc::shutdown(fd, libc::SHUT_WR)`.
pub trait FencedWriteTarget {
    /// Attempt a single non-blocking write syscall without awaiting.
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize>;

    /// Attempt a single non-blocking `SHUT_WR` half-close syscall without awaiting.
    fn shutdown_write_nonblocking(&self) -> io::Result<()>;
}

fn shutdown_fd_write(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is an owned, live socket file descriptor borrowed from a
    // valid Tokio `TcpStream` for the duration of this synchronous call.
    let rc = unsafe { libc::shutdown(fd, libc::SHUT_WR) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    // Peer already disconnected before half-close is semantically identical to
    // write half already shut down.
    if err.raw_os_error() == Some(libc::ENOTCONN) {
        return Ok(());
    }
    Err(err)
}

impl FencedWriteTarget for TcpStream {
    #[inline]
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf)
    }

    #[inline]
    fn shutdown_write_nonblocking(&self) -> io::Result<()> {
        shutdown_fd_write(self.as_raw_fd())
    }
}

impl FencedWriteTarget for WriteHalf<'_> {
    #[inline]
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf)
    }

    #[inline]
    fn shutdown_write_nonblocking(&self) -> io::Result<()> {
        shutdown_fd_write(self.as_ref().as_raw_fd())
    }
}

impl FencedWriteTarget for OwnedWriteHalf {
    #[inline]
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf)
    }

    #[inline]
    fn shutdown_write_nonblocking(&self) -> io::Result<()> {
        shutdown_fd_write(self.as_ref().as_raw_fd())
    }
}

/// Outcome of a single fenced, non-blocking write attempt.
#[derive(Debug)]
pub enum FencedWriteOutcome {
    /// Kernel accepted `n` bytes; caller advances its explicit `pos += n`.
    Written(usize),
    /// Socket send buffer is full (`WouldBlock`); caller awaits `dst.writable()`.
    WouldBlock,
    /// Gate entered `AuditPaused` for the same `conn_gen`; caller preserves
    /// `pos`/`len` untouched and waits for pause resolution.
    AuditPaused,
    /// Gate is `Blocked`, `Closed`, or advanced to a newer `generation`.
    Revoked,
    /// `CLOCK_MONOTONIC` reached or passed `valid_until_ns`.
    Expired,
    /// Per-stream socket error (`EPIPE`, `ECONNRESET`, etc.). Closes ONLY this
    /// stream and NEVER revokes [`Gate`].
    IoError(io::Error),
}

/// Outcome of a single fenced, non-blocking `SHUT_WR` half-close attempt.
#[derive(Debug)]
pub enum FencedShutdownOutcome {
    /// Half-close succeeded.
    Shutdown,
    /// Gate is transiently `AuditPaused` for the same `conn_gen`; keep
    /// [`PumpState::NeedHalfClose`] and retry after resume.
    AuditPaused,
    /// Gate is `Blocked`, `Closed`, or advanced to a newer `generation`.
    Revoked,
    /// `CLOCK_MONOTONIC` reached or passed `valid_until_ns`.
    Expired,
    /// Per-stream OS error. Closes ONLY this stream.
    IoError(io::Error),
}

// ---------------------------------------------------------------------------
// 2. Cancellation-Safe Explicit-Offset Pump Buffer
// ---------------------------------------------------------------------------

/// Per-direction state in the cancellation-safe single-task bidirectional pump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PumpState {
    /// Ready to read into `buf[..]` when source socket becomes readable.
    NeedRead,
    /// Holds unsent bytes in `buf[pos..len]`; ready to call `fenced_try_write`
    /// when destination socket becomes writable.
    NeedWrite,
    /// Source hit clean EOF and all buffered bytes have been flushed; ready to
    /// call `fenced_shutdown_write` to preserve HTTP half-close semantics.
    NeedHalfClose,
    /// Direction completely finished (EOF propagated via `SHUT_WR`).
    Done,
}

/// Explicit-offset `64 KiB` heap buffer for one forwarding direction.
///
/// Allocated ONLY after admission and upstream connection succeed. Partial
/// writes advance `pos` strictly by the exact byte count accepted by the kernel
/// so `tokio::select!` cancellation or `AuditPaused` can never drop or
/// duplicate bytes.
pub struct PumpBuffer {
    buf: Box<[u8; PUMP_BUF_SIZE]>,
    pos: usize,
    len: usize,
    state: PumpState,
    read_eof: bool,
}

impl fmt::Debug for PumpBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PumpBuffer")
            .field("pos", &self.pos)
            .field("len", &self.len)
            .field("state", &self.state)
            .field("read_eof", &self.read_eof)
            .finish()
    }
}

impl Default for PumpBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl PumpBuffer {
    /// Allocate a fresh `64 KiB` buffer in [`PumpState::NeedRead`].
    pub fn new() -> Self {
        Self {
            buf: vec![0u8; PUMP_BUF_SIZE]
                .into_boxed_slice()
                .try_into()
                .expect("exact 64 KiB slice"),
            pos: 0,
            len: 0,
            state: PumpState::NeedRead,
            read_eof: false,
        }
    }

    /// Allocate a `64 KiB` buffer pre-seeded with `prebuf` bytes (e.g. lazy
    /// pre-read bytes collected during `wait_until_permitted` or leftover
    /// pipelined bytes after Layer-2 `CONNECT`).
    ///
    /// # Panics
    /// Panics if `prebuf.len() > PUMP_BUF_SIZE`.
    pub fn with_prebuf(prebuf: &[u8], read_eof: bool) -> Self {
        assert!(
            prebuf.len() <= PUMP_BUF_SIZE,
            "prebuf {} exceeds PUMP_BUF_SIZE {}",
            prebuf.len(),
            PUMP_BUF_SIZE
        );
        let mut pb = Self::new();
        pb.read_eof = read_eof;
        if !prebuf.is_empty() {
            pb.buf[..prebuf.len()].copy_from_slice(prebuf);
            pb.pos = 0;
            pb.len = prebuf.len();
            pb.state = PumpState::NeedWrite;
        } else if read_eof {
            pb.state = PumpState::NeedHalfClose;
        }
        pb
    }

    #[inline]
    pub const fn state(&self) -> PumpState {
        self.state
    }

    #[inline]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn buffered_remaining(&self) -> usize {
        self.len.saturating_sub(self.pos)
    }

    #[inline]
    pub const fn read_eof(&self) -> bool {
        self.read_eof
    }

    /// Writable slice for `try_read` when `state == PumpState::NeedRead`.
    #[inline]
    pub fn read_slice_mut(&mut self) -> &mut [u8] {
        debug_assert_eq!(self.state, PumpState::NeedRead);
        &mut self.buf[..]
    }

    /// Unwritten byte slice `buf[pos..len]` when `state == PumpState::NeedWrite`.
    #[inline]
    pub fn pending_write_slice(&self) -> &[u8] {
        debug_assert_eq!(self.state, PumpState::NeedWrite);
        &self.buf[self.pos..self.len]
    }

    /// Record `n > 0` newly read bytes and transition to [`PumpState::NeedWrite`].
    pub fn on_read_bytes(&mut self, n: usize) {
        debug_assert_eq!(self.state, PumpState::NeedRead);
        debug_assert!(n > 0 && n <= PUMP_BUF_SIZE);
        self.pos = 0;
        self.len = n;
        self.state = PumpState::NeedWrite;
    }

    /// Record clean source EOF (`try_read == Ok(0)`) and transition to
    /// [`PumpState::NeedHalfClose`].
    pub fn on_read_eof(&mut self) {
        debug_assert_eq!(self.state, PumpState::NeedRead);
        self.read_eof = true;
        self.pos = 0;
        self.len = 0;
        self.state = PumpState::NeedHalfClose;
    }

    /// Advance `pos` strictly by `n` bytes accepted by [`Gate::fenced_try_write`].
    ///
    /// Transitions back to [`PumpState::NeedRead`] (or [`PumpState::NeedHalfClose`]
    /// if `read_eof` was already observed on prebuffered bytes) ONLY once
    /// `pos == len`.
    pub fn on_written(&mut self, n: usize) {
        debug_assert_eq!(self.state, PumpState::NeedWrite);
        debug_assert!(self.pos + n <= self.len);
        self.pos += n;
        if self.pos >= self.len {
            self.pos = 0;
            self.len = 0;
            self.state = if self.read_eof {
                PumpState::NeedHalfClose
            } else {
                PumpState::NeedRead
            };
        }
    }

    /// Record completion of [`Gate::fenced_shutdown_write`] and transition to
    /// [`PumpState::Done`].
    pub fn on_half_closed(&mut self) {
        debug_assert_eq!(self.state, PumpState::NeedHalfClose);
        self.state = PumpState::Done;
    }
}

/// Terminal disposition of a single connection pump.
#[derive(Debug)]
pub enum PumpExit {
    /// Both directions reached clean EOF and propagated `SHUT_WR`.
    CleanEof,
    /// Gate revoked (`Blocked`, `Closed`, generation mismatch, or lease expired).
    Revoked,
    /// Per-stream I/O error (client RST, broken pipe, etc.); NEVER revokes Gate.
    StreamError(io::Error),
}

// ---------------------------------------------------------------------------
// 3. Zero-Cache Batch-Only Route Admission Coalescer
// ---------------------------------------------------------------------------

/// Outcome of a live pre-connect route admission check (`checked_entry()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdmissionVerdict {
    /// Live route inspection succeeded and matches the expected verified context.
    Admitted { route_key: String },
    /// Live route inspection failed, timed out, or detected route drift.
    Rejected { reason: String, detail: String },
}

/// Boxed future returned by [`RouteProbe::check_route`].
pub type BoxRouteProbeFuture =
    Pin<Box<dyn Future<Output = AdmissionVerdict> + Send + 'static>>;

/// Async live route inspection callback invoked by [`RouteAdmissionCoalescer`].
pub trait RouteProbe: Send + Sync + 'static {
    fn check_route(&self) -> BoxRouteProbeFuture;
}

/// Closure adapter implementing [`RouteProbe`].
pub struct FnRouteProbe<F>(pub F);

impl<F, Fut> RouteProbe for FnRouteProbe<F>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = AdmissionVerdict> + Send + 'static,
{
    fn check_route(&self) -> BoxRouteProbeFuture {
        Box::pin((self.0)())
    }
}

/// Coalesces ONLY concurrent callers already waiting BEFORE a live route check
/// starts (zero timed cache, per §9.4 and `Sources/guard.py::admit_route`).
///
/// Guarantees:
/// 1. 50 connections waking simultaneously share a single live route read.
/// 2. The runner clears `next_batch` to `None` BEFORE invoking `probe.check_route()`,
///    so a 51st connection arriving after the read starts is guaranteed to
///    trigger a fresh live probe (zero timed cache!).
/// 3. The runner executes in its own `tokio::spawn` task under `serial_lock`,
///    so cancelling any individual waiting caller never aborts the in-flight
///    probe for other callers in the same batch.
pub struct RouteAdmissionCoalescer {
    probe: Arc<dyn RouteProbe>,
    probe_timeout: Duration,
    next_batch: Arc<StdMutex<Option<watch::Receiver<Option<AdmissionVerdict>>>>>,
    serial_lock: Arc<AsyncMutex<()>>,
}

impl fmt::Debug for RouteAdmissionCoalescer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteAdmissionCoalescer")
            .field("probe_timeout", &self.probe_timeout)
            .finish()
    }
}

impl RouteAdmissionCoalescer {
    /// Create a coalescer using the canonical `2s` [`ENTRY_PROBE_TIMEOUT_NS`].
    pub fn new(probe: Arc<dyn RouteProbe>) -> Self {
        Self::with_timeout(probe, Duration::from_nanos(ENTRY_PROBE_TIMEOUT_NS))
    }

    /// Create a coalescer with a custom per-probe timeout (useful for tests).
    pub fn with_timeout(probe: Arc<dyn RouteProbe>, probe_timeout: Duration) -> Self {
        Self {
            probe,
            probe_timeout,
            next_batch: Arc::new(StdMutex::new(None)),
            serial_lock: Arc::new(AsyncMutex::new(())),
        }
    }

    /// Join the pending pre-start batch (or start a new serialized batch runner)
    /// and await its live [`AdmissionVerdict`].
    pub async fn admit(&self) -> AdmissionVerdict {
        let mut rx = {
            // Brief ~100ns synchronous mutex — NEVER held across `.await`!
            let mut slot = self.next_batch.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing_rx) = slot.as_ref() {
                existing_rx.clone()
            } else {
                let (tx, rx) = watch::channel::<Option<AdmissionVerdict>>(None);
                *slot = Some(rx.clone());
                drop(slot);

                let next_batch = Arc::clone(&self.next_batch);
                let serial_lock = Arc::clone(&self.serial_lock);
                let probe = Arc::clone(&self.probe);
                let probe_timeout = self.probe_timeout;

                tokio::spawn(async move {
                    // Serialize live controller reads so concurrent batches run
                    // strictly one after another.
                    let _serial_guard = serial_lock.lock().await;

                    // CRITICAL: Clear `next_batch` BEFORE starting the live probe!
                    // Any caller arriving from this instant onward MUST start a
                    // fresh batch -> ZERO timed cache.
                    {
                        let mut slot = next_batch.lock().unwrap_or_else(|e| e.into_inner());
                        *slot = None;
                    }

                    let verdict =
                        match tokio::time::timeout(probe_timeout, probe.check_route()).await {
                            Ok(v) => v,
                            Err(_) => AdmissionVerdict::Rejected {
                                reason: "Clash 专用代理路径校验超时".to_string(),
                                detail: format!(
                                    "entry_probe_timeout={}ms",
                                    probe_timeout.as_millis()
                                ),
                            },
                        };

                    let _ = tx.send(Some(verdict));
                });

                rx
            }
        };

        loop {
            if let Some(verdict) = rx.borrow_and_update().clone() {
                return verdict;
            }
            if rx.changed().await.is_err() {
                return AdmissionVerdict::Rejected {
                    reason: "路由准入探测任务异常结束".to_string(),
                    detail: "coalescer runner dropped".to_string(),
                };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Gate Configuration, Metrics, RAII Guards & Core Implementation
// ---------------------------------------------------------------------------

/// Configuration for constructing a [`Gate`].
pub struct GateConfig {
    /// Sleep-advancing monotonic clock (`SystemMonotonicClock` in production,
    /// `VirtualClock` in deterministic tests).
    pub clock: Arc<dyn Clock>,
    /// Fixed loopback upstream mode (`ExternalPlain` or `ManagedAuth`).
    pub upstream_mode: UpstreamMode,
    /// Maximum concurrent queued pending connections (default [`MAX_PENDING`] = 128).
    pub max_pending: usize,
    /// Maximum time a pending client waits while offline (default [`RECOVERY_WAIT_NS`] = 120s).
    pub recovery_wait_ns: MonotonicNs,
    /// Loopback upstream TCP connect timeout (default [`UPSTREAM_CONNECT_TIMEOUT`] = 2s).
    pub upstream_connect_timeout: Duration,
    /// Built-in `ManagedAuth` CONNECT -> SOCKS5 handshake timeout (default [`LAYER2_HANDSHAKE_TIMEOUT`] = 5s).
    pub handshake_timeout: Duration,
    /// Optional live route admission coalescer invoked before opening an upstream socket.
    pub coalescer: Option<Arc<RouteAdmissionCoalescer>>,
    /// Optional real-time kernel process & SNI traffic monitor/interception engine.
    pub traffic_monitor: Option<Arc<crate::intercept::TrafficMonitor>>,
}

impl GateConfig {
    /// Create a default production [`GateConfig`] backed by [`SystemMonotonicClock`].
    pub fn new(upstream_mode: UpstreamMode) -> Self {
        Self {
            clock: Arc::new(SystemMonotonicClock::new()),
            upstream_mode,
            max_pending: MAX_PENDING,
            recovery_wait_ns: RECOVERY_WAIT_NS,
            upstream_connect_timeout: UPSTREAM_CONNECT_TIMEOUT,
            handshake_timeout: LAYER2_HANDSHAKE_TIMEOUT,
            coalescer: None,
            traffic_monitor: None,
        }
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn with_max_pending(mut self, max_pending: usize) -> Self {
        self.max_pending = max_pending;
        self
    }

    pub fn with_recovery_wait_ns(mut self, recovery_wait_ns: MonotonicNs) -> Self {
        self.recovery_wait_ns = recovery_wait_ns;
        self
    }

    pub fn with_upstream_connect_timeout(mut self, timeout: Duration) -> Self {
        self.upstream_connect_timeout = timeout;
        self
    }

    pub fn with_handshake_timeout(mut self, timeout: Duration) -> Self {
        self.handshake_timeout = timeout;
        self
    }

    pub fn with_coalescer(mut self, coalescer: Arc<RouteAdmissionCoalescer>) -> Self {
        self.coalescer = Some(coalescer);
        self
    }

    pub fn with_traffic_monitor(
        mut self,
        traffic_monitor: Arc<crate::intercept::TrafficMonitor>,
    ) -> Self {
        self.traffic_monitor = Some(traffic_monitor);
        self
    }
}

/// Snapshot of live [`Gate`] counters and phase state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateMetrics {
    pub phase: FencePhase,
    pub generation: u64,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_connections: usize,
    pub pending_connections: usize,
}

/// RAII guard holding one slot in [`Gate`]'s bounded waiting queue.
///
/// Dropping this guard immediately decrements `pending_connections` BEFORE
/// releasing `permit` back to `pending_sem` so `pending_connections()` never
/// transiently exceeds `max_pending`.
pub struct PendingGuard {
    permit: Option<OwnedSemaphorePermit>,
    counter: Arc<AtomicUsize>,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        let _ = self.permit.take();
    }
}

/// Tracks unconditional revokers (`block`, `set_upstream`, `close`) between
/// their Step 1 `packed_gate` barrier flip and Step 2 `fence.write()` completion
/// so concurrent `permit()` / `resume_audit_pause()` writers cannot clobber the
/// pre-lock barrier back to `Permitted`.
struct PendingRevokerGuard<'a> {
    counter: &'a AtomicUsize,
    active: bool,
}

impl<'a> PendingRevokerGuard<'a> {
    #[inline]
    fn enter(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter,
            active: true,
        }
    }

    #[inline]
    fn release(&mut self) {
        if self.active {
            self.active = false;
            self.counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl Drop for PendingRevokerGuard<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveConnGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WatchdogTarget {
    Closed,
    Idle,
    Deadline {
        generation: u64,
        deadline_ns: MonotonicNs,
        pause_id: Option<u64>,
    },
}

/// Linearizable fail-closed forwarding gate for Listener 1A.
pub struct Gate {
    /// Lock-free fast-path word: `(generation << 2) | (phase as u64)`.
    packed_gate: AtomicU64,
    /// Number of in-flight unconditional revokers (`block`/`set_upstream`/`close`)
    /// queued between Step 1 `packed_gate` flip and Step 2 `fence.write()`.
    pending_unconditional_revokers: AtomicUsize,
    /// Authoritative fence state protected by `!Send` `std::sync::RwLock`.
    /// NEVER held across `.await`!
    fence: StdRwLock<FenceState>,
    /// Level-triggered phase/generation notifier (never fired on routine lease renewals).
    watch_tx: watch::Sender<WatchState>,
    /// Single deadline watchdog wakeup signal (zero idle polling when `Blocked`).
    deadline_notify: Notify,
    /// Monotonic clock (`CLOCK_MONOTONIC` in production, `VirtualClock` in tests).
    clock: Arc<dyn Clock>,
    /// Bounded waiting-queue semaphore (`MAX_PENDING = 128`).
    pending_sem: Arc<Semaphore>,
    /// Exact count of connections currently queued in the waiting queue.
    pending_connections: Arc<AtomicUsize>,
    /// Exact count of active upstream-connected streams.
    active_connections: Arc<AtomicUsize>,
    /// Total accepted upload bytes written via [`Self::fenced_try_write`].
    upload_bytes: AtomicU64,
    /// Total accepted download bytes written via [`Self::fenced_try_write`].
    download_bytes: AtomicU64,
    /// Maximum wait duration while queued offline (`120s`).
    recovery_wait_ns: MonotonicNs,
    /// Loopback upstream TCP dial timeout (`2s`).
    upstream_connect_timeout: Duration,
    /// Layer-2 CONNECT -> SOCKS5 handshake timeout (`5s`).
    handshake_timeout: Duration,
    /// Optional live route admission coalescer.
    coalescer: Option<Arc<RouteAdmissionCoalescer>>,
    /// Optional real-time kernel process / domain / SNI traffic monitor & interceptor.
    traffic_monitor: Option<Arc<crate::intercept::TrafficMonitor>>,
}

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (gen, phase) = self.fast_state();
        f.debug_struct("Gate")
            .field("phase", &phase)
            .field("generation", &gen)
            .field("active_connections", &self.active_connections())
            .field("pending_connections", &self.pending_connections())
            .field("upload_bytes", &self.upload_bytes())
            .field("download_bytes", &self.download_bytes())
            .finish()
    }
}

impl Gate {
    /// Construct a new default-blocked [`Gate`] (`phase = Blocked`, `generation = 0`).
    pub fn new(config: GateConfig) -> Arc<Self> {
        let initial_gen = 0u64;
        let initial_phase = FencePhase::Blocked;
        let initial_state = FenceState {
            phase: initial_phase,
            generation: initial_gen,
            valid_until_ns: 0,
            pause_deadline_ns: None,
            pause_id: 0,
            upstream: Arc::new(UpstreamTarget::new(config.upstream_mode)),
            last_reason: REASON_DEFAULT_BLOCKED.to_string(),
        };
        let (watch_tx, _watch_rx) = watch::channel(WatchState::Blocked {
            generation: initial_gen,
        });
        Arc::new(Self {
            packed_gate: AtomicU64::new(pack_gate(initial_gen, initial_phase)),
            pending_unconditional_revokers: AtomicUsize::new(0),
            fence: StdRwLock::new(initial_state),
            watch_tx,
            deadline_notify: Notify::new(),
            clock: config.clock,
            pending_sem: Arc::new(Semaphore::new(config.max_pending)),
            pending_connections: Arc::new(AtomicUsize::new(0)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            upload_bytes: AtomicU64::new(0),
            download_bytes: AtomicU64::new(0),
            recovery_wait_ns: config.recovery_wait_ns,
            upstream_connect_timeout: config.upstream_connect_timeout,
            handshake_timeout: config.handshake_timeout,
            coalescer: config.coalescer,
            traffic_monitor: config.traffic_monitor,
        })
    }

    /// Access the optional traffic monitor/interception engine.
    pub fn traffic_monitor(&self) -> Option<&Arc<crate::intercept::TrafficMonitor>> {
        self.traffic_monitor.as_ref()
    }

    /// Convenience constructor with default production settings for `mode`.
    pub fn with_upstream(mode: UpstreamMode) -> Arc<Self> {
        Self::new(GateConfig::new(mode))
    }

    /// Access the monotonic clock backing this gate.
    #[inline]
    pub fn clock(&self) -> &Arc<dyn Clock> {
        &self.clock
    }

    /// Lock-free read of `(generation, phase)` via `Ordering::Acquire`.
    #[inline]
    pub fn fast_state(&self) -> (u64, FencePhase) {
        unpack_gate(self.packed_gate.load(Ordering::Acquire))
    }

    /// Current generation observed via the lock-free fast path.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.fast_state().0
    }

    /// Current phase observed via the lock-free fast path.
    #[inline]
    pub fn phase(&self) -> FencePhase {
        self.fast_state().1
    }

    /// Returns `true` iff the gate has been permanently closed.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.phase() == FencePhase::Closed
    }

    /// Synchronous snapshot of [`FenceState`] (lock released immediately).
    pub fn snapshot_fence(&self) -> FenceState {
        let guard = self.fence.read().unwrap_or_else(|e| e.into_inner());
        guard.clone()
    }

    /// Returns `true` iff currently `Permitted` AND `clock.now_ns() < valid_until_ns`.
    pub fn is_permitted_now(&self) -> bool {
        let (_, fast_phase) = self.fast_state();
        if fast_phase != FencePhase::Permitted {
            return false;
        }
        let Ok(guard) = self.fence.read() else {
            return false;
        };
        guard.phase == FencePhase::Permitted && self.clock.now_ns() < guard.valid_until_ns
    }

    /// Subscribe to level-triggered phase/generation transitions.
    pub fn subscribe(&self) -> watch::Receiver<WatchState> {
        self.watch_tx.subscribe()
    }

    #[inline]
    pub fn upload_bytes(&self) -> u64 {
        self.upload_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn download_bytes(&self) -> u64 {
        self.download_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    #[inline]
    pub fn pending_connections(&self) -> usize {
        self.pending_connections.load(Ordering::Acquire)
    }

    /// Snapshot live metrics.
    pub fn metrics(&self) -> GateMetrics {
        let (generation, phase) = self.fast_state();
        GateMetrics {
            phase,
            generation,
            upload_bytes: self.upload_bytes(),
            download_bytes: self.download_bytes(),
            active_connections: self.active_connections(),
            pending_connections: self.pending_connections(),
        }
    }

    /// Wake the single deadline watchdog task (e.g. after macOS system wake or
    /// advancing [`crate::clock::VirtualClock`] in tests).
    #[inline]
    pub fn wake_watchdog(&self) {
        self.deadline_notify.notify_one();
    }

    /// Non-blocking acquisition of a waiting-queue slot (`MAX_PENDING = 128`).
    ///
    /// Returns `None` immediately when full or closed (caller immediately drops
    /// the accepted client socket, sending EOF).
    pub fn try_acquire_pending(&self) -> Option<PendingGuard> {
        if self.is_closed() {
            return None;
        }
        let permit = self.pending_sem.clone().try_acquire_owned().ok()?;
        self.pending_connections.fetch_add(1, Ordering::AcqRel);
        Some(PendingGuard {
            permit: Some(permit),
            counter: Arc::clone(&self.pending_connections),
        })
    }

    // -----------------------------------------------------------------------
    // Fence State Transitions (All synchronous — NEVER held across `.await`)
    // -----------------------------------------------------------------------

    /// Transition to [`FencePhase::Permitted`] with strict monotonic expiry
    /// `valid_until_ns` (`clock.now_ns() < valid_until_ns`).
    ///
    /// Security & liveness invariants:
    /// - Refuses to permit if closed, `valid_until_ns` is already elapsed, or
    ///   upstream is [`UpstreamMode::ManagedUnconfigured`].
    /// - If already `Permitted` and STILL unexpired (`now_ns < prev_valid`),
    ///   behaves like a routine lease renewal (updates `valid_until_ns` WITHOUT
    ///   overwriting `packed_gate` or broadcasting on `watch_tx`, preserving
    ///   concurrent revoker barriers and 0 idle wakeups).
    /// - If already `Permitted` with an EXPIRED lease (`now_ns >= prev_valid`),
    ///   or `AuditPaused` with an EXPIRED pause/lease deadline, NEVER resurrects
    ///   stale streams on the old generation: bumps `generation` first so all
    ///   pre-sleep / stale streams terminate fail-closed!
    pub fn permit(&self, valid_until_ns: MonotonicNs, reason: impl Into<String>) -> bool {
        let now_ns = self.clock.now_ns();
        if now_ns >= valid_until_ns {
            return false;
        }
        let reason = reason.into();
        let notify_watchdog = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase == FencePhase::Closed || !guard.upstream.mode.is_configured() {
                return false;
            }
            let now_ns = self.clock.now_ns();
            if now_ns >= valid_until_ns {
                return false;
            }
            let prev_phase = guard.phase;
            let prev_valid = guard.valid_until_ns;
            let no_pending_revokers =
                self.pending_unconditional_revokers.load(Ordering::Acquire) == 0;

            match prev_phase {
                FencePhase::Permitted => {
                    if now_ns >= prev_valid {
                        // Previous lease already expired (e.g. macOS sleep > 2.5s):
                        // NEVER resurrect stale streams on the same generation!
                        guard.generation = next_generation(guard.generation);
                        guard.phase = FencePhase::Permitted;
                        guard.valid_until_ns = valid_until_ns;
                        guard.pause_deadline_ns = None;
                        guard.last_reason = reason;
                        if no_pending_revokers {
                            self.packed_gate.store(
                                pack_gate(guard.generation, FencePhase::Permitted),
                                Ordering::Release,
                            );
                        }
                        let _ = self.watch_tx.send_replace(WatchState::Permitted {
                            generation: guard.generation,
                        });
                        true
                    } else {
                        // Healthy routine renewal: do NOT touch `packed_gate`
                        // (preserves any pending revoker's pre-lock barrier) and
                        // ZERO `watch_tx` broadcasts!
                        guard.valid_until_ns = valid_until_ns;
                        guard.pause_deadline_ns = None;
                        guard.last_reason = reason;
                        valid_until_ns < prev_valid
                    }
                }
                FencePhase::AuditPaused => {
                    let pause_deadline = guard.pause_deadline_ns.unwrap_or(0);
                    if now_ns >= pause_deadline || now_ns >= prev_valid {
                        // Expired AuditPaused window or lease: bump generation so
                        // pre-pause streams cannot resurrect!
                        guard.generation = next_generation(guard.generation);
                        guard.phase = FencePhase::Permitted;
                        guard.valid_until_ns = valid_until_ns;
                        guard.pause_deadline_ns = None;
                        guard.last_reason = reason;
                        if no_pending_revokers {
                            self.packed_gate.store(
                                pack_gate(guard.generation, FencePhase::Permitted),
                                Ordering::Release,
                            );
                        }
                    } else {
                        // Active unexpired AuditPaused -> Permitted on same generation;
                        // use CAS so a concurrent `block_if_generation` flip is never clobbered.
                        guard.phase = FencePhase::Permitted;
                        guard.valid_until_ns = valid_until_ns;
                        guard.pause_deadline_ns = None;
                        guard.last_reason = reason;
                        if no_pending_revokers {
                            let _ = self.packed_gate.compare_exchange(
                                pack_gate(guard.generation, FencePhase::AuditPaused),
                                pack_gate(guard.generation, FencePhase::Permitted),
                                Ordering::Release,
                                Ordering::Acquire,
                            );
                        }
                    }
                    let _ = self.watch_tx.send_replace(WatchState::Permitted {
                        generation: guard.generation,
                    });
                    true
                }
                FencePhase::Blocked => {
                    guard.phase = FencePhase::Permitted;
                    guard.valid_until_ns = valid_until_ns;
                    guard.pause_deadline_ns = None;
                    guard.last_reason = reason;
                    if no_pending_revokers {
                        self.packed_gate.store(
                            pack_gate(guard.generation, FencePhase::Permitted),
                            Ordering::Release,
                        );
                    }
                    let _ = self.watch_tx.send_replace(WatchState::Permitted {
                        generation: guard.generation,
                    });
                    true
                }
                FencePhase::Closed => return false,
            }
        };
        if notify_watchdog {
            self.deadline_notify.notify_one();
        }
        true
    }

    /// Routine lease renewal while already [`FencePhase::Permitted`].
    ///
    /// Updates `valid_until_ns` in place and NEVER broadcasts on `watch_tx`,
    /// guaranteeing 0 idle connection wakeups during steady-state operation.
    ///
    /// If the current lease has already elapsed (`now_ns >= guard.valid_until_ns`),
    /// fails closed via `transition_to_blocked_locked` (bumping `generation`)
    /// and returns `false` so expired streams can NEVER be resurrected.
    pub fn renew_lease(&self, valid_until_ns: MonotonicNs) -> bool {
        if self.clock.now_ns() >= valid_until_ns {
            return false;
        }
        let (renewed, notify_watchdog) = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase != FencePhase::Permitted {
                return false;
            }
            let now_ns = self.clock.now_ns();
            if now_ns >= guard.valid_until_ns {
                Self::transition_to_blocked_locked(
                    &mut guard,
                    &self.packed_gate,
                    &self.watch_tx,
                    REASON_LEASE_EXPIRED.to_string(),
                );
                (false, true)
            } else if now_ns >= valid_until_ns {
                (false, false)
            } else {
                let prev_valid = guard.valid_until_ns;
                guard.valid_until_ns = valid_until_ns;
                (true, valid_until_ns < prev_valid)
            }
        };
        if notify_watchdog {
            self.deadline_notify.notify_one();
        }
        renewed
    }

    /// Enter bounded transient `AuditPaused` from `Permitted` without
    /// incrementing `generation` or closing active streams.
    ///
    /// Linearizability protocol (§9.1):
    /// 1. Atomically flips `packed_gate` from `Permitted` -> `AuditPaused` with
    ///    `Ordering::Release` FIRST so newly arriving readers bail out lock-free.
    /// 2. Acquires `fence.write()`, waiting for every in-flight non-blocking
    ///    `try_write` to finish before returning.
    ///
    /// Returns `Some(pause_id)` if entered; `None` if not currently `Permitted`
    /// or deadline is already expired.
    pub fn enter_audit_pause(
        &self,
        pause_deadline_ns: MonotonicNs,
        reason: impl Into<String>,
    ) -> Option<u64> {
        if self.clock.now_ns() >= pause_deadline_ns {
            return None;
        }
        let reason = reason.into();

        // Step 1: Flip `packed_gate` with `Ordering::Release` FIRST so new
        // readers do not contend for `fence.read()`. Record `target_gen` so a
        // concurrent `block() + permit()` cannot cause us to pause a newer gen.
        let target_gen = loop {
            let cur = self.packed_gate.load(Ordering::Acquire);
            let (cur_gen, cur_phase) = unpack_gate(cur);
            if cur_phase != FencePhase::Permitted {
                return None;
            }
            let target = pack_gate(cur_gen, FencePhase::AuditPaused);
            if self
                .packed_gate
                .compare_exchange_weak(cur, target, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                break cur_gen;
            }
        };

        // Step 2: Acquire `fence.write()` to drain all in-flight `fence.read()`
        // non-blocking writes before returning.
        let result = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase != FencePhase::Permitted || guard.generation != target_gen {
                // Concurrent revoker / generation transition won; do NOT overwrite `packed_gate`.
                return None;
            }
            let now_ns = self.clock.now_ns();
            if now_ns >= guard.valid_until_ns {
                // Underlying lease already expired: fail closed immediately!
                Self::transition_to_blocked_locked(
                    &mut guard,
                    &self.packed_gate,
                    &self.watch_tx,
                    REASON_LEASE_EXPIRED.to_string(),
                );
                Err(true)
            } else if now_ns >= pause_deadline_ns {
                // Pause window expired while waiting for lock; restore fast-path
                // word via CAS ONLY so a concurrent revoker's `Blocked`/`Closed`
                // flip is never clobbered back to `Permitted`.
                if self.pending_unconditional_revokers.load(Ordering::Acquire) == 0 {
                    let _ = self.packed_gate.compare_exchange(
                        pack_gate(target_gen, FencePhase::AuditPaused),
                        pack_gate(target_gen, FencePhase::Permitted),
                        Ordering::Release,
                        Ordering::Acquire,
                    );
                }
                Err(false)
            } else {
                guard.phase = FencePhase::AuditPaused;
                guard.pause_deadline_ns = Some(pause_deadline_ns);
                guard.pause_id = guard.pause_id.wrapping_add(1).max(1);
                guard.last_reason = reason;
                // Step 1 already wrote `(target_gen, AuditPaused)` to `packed_gate`;
                // do NOT unconditionally overwrite it here so any concurrent
                // revoker's `Blocked`/`Closed` flip remains intact.
                let _ = self.watch_tx.send_replace(WatchState::AuditPaused {
                    generation: guard.generation,
                    pause_id: guard.pause_id,
                    deadline_ns: pause_deadline_ns,
                });
                Ok(guard.pause_id)
            }
        };

        match result {
            Ok(pause_id) => {
                self.deadline_notify.notify_one();
                Some(pause_id)
            }
            Err(did_block) => {
                if did_block {
                    self.deadline_notify.notify_one();
                }
                None
            }
        }
    }

    /// Resume from `AuditPaused` -> `Permitted` on the SAME `generation` if and
    /// only if strictly before both `pause_deadline_ns` and the effective lease
    /// `valid_until_ns`.
    ///
    /// If either deadline has elapsed (`now >= deadline`), fails closed into
    /// `Blocked` (bumping `generation`) and returns `false`.
    pub fn resume_audit_pause(&self, new_valid_until_ns: Option<MonotonicNs>) -> bool {
        let (resumed, notify_watchdog) = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase != FencePhase::AuditPaused {
                return false;
            }
            let now_ns = self.clock.now_ns();
            let pause_deadline = guard.pause_deadline_ns.unwrap_or(0);
            let effective_valid_until = new_valid_until_ns.unwrap_or(guard.valid_until_ns);

            if now_ns >= pause_deadline || now_ns >= effective_valid_until {
                let reason = if now_ns >= pause_deadline {
                    REASON_AUDIT_PAUSE_TIMEOUT
                } else {
                    REASON_LEASE_EXPIRED
                };
                Self::transition_to_blocked_locked(
                    &mut guard,
                    &self.packed_gate,
                    &self.watch_tx,
                    reason.to_string(),
                );
                (false, true)
            } else {
                guard.phase = FencePhase::Permitted;
                guard.pause_deadline_ns = None;
                guard.valid_until_ns = effective_valid_until;
                if self.pending_unconditional_revokers.load(Ordering::Acquire) == 0 {
                    let _ = self.packed_gate.compare_exchange(
                        pack_gate(guard.generation, FencePhase::AuditPaused),
                        pack_gate(guard.generation, FencePhase::Permitted),
                        Ordering::Release,
                        Ordering::Acquire,
                    );
                }
                let _ = self.watch_tx.send_replace(WatchState::Permitted {
                    generation: guard.generation,
                });
                (true, true)
            }
        };
        if notify_watchdog {
            self.deadline_notify.notify_one();
        }
        resumed
    }

    /// Unconditionally revoke traffic (`phase = Blocked`, `generation += 1`).
    ///
    /// Linearizability protocol (§9.1):
    /// 1. Flips `packed_gate` to `Blocked` with `Ordering::Release` FIRST so new
    ///    readers bail out lock-free and never starve `fence.write()`.
    /// 2. Acquires `fence.write()`, ensuring all in-flight non-blocking writes
    ///    complete BEFORE `block()` returns.
    ///
    /// Returns the resulting generation.
    pub fn block(&self, reason: impl Into<String>) -> u64 {
        let reason = reason.into();
        let mut revoker_guard = PendingRevokerGuard::enter(&self.pending_unconditional_revokers);

        // Step 1: Flip `packed_gate` with `Ordering::Release` FIRST.
        loop {
            let cur = self.packed_gate.load(Ordering::Acquire);
            let (cur_gen, cur_phase) = unpack_gate(cur);
            if matches!(cur_phase, FencePhase::Blocked | FencePhase::Closed) {
                break;
            }
            let target = pack_gate(cur_gen, FencePhase::Blocked);
            if self
                .packed_gate
                .compare_exchange_weak(cur, target, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        // Step 2: Acquire `fence.write()` (drains all in-flight `fence.read()` guards).
        let gen = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase == FencePhase::Closed {
                self.packed_gate.store(
                    pack_gate(guard.generation, FencePhase::Closed),
                    Ordering::Release,
                );
                revoker_guard.release();
                return guard.generation;
            }
            let gen = Self::transition_to_blocked_locked(
                &mut guard,
                &self.packed_gate,
                &self.watch_tx,
                reason,
            );
            revoker_guard.release();
            gen
        };
        self.deadline_notify.notify_one();
        gen
    }

    /// Generation-fenced revocation: blocks ONLY if `state.generation == expected_gen`
    /// and the gate is not closed.
    ///
    /// Prevents stale connections (e.g. a delayed upstream connect failure)
    /// from killing a freshly recovered generation.
    pub fn block_if_generation(&self, expected_gen: u64, reason: impl Into<String>) -> bool {
        let reason = reason.into();

        // Step 1: Pre-lock fast check + conditional `packed_gate` flip ONLY for `expected_gen`.
        loop {
            let cur = self.packed_gate.load(Ordering::Acquire);
            let (cur_gen, cur_phase) = unpack_gate(cur);
            if cur_gen != expected_gen || cur_phase == FencePhase::Closed {
                return false;
            }
            if cur_phase == FencePhase::Blocked {
                break;
            }
            let target = pack_gate(cur_gen, FencePhase::Blocked);
            if self
                .packed_gate
                .compare_exchange_weak(cur, target, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        // Step 2: Acquire `fence.write()` and verify authoritative generation.
        let did_block = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase == FencePhase::Closed || guard.generation != expected_gen {
                // Do NOT touch `packed_gate` when `guard.generation != expected_gen`:
                // Step 1 only ever touched `expected_gen`, so writing here could
                // clobber a concurrent revoker on the newer generation.
                false
            } else {
                Self::transition_to_blocked_locked(
                    &mut guard,
                    &self.packed_gate,
                    &self.watch_tx,
                    reason,
                );
                true
            }
        };
        if did_block {
            self.deadline_notify.notify_one();
        }
        did_block
    }

    /// Atomic deadline-verified lease expiry: acquires `fence.write()` and
    /// revokes ONLY if `guard.generation == expected_gen`, `guard.phase` is
    /// `Permitted` or `AuditPaused`, AND `clock.now_ns() >= guard.valid_until_ns`.
    ///
    /// Eliminates TOCTOU false revocations when a routine `permit()` /
    /// `renew_lease()` extends `valid_until_ns` on the same generation while
    /// a watchdog wakeup or delayed writer check is in flight.
    pub fn expire_lease_if_due(&self, expected_gen: u64, reason: impl Into<String>) -> bool {
        let (fast_gen, fast_phase) = self.fast_state();
        if fast_gen != expected_gen
            || matches!(fast_phase, FencePhase::Blocked | FencePhase::Closed)
        {
            return false;
        }
        let reason = reason.into();
        let did_block = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.generation != expected_gen
                || matches!(guard.phase, FencePhase::Blocked | FencePhase::Closed)
            {
                false
            } else if self.clock.now_ns() >= guard.valid_until_ns {
                Self::transition_to_blocked_locked(
                    &mut guard,
                    &self.packed_gate,
                    &self.watch_tx,
                    reason,
                );
                true
            } else {
                false
            }
        };
        if did_block {
            self.deadline_notify.notify_one();
        }
        did_block
    }

    /// Atomic deadline-verified `AuditPaused` expiry: acquires `fence.write()`
    /// and revokes ONLY if `guard.generation == expected_gen`,
    /// `guard.phase == FencePhase::AuditPaused`, `guard.pause_id == expected_pause_id`,
    /// AND either `pause_deadline_ns` or `valid_until_ns` has elapsed.
    ///
    /// Eliminates TOCTOU false revocations racing `resume_audit_pause()` or
    /// back-to-back `AuditPaused` windows on the same generation.
    pub fn expire_audit_pause_if_due(
        &self,
        expected_gen: u64,
        expected_pause_id: u64,
        reason: impl Into<String>,
    ) -> bool {
        let (fast_gen, fast_phase) = self.fast_state();
        if fast_gen != expected_gen || fast_phase != FencePhase::AuditPaused {
            return false;
        }
        let reason = reason.into();
        let did_block = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.generation != expected_gen
                || guard.phase != FencePhase::AuditPaused
                || guard.pause_id != expected_pause_id
            {
                false
            } else {
                let now_ns = self.clock.now_ns();
                let pause_dl = guard.pause_deadline_ns.unwrap_or(0);
                if now_ns >= pause_dl || now_ns >= guard.valid_until_ns {
                    let final_reason = if now_ns >= pause_dl {
                        reason
                    } else {
                        REASON_LEASE_EXPIRED.to_string()
                    };
                    Self::transition_to_blocked_locked(
                        &mut guard,
                        &self.packed_gate,
                        &self.watch_tx,
                        final_reason,
                    );
                    true
                } else {
                    false
                }
            }
        };
        if did_block {
            self.deadline_notify.notify_one();
        }
        did_block
    }

    /// Atomically revoke current traffic and replace the fixed loopback upstream
    /// mode/credentials (`ExternalPlain` <-> `ManagedAuth` or rotated credentials).
    ///
    /// Always transitions to `Blocked` and increments `generation` so no active
    /// stream or in-flight handshake can straddle a mode or credential switch.
    pub fn set_upstream(&self, mode: UpstreamMode, reason: impl Into<String>) -> u64 {
        let reason = reason.into();
        let mut revoker_guard = PendingRevokerGuard::enter(&self.pending_unconditional_revokers);

        // Flip `packed_gate` FIRST before taking `fence.write()`.
        loop {
            let cur = self.packed_gate.load(Ordering::Acquire);
            let (cur_gen, cur_phase) = unpack_gate(cur);
            if matches!(cur_phase, FencePhase::Blocked | FencePhase::Closed) {
                break;
            }
            let target = pack_gate(cur_gen, FencePhase::Blocked);
            if self
                .packed_gate
                .compare_exchange_weak(cur, target, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        let gen = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase == FencePhase::Closed {
                revoker_guard.release();
                return guard.generation;
            }
            // P1-4: Revoke the OLD direct driver BEFORE installing the new upstream,
            // and NEVER call `on_gate_revoked` on the NEW driver during `set_upstream`!
            if let Some(old_drv) = guard.upstream.mode.direct_driver() {
                old_drv.on_gate_revoked(&reason);
            }
            guard.upstream = Arc::new(UpstreamTarget::new(mode));
            let gen = Self::transition_to_blocked_locked_inner(
                &mut guard,
                &self.packed_gate,
                &self.watch_tx,
                reason,
                false,
            );
            revoker_guard.release();
            gen
        };
        self.deadline_notify.notify_one();
        gen
    }

    /// Permanently close the gate (`phase = Closed`), revoking all active
    /// streams, closing the waiting queue, and terminating the deadline watchdog.
    pub fn close(&self, reason: impl Into<String>) -> u64 {
        let reason = reason.into();
        let mut revoker_guard = PendingRevokerGuard::enter(&self.pending_unconditional_revokers);

        // Step 1: Flip `packed_gate` to `Closed` with `Ordering::Release` FIRST.
        loop {
            let cur = self.packed_gate.load(Ordering::Acquire);
            let (cur_gen, cur_phase) = unpack_gate(cur);
            if cur_phase == FencePhase::Closed {
                break;
            }
            let target = pack_gate(cur_gen, FencePhase::Closed);
            if self
                .packed_gate
                .compare_exchange_weak(cur, target, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        let gen = {
            let mut guard = self.fence.write().unwrap_or_else(|e| e.into_inner());
            if guard.phase != FencePhase::Closed {
                if let Some(drv) = guard.upstream.mode.direct_driver() {
                    drv.on_gate_revoked(&reason);
                }
                guard.generation = next_generation(guard.generation);
                guard.phase = FencePhase::Closed;
                guard.valid_until_ns = 0;
                guard.pause_deadline_ns = None;
                guard.last_reason = reason;
                self.packed_gate.store(
                    pack_gate(guard.generation, FencePhase::Closed),
                    Ordering::Release,
                );
                let _ = self.watch_tx.send_replace(WatchState::Closed);
            }
            revoker_guard.release();
            guard.generation
        };
        self.pending_sem.close();
        self.deadline_notify.notify_one();
        gen
    }

    fn transition_to_blocked_locked(
        guard: &mut FenceState,
        packed_gate: &AtomicU64,
        watch_tx: &watch::Sender<WatchState>,
        reason: String,
    ) -> u64 {
        Self::transition_to_blocked_locked_inner(guard, packed_gate, watch_tx, reason, true)
    }

    fn transition_to_blocked_locked_inner(
        guard: &mut FenceState,
        packed_gate: &AtomicU64,
        watch_tx: &watch::Sender<WatchState>,
        reason: String,
        notify_driver: bool,
    ) -> u64 {
        if notify_driver {
            if let Some(drv) = guard.upstream.mode.direct_driver() {
                drv.on_gate_revoked(&reason);
            }
        }
        guard.generation = next_generation(guard.generation);
        guard.phase = FencePhase::Blocked;
        guard.valid_until_ns = 0;
        guard.pause_deadline_ns = None;
        guard.last_reason = reason;
        packed_gate.store(
            pack_gate(guard.generation, FencePhase::Blocked),
            Ordering::Release,
        );
        let _ = watch_tx.send_replace(WatchState::Blocked {
            generation: guard.generation,
        });
        guard.generation
    }

    // -----------------------------------------------------------------------
    // Fenced Non-Blocking Write & Half-Close Primitives (§9.1)
    // -----------------------------------------------------------------------

    /// Execute a single non-blocking write strictly inside `fence.read()`.
    ///
    /// Guarantees:
    /// - Fast-path lock-free exit when `packed_gate` indicates revocation or
    ///   `AuditPaused`, so writers (`block()` / `enter_audit_pause()`) are never
    ///   starved by 128 readers.
    /// - Checks `phase == Permitted && generation == conn_gen &&
    ///   clock.now_ns() < valid_until_ns` INSIDE `fence.read()`.
    /// - Calls non-blocking `try_write` WHILE holding `fence.read()`, ensuring
    ///   strict happens-before: zero user-space writes occur after `block()` or
    ///   `enter_audit_pause()` returns.
    /// - Updates `upload_bytes` / `download_bytes` by the exact kernel-accepted
    ///   count `n` and drops `fence.read()` immediately before returning.
    pub fn fenced_try_write<W: FencedWriteTarget>(
        &self,
        conn_gen: u64,
        direction: Direction,
        dst: &W,
        slice: &[u8],
    ) -> FencedWriteOutcome {
        // Lock-free fast-path rejection before acquiring `fence.read()`.
        let (fast_gen, fast_phase) = self.fast_state();
        if fast_gen != conn_gen {
            return FencedWriteOutcome::Revoked;
        }
        match fast_phase {
            FencePhase::Blocked | FencePhase::Closed => return FencedWriteOutcome::Revoked,
            FencePhase::AuditPaused => return FencedWriteOutcome::AuditPaused,
            FencePhase::Permitted => {}
        }

        // Fail closed if the lock was poisoned by a panicked writer.
        let Ok(guard) = self.fence.read() else {
            return FencedWriteOutcome::Revoked;
        };
        if guard.generation != conn_gen {
            return FencedWriteOutcome::Revoked;
        }
        match guard.phase {
            FencePhase::Blocked | FencePhase::Closed => return FencedWriteOutcome::Revoked,
            FencePhase::AuditPaused => return FencedWriteOutcome::AuditPaused,
            FencePhase::Permitted => {}
        }
        if self.clock.now_ns() >= guard.valid_until_ns {
            drop(guard);
            // Atomically expire ONLY if still elapsed under `fence.write()`.
            self.expire_lease_if_due(conn_gen, REASON_LEASE_EXPIRED);
            return FencedWriteOutcome::Expired;
        }

        if slice.is_empty() {
            return FencedWriteOutcome::Written(0);
        }

        let res = dst.try_write_nonblocking(slice);
        let outcome = match res {
            Ok(0) => FencedWriteOutcome::IoError(io::Error::new(
                io::ErrorKind::WriteZero,
                "fenced_try_write returned 0 bytes for non-empty slice",
            )),
            Ok(n) => {
                match direction {
                    Direction::Upload => {
                        self.upload_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Direction::Download => {
                        self.download_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    }
                }
                FencedWriteOutcome::Written(n)
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => FencedWriteOutcome::WouldBlock,
            Err(e) => FencedWriteOutcome::IoError(e),
        };
        drop(guard);
        outcome
    }

    /// Execute a single non-blocking `libc::shutdown(fd, SHUT_WR)` strictly
    /// inside `fence.read()` to preserve HTTP half-close semantics under the
    /// same linearizable fence as data writes.
    pub fn fenced_shutdown_write<W: FencedWriteTarget>(
        &self,
        conn_gen: u64,
        dst: &W,
    ) -> FencedShutdownOutcome {
        let (fast_gen, fast_phase) = self.fast_state();
        if fast_gen != conn_gen {
            return FencedShutdownOutcome::Revoked;
        }
        match fast_phase {
            FencePhase::Blocked | FencePhase::Closed => return FencedShutdownOutcome::Revoked,
            FencePhase::AuditPaused => return FencedShutdownOutcome::AuditPaused,
            FencePhase::Permitted => {}
        }

        let Ok(guard) = self.fence.read() else {
            return FencedShutdownOutcome::Revoked;
        };
        if guard.generation != conn_gen {
            return FencedShutdownOutcome::Revoked;
        }
        match guard.phase {
            FencePhase::Blocked | FencePhase::Closed => return FencedShutdownOutcome::Revoked,
            FencePhase::AuditPaused => return FencedShutdownOutcome::AuditPaused,
            FencePhase::Permitted => {}
        }
        if self.clock.now_ns() >= guard.valid_until_ns {
            drop(guard);
            self.expire_lease_if_due(conn_gen, REASON_LEASE_EXPIRED);
            return FencedShutdownOutcome::Expired;
        }

        let outcome = match dst.shutdown_write_nonblocking() {
            Ok(()) => FencedShutdownOutcome::Shutdown,
            Err(e) => FencedShutdownOutcome::IoError(e),
        };
        drop(guard);
        outcome
    }

    /// Synchronous admission check immediately prior to dialing the loopback
    /// upstream, returning the pinned `Arc<UpstreamTarget>` iff `phase == Permitted`,
    /// `generation == conn_gen`, `clock.now_ns() < valid_until_ns`, and the
    /// upstream is configured.
    pub fn snapshot_upstream_for_connect(&self, conn_gen: u64) -> Option<Arc<UpstreamTarget>> {
        let (fast_gen, fast_phase) = self.fast_state();
        if fast_gen != conn_gen || fast_phase != FencePhase::Permitted {
            return None;
        }
        let Ok(guard) = self.fence.read() else {
            return None;
        };
        if guard.generation != conn_gen
            || guard.phase != FencePhase::Permitted
            || !guard.upstream.mode.is_configured()
            || self.clock.now_ns() >= guard.valid_until_ns
        {
            return None;
        }
        Some(Arc::clone(&guard.upstream))
    }

    /// Run optional zero-cache batch-only live route admission for `conn_gen`.
    ///
    /// Shared by both Listener 1A ([`Gate::handle_connection`]) and Listener 1B
    /// (`internal_proxy`) so live route drift revokes `conn_gen` uniformly.
    pub async fn admit_route_coalesced(
        &self,
        conn_gen: u64,
        watch_rx: &mut watch::Receiver<WatchState>,
    ) -> bool {
        let Some(coalescer) = &self.coalescer else {
            return true;
        };
        let admit_fut = coalescer.admit();
        tokio::pin!(admit_fut);
        let verdict = loop {
            tokio::select! {
                biased;
                changed = watch_rx.changed() => {
                    if changed.is_err() {
                        return false;
                    }
                    let st = *watch_rx.borrow_and_update();
                    match st {
                        WatchState::Permitted { generation }
                        | WatchState::AuditPaused { generation, .. }
                            if generation == conn_gen => {}
                        _ => return false,
                    }
                }
                v = &mut admit_fut => break v,
            }
        };

        // Act on `Rejected` immediately before waiting out any transient `AuditPaused`.
        match verdict {
            AdmissionVerdict::Admitted { .. } => {}
            AdmissionVerdict::Rejected { reason, .. } => {
                self.block_if_generation(conn_gen, reason);
                return false;
            }
        }

        // Wait out any transient `AuditPaused` on the same generation, or abort on revoke.
        if !ensure_permitted_or_wait_pause(self, conn_gen, watch_rx).await {
            return false;
        }
        self.generation() == conn_gen
    }

    fn inspect_watchdog_target(&self) -> WatchdogTarget {
        let guard = self.fence.read().unwrap_or_else(|e| e.into_inner());
        match guard.phase {
            FencePhase::Closed => WatchdogTarget::Closed,
            FencePhase::Blocked => WatchdogTarget::Idle,
            FencePhase::Permitted => WatchdogTarget::Deadline {
                generation: guard.generation,
                deadline_ns: guard.valid_until_ns,
                pause_id: None,
            },
            FencePhase::AuditPaused => {
                let pause_dl = guard.pause_deadline_ns.unwrap_or(0);
                let lease_dl = guard.valid_until_ns;
                if pause_dl <= lease_dl {
                    WatchdogTarget::Deadline {
                        generation: guard.generation,
                        deadline_ns: pause_dl,
                        pause_id: Some(guard.pause_id),
                    }
                } else {
                    WatchdogTarget::Deadline {
                        generation: guard.generation,
                        deadline_ns: lease_dl,
                        pause_id: None,
                    }
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Single Deadline Watchdog Task (§9.2)
    // -----------------------------------------------------------------------

    /// Run the single deadline watchdog loop until [`Gate::close`] is called.
    ///
    /// - When `Blocked`: awaits `deadline_notify` passively (0 polling wakeups).
    /// - When `Permitted` or `AuditPaused`: sleeps until the nearest deadline
    ///   and atomically re-verifies the live `FenceState` deadline under
    ///   `fence.write()` via `expire_lease_if_due` / `expire_audit_pause_if_due`,
    ///   so routine forward lease extensions NEVER trigger false revocations.
    pub async fn run_deadline_watchdog(self: Arc<Self>) {
        loop {
            // Register interest BEFORE reading `FenceState` so no concurrent
            // state transition can slip between check and await.
            let notified = self.deadline_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.inspect_watchdog_target() {
                WatchdogTarget::Closed => return,
                WatchdogTarget::Idle => {
                    notified.await;
                }
                WatchdogTarget::Deadline {
                    generation,
                    deadline_ns,
                    pause_id,
                } => {
                    let now_ns = self.clock.now_ns();
                    if now_ns >= deadline_ns {
                        if let Some(pid) = pause_id {
                            self.expire_audit_pause_if_due(
                                generation,
                                pid,
                                REASON_AUDIT_PAUSE_TIMEOUT,
                            );
                        } else {
                            self.expire_lease_if_due(generation, REASON_LEASE_EXPIRED);
                        }
                        continue;
                    }
                    let rem_ns = deadline_ns - now_ns;
                    tokio::select! {
                        biased;
                        _ = &mut notified => {
                            // State transition or explicit wake (e.g. system wake / VirtualClock).
                        }
                        _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                            let after_ns = self.clock.now_ns();
                            if after_ns >= deadline_ns {
                                // Re-verify under `fence.write()`! If a routine `permit()` or
                                // `renew_lease()` extended `valid_until_ns` while we slept,
                                // this is a safe no-op and the loop arms the new deadline.
                                if let Some(pid) = pause_id {
                                    self.expire_audit_pause_if_due(
                                        generation,
                                        pid,
                                        REASON_AUDIT_PAUSE_TIMEOUT,
                                    );
                                } else {
                                    self.expire_lease_if_due(generation, REASON_LEASE_EXPIRED);
                                }
                            } else if after_ns == now_ns {
                                // Frozen VirtualClock did not advance with wall/tokio time:
                                // park passively on `notified` instead of busy-spinning.
                                notified.await;
                            }
                            // Otherwise real CLOCK_MONOTONIC advanced slightly less than rem_ns
                            // due to timer-wheel jitter: loop back and sleep the tiny remainder.
                        }
                    }
                }
            }
        }
    }

    /// Spawn the single deadline watchdog task on the current Tokio runtime.
    pub fn spawn_deadline_watchdog(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(Arc::clone(self).run_deadline_watchdog())
    }

    // -----------------------------------------------------------------------
    // Listener 1A Loopback Server & Connection Lifecycle (§9.3, §9.4)
    // -----------------------------------------------------------------------

    /// Bind Listener 1A strictly on `127.0.0.1:<port>`.
    pub async fn bind_loopback(port: u16) -> io::Result<TcpListener> {
        TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).await
    }

    /// Run the Listener 1A accept loop until [`Gate::close`] transitions the
    /// watch channel to [`WatchState::Closed`].
    ///
    /// Enforces `MAX_PENDING` via non-blocking `try_acquire_owned`: the 129th
    /// connection is dropped immediately (EOF) with zero task/buffer allocation.
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let mut watch_rx = self.subscribe();
        loop {
            if matches!(*watch_rx.borrow_and_update(), WatchState::Closed) {
                return Ok(());
            }

            let accepted = tokio::select! {
                biased;
                changed = watch_rx.changed() => {
                    if changed.is_err() || matches!(*watch_rx.borrow(), WatchState::Closed) {
                        return Ok(());
                    }
                    continue;
                }
                res = listener.accept() => res,
            };

            match accepted {
                Ok((client, _peer)) => {
                    let Some(pending_guard) = self.try_acquire_pending() else {
                        // Queue full (129th+) or closed: immediate EOF close.
                        drop(client);
                        continue;
                    };
                    let gate = Arc::clone(&self);
                    tokio::spawn(async move {
                        gate.handle_connection(client, pending_guard).await;
                    });
                }
                Err(err) => {
                    if is_transient_accept_error(&err) {
                        tokio::select! {
                            biased;
                            _ = watch_rx.changed() => {}
                            _ = tokio::time::sleep(ACCEPT_EMFILE_BACKOFF) => {}
                        }
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    }

    /// Drive a single accepted client connection from the waiting queue through
    /// optional route admission, fixed loopback upstream connect, optional
    /// Layer-2 handshake, and cancellation-safe bidirectional forwarding.
    pub async fn handle_connection(
        self: Arc<Self>,
        mut client: TcpStream,
        pending_guard: PendingGuard,
    ) {
        let _ = client.set_nodelay(true);
        let mut watch_rx = self.subscribe();

        // 1. Wait in the bounded pending queue (`RECOVERY_WAIT = 120s`) with
        //    lazy `MAX_PREBUF = 16 KiB` pre-read and immediate dead-client reclaim.
        let WaitOutcome {
            generation: conn_gen,
            prebuf,
            client_eof,
        } = match wait_until_permitted(&self, &mut client, &mut watch_rx).await {
            Ok(outcome) => outcome,
            Err(_) => {
                // `pending_guard` drops right here, immediately reclaiming slot.
                drop(pending_guard);
                drop(client);
                return;
            }
        };

        // 2. Optional zero-cache batch-only live route admission check.
        if !self.admit_route_coalesced(conn_gen, &mut watch_rx).await {
            return;
        }

        // 3. Re-verify fence and capture fixed loopback upstream target
        //    (waiting out any transient `AuditPaused` that started right after Step 2).
        let upstream_target = loop {
            if let Some(target) = self.snapshot_upstream_for_connect(conn_gen) {
                break target;
            }
            if !ensure_permitted_or_wait_pause(&self, conn_gen, &mut watch_rx).await {
                return;
            }
            if let Some(target) = self.snapshot_upstream_for_connect(conn_gen) {
                break target;
            }
            return;
        };

        // Release waiting-queue slot now that admission succeeded; enter active set.
        drop(pending_guard);
        let _active_guard = ActiveConnGuard::enter(&self.active_connections);

        // 3b. Self-developed pure-Rust `cm-core` direct outbound driver path
        //     (kernel client attribution + domain/app policy + zero-MITM SNI check
        //      + direct CM-Tunnel v1 / Trojan-TLS / SOCKS5-TLS stream).
        if let UpstreamMode::DirectOutbound(driver) = &upstream_target.mode {
            let client_port = client.peer_addr().map(|a| a.port()).unwrap_or(0);
            let local_port = client.local_addr().map(|a| a.port()).unwrap_or(0);
            self.handle_direct_outbound_connection(
                conn_gen,
                client,
                prebuf,
                client_eof,
                client_port,
                local_port,
                Arc::clone(driver),
                &mut watch_rx,
            )
            .await;
            return;
        }

        // 3c. Optional TrafficMonitor attribution & pre-dial policy check in
        //     ExternalPlain and ManagedAuth modes (FFI offloaded to `spawn_blocking`).
        let mut prebuf = prebuf;
        let mut client_eof = client_eof;
        let client_port = client.peer_addr().map(|a| a.port()).unwrap_or(0);
        let local_port = client.local_addr().map(|a| a.port()).unwrap_or(0);
        let owner = match &self.traffic_monitor {
            Some(mon) => attribute_client_blocking(mon, client_port, local_port).await,
            None => None,
        };

        // Pending flow metadata prepared before dial; registered in an RAII
        // `ActiveFlowGuard` strictly AFTER dial + post-dial fence check (zero leaks!).
        struct PendingExternalFlow {
            host: String,
            port: u16,
            proto_tag: &'static str,
            rule_id: Option<String>,
            socks5_replay_greeting: bool,
        }
        let mut pending_ext_flow: Option<PendingExternalFlow> = None;

        if let Some(ref mon) = self.traffic_monitor {
            let mode_node = match &upstream_target.mode {
                UpstreamMode::ExternalPlain { port } => format!("external:{port}"),
                UpstreamMode::ManagedAuth { port, .. } => format!("managed:{port}"),
                _ => "gateway".to_string(),
            };
            if let Err(reason) = mon.check_inbound_client(owner.as_ref()) {
                mon.record_blocked(
                    owner.as_ref(),
                    "<inbound>",
                    0,
                    None,
                    "inbound",
                    mode_node,
                    crate::intercept::FlowVerdict::BlockedUnauthorizedPid,
                    reason,
                    None,
                );
                return;
            }
        }

        if let (UpstreamMode::ExternalPlain { port: ext_port }, Some(ref mon)) =
            (&upstream_target.mode, &self.traffic_monitor)
        {
            let policy_mode = mon.policy().mode;
            if policy_mode != crate::intercept::TrafficPolicyMode::Observe {
                // P0-3: Strict DenyList/AllowList mode MUST parse an HTTP CONNECT or
                // SOCKS5 target (up to 16 KiB, bounded by handshake_timeout & watch_rx)
                // and FAIL CLOSED on any unparseable/non-CONNECT/timeout input with 0
                // upstream bytes dialed to `ext_port`!
                let inspected = match inspect_external_strict_target(
                    &self,
                    conn_gen,
                    &mut client,
                    &mut prebuf,
                    &mut client_eof,
                    &mut watch_rx,
                )
                .await
                {
                    Ok(v) => v,
                    Err(reject) => {
                        if let Some(reason) = reject.block_reason {
                            mon.record_blocked(
                                owner.as_ref(),
                                "<unparseable>",
                                *ext_port,
                                None,
                                reject.proto_tag,
                                format!("external:{ext_port}"),
                                crate::intercept::FlowVerdict::BlockedPolicy,
                                reason,
                                None,
                            );
                        }
                        if reject.send_http_403 {
                            crate::layer2::write_client_proxy_forbidden(
                                &mut client,
                                crate::layer2::HandshakeProtocol::HttpConnect,
                                self.clock.as_ref(),
                            )
                            .await;
                        } else if reject.send_socks5_not_allowed {
                            crate::layer2::write_client_proxy_forbidden(
                                &mut client,
                                crate::layer2::HandshakeProtocol::Socks5Bridge,
                                self.clock.as_ref(),
                            )
                            .await;
                        }
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
                        return;
                    }
                };

                match mon.evaluate_request(owner.as_ref(), &inspected.host, inspected.port) {
                    crate::intercept::InterceptDecision::Allow { rule_id } => {
                        pending_ext_flow = Some(PendingExternalFlow {
                            host: inspected.host,
                            port: inspected.port,
                            proto_tag: inspected.proto_tag,
                            rule_id,
                            socks5_replay_greeting: inspected.socks5_replay_greeting,
                        });
                    }
                    crate::intercept::InterceptDecision::Deny {
                        verdict,
                        reason,
                        rule_id,
                    } => {
                        mon.record_blocked(
                            owner.as_ref(),
                            &inspected.host,
                            inspected.port,
                            None,
                            inspected.proto_tag,
                            format!("external:{ext_port}"),
                            verdict,
                            reason,
                            rule_id,
                        );
                        let reply_proto = if inspected.socks5_replay_greeting {
                            crate::layer2::HandshakeProtocol::Socks5Bridge
                        } else {
                            crate::layer2::HandshakeProtocol::HttpConnect
                        };
                        crate::layer2::write_client_proxy_forbidden(
                            &mut client,
                            reply_proto,
                            self.clock.as_ref(),
                        )
                        .await;
                        let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
                        return;
                    }
                }
            } else {
                // Observe mode: best-effort bounded non-blocking peek wrapped in revocation check.
                if prebuf.is_empty() && !client_eof {
                    let mut peek_buf = [0u8; 2048];
                    tokio::select! {
                        biased;
                        () = wait_for_revocation(conn_gen, &mut watch_rx) => return,
                        ready = tokio::time::timeout(Duration::from_millis(5), client.readable()) => {
                            if matches!(ready, Ok(Ok(()))) {
                                match client.try_read(&mut peek_buf) {
                                    Ok(0) => client_eof = true,
                                    Ok(n) => prebuf.extend_from_slice(&peek_buf[..n]),
                                    Err(_) => {}
                                }
                            }
                        }
                    }
                }
                let (host, target_port, proto_tag, rule_id) =
                    if let Some((h, p)) = peek_http_connect_target(&prebuf) {
                        match mon.evaluate_request(owner.as_ref(), &h, p) {
                            crate::intercept::InterceptDecision::Allow { rule_id } => {
                                (h, p, "connect", rule_id)
                            }
                            crate::intercept::InterceptDecision::Deny {
                                verdict,
                                reason,
                                rule_id,
                            } => {
                                mon.record_blocked(
                                    owner.as_ref(),
                                    &h,
                                    p,
                                    None,
                                    "connect",
                                    format!("external:{ext_port}"),
                                    verdict,
                                    reason,
                                    rule_id,
                                );
                                crate::layer2::write_client_proxy_forbidden(
                                    &mut client,
                                    crate::layer2::HandshakeProtocol::HttpConnect,
                                    self.clock.as_ref(),
                                )
                                .await;
                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut client).await;
                                return;
                            }
                        }
                    } else {
                        (format!("external:{ext_port}"), *ext_port, "l4", None)
                    };
                pending_ext_flow = Some(PendingExternalFlow {
                    host,
                    port: target_port,
                    proto_tag,
                    rule_id,
                    socks5_replay_greeting: false,
                });
            }
        }

        // 4. Dial fixed loopback upstream ONLY (`127.0.0.1:<port>`, 2s timeout).
        let upstream_addr = upstream_target.loopback_addr();
        let mut upstream = match dial_loopback_fenced(
            &self,
            conn_gen,
            upstream_addr,
            self.upstream_connect_timeout,
            &mut watch_rx,
        )
        .await
        {
            Ok(stream) => stream,
            Err(DialError::Revoked) => return,
            Err(DialError::ConnectFailed(detail)) => {
                // Upstream connect failure revokes ONLY `conn_gen`!
                self.block_if_generation(
                    conn_gen,
                    format!("代理连接失败 · 已断开受保护应用 · {detail}"),
                );
                return;
            }
        };
        let _ = upstream.set_nodelay(true);

        // 5. Re-check `AuditPaused` / revocation after upstream connect returns
        //    (zero bytes sent while paused or revoked!).
        if !ensure_permitted_or_wait_pause(&self, conn_gen, &mut watch_rx).await {
            return;
        }
        // Generation cannot change across `AuditPaused`, confirm explicitly.
        if self.generation() != conn_gen {
            return;
        }

        // 6. Dispatch based on `crate::layer2::UpstreamMode`.
        match &upstream_target.mode {
            UpstreamMode::ManagedUnconfigured => return,
            UpstreamMode::ExternalPlain { port: ext_port } => {
                let mut down_prebuf: Vec<u8> = Vec::new();
                if pending_ext_flow
                    .as_ref()
                    .is_some_and(|p| p.socks5_replay_greeting)
                {
                    let hs_ns = self
                        .handshake_timeout
                        .as_nanos()
                        .min(u64::MAX as u128) as u64;
                    let dl = self.clock.now_ns().saturating_add(hs_ns);
                    if fenced_write_slice(
                        &self,
                        conn_gen,
                        Direction::Upload,
                        &upstream,
                        &[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE],
                        dl,
                        &mut watch_rx,
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                    let mut mrep = Vec::with_capacity(16);
                    if fenced_read_at_least(
                        &self,
                        conn_gen,
                        &upstream,
                        &mut mrep,
                        2,
                        true,
                        dl,
                        &mut watch_rx,
                    )
                    .await
                    .is_err()
                        || mrep[0] != SOCKS5_VERSION
                        || mrep[1] != SOCKS5_AUTH_NONE
                    {
                        return;
                    }
                    mrep.drain(..2);
                    down_prebuf = mrep;
                }

                // Register active flow strictly AFTER dial + post-dial fence check using RAII guard!
                let (ext_flow_guard, mut ext_kill_rx) = match (&self.traffic_monitor, pending_ext_flow)
                {
                    (Some(mon), Some(pf)) => {
                        let (guard, rx) = mon.register_active_guard(
                            owner.as_ref(),
                            pf.host,
                            pf.port,
                            None,
                            pf.proto_tag,
                            format!("external:{ext_port}"),
                            pf.rule_id,
                            None,
                        );
                        (Some(guard), Some(rx))
                    }
                    _ => (None, None),
                };

                // Allocate 64 KiB pump buffers ONLY NOW (after admission & connect!).
                let up = PumpBuffer::with_prebuf(&prebuf, client_eof);
                let down = PumpBuffer::with_prebuf(&down_prebuf, false);
                let counters = ext_flow_guard.as_ref().map(|g| g.counters().clone());
                let killed_by_user = {
                    let pump = run_bidirectional_pump_counted(
                        &self,
                        conn_gen,
                        &mut client,
                        &mut upstream,
                        up,
                        down,
                        &mut watch_rx,
                        counters.as_ref(),
                    );
                    let kill_fut = async {
                        match ext_kill_rx.as_mut() {
                            Some(rx) => {
                                if *rx.borrow() {
                                    return;
                                }
                                while rx.changed().await.is_ok() {
                                    if *rx.borrow() {
                                        return;
                                    }
                                }
                                std::future::pending::<()>().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        () = kill_fut => Err(()),
                        (exit, _up_bytes, _down_bytes) = pump => Ok(exit),
                    }
                };
                if let Some(guard) = ext_flow_guard {
                    let (v, r) = match killed_by_user {
                        Err(()) => (
                            crate::intercept::FlowVerdict::KilledByUser,
                            "已由实时拦截策略或用户手动切断",
                        ),
                        Ok(PumpExit::CleanEof) => (crate::intercept::FlowVerdict::Closed, "正常关闭"),
                        Ok(PumpExit::Revoked) => {
                            (crate::intercept::FlowVerdict::RevokedByGate, "网关已阻断")
                        }
                        Ok(PumpExit::StreamError(_)) => {
                            (crate::intercept::FlowVerdict::Closed, "连接已断开")
                        }
                    };
                    guard.finish(v, r);
                }
            }
            UpstreamMode::ManagedAuth { port: mg_port, creds } => {
                let handshake = run_managed_layer2_handshake(
                    &self,
                    conn_gen,
                    &mut client,
                    &mut upstream,
                    prebuf,
                    client_eof,
                    creds,
                    &mut watch_rx,
                    self.traffic_monitor.as_ref(),
                    owner.as_ref(),
                    *mg_port,
                )
                .await;
                let Ok(HandshakeResult {
                    up_leftover,
                    down_leftover,
                    client_eof: post_eof,
                    target_host,
                    target_port,
                    proto_label,
                    rule_id,
                }) = handshake
                else {
                    return;
                };

                // Register active flow strictly AFTER handshake succeeds using RAII guard!
                let (mg_flow_guard, mut mg_kill_rx) = match &self.traffic_monitor {
                    Some(mon) => {
                        let (guard, rx) = mon.register_active_guard(
                            owner.as_ref(),
                            target_host,
                            target_port,
                            None,
                            proto_label,
                            format!("managed:{mg_port}"),
                            rule_id,
                            None,
                        );
                        (Some(guard), Some(rx))
                    }
                    None => (None, None),
                };

                let up = PumpBuffer::with_prebuf(&up_leftover, post_eof);
                let down = PumpBuffer::with_prebuf(&down_leftover, false);
                let counters = mg_flow_guard.as_ref().map(|g| g.counters().clone());
                let killed_by_user = {
                    let pump = run_bidirectional_pump_counted(
                        &self,
                        conn_gen,
                        &mut client,
                        &mut upstream,
                        up,
                        down,
                        &mut watch_rx,
                        counters.as_ref(),
                    );
                    let kill_fut = async {
                        match mg_kill_rx.as_mut() {
                            Some(rx) => {
                                if *rx.borrow() {
                                    return;
                                }
                                while rx.changed().await.is_ok() {
                                    if *rx.borrow() {
                                        return;
                                    }
                                }
                                std::future::pending::<()>().await;
                            }
                            None => std::future::pending::<()>().await,
                        }
                    };
                    tokio::select! {
                        biased;
                        () = kill_fut => Err(()),
                        (exit, _up_bytes, _down_bytes) = pump => Ok(exit),
                    }
                };
                if let Some(guard) = mg_flow_guard {
                    let (v, r) = match killed_by_user {
                        Err(()) => (
                            crate::intercept::FlowVerdict::KilledByUser,
                            "已由实时拦截策略或用户手动切断",
                        ),
                        Ok(PumpExit::CleanEof) => (crate::intercept::FlowVerdict::Closed, "正常关闭"),
                        Ok(PumpExit::Revoked) => {
                            (crate::intercept::FlowVerdict::RevokedByGate, "网关已阻断")
                        }
                        Ok(PumpExit::StreamError(_)) => {
                            (crate::intercept::FlowVerdict::Closed, "连接已断开")
                        }
                    };
                    guard.finish(v, r);
                }
            }
            UpstreamMode::DirectOutbound(_) => unreachable!("handled before loopback dial"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_direct_outbound_connection(
        &self,
        conn_gen: u64,
        mut client: TcpStream,
        prebuf: Vec<u8>,
        client_eof: bool,
        client_port: u16,
        local_port: u16,
        driver: Arc<dyn crate::outbound::OutboundDriver>,
        watch_rx: &mut watch::Receiver<WatchState>,
    ) {
        use crate::intercept::{
            parse_tls_client_hello_sni, verify_sni_consistency, FlowVerdict, InterceptDecision,
            SniInspectResult, MAX_SNI_PEEK_BYTES,
        };
        use crate::layer2::{
            accept_client_proxy_request, write_client_proxy_bad_gateway,
            write_client_proxy_forbidden, HandshakeProtocol,
        };
        use crate::outbound::to_proto_validated_target;
        use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};

        let node_name = driver.active_node_name();
        // P0-4: Offload Darwin libproc/csops FFI to `spawn_blocking` immediately.
        let owner = match &self.traffic_monitor {
            Some(mon) => attribute_client_blocking(mon, client_port, local_port).await,
            None => None,
        };

        // Stage 0: Optional strict protected-GID inbound enforcement.
        if let Some(ref mon) = self.traffic_monitor {
            if let Err(reason) = mon.check_inbound_client(owner.as_ref()) {
                mon.record_blocked(
                    owner.as_ref(),
                    "<inbound>",
                    0,
                    None,
                    "inbound",
                    &node_name,
                    FlowVerdict::BlockedUnauthorizedPid,
                    reason,
                    None,
                );
                return;
            }
        }

        // Stage 1: Parse HTTP CONNECT or SOCKS5 0x00 client request (survives same-gen AuditPaused!).
        let hs_timeout_ns = self.handshake_timeout.as_nanos().min(u64::MAX as u128) as u64;
        let parsed = tokio::select! {
            biased;
            () = wait_for_revocation(conn_gen, watch_rx) => return,
            res = accept_client_proxy_request(&mut client, &prebuf, self.clock.as_ref(), hs_timeout_ns) => {
                match res {
                    Ok(p) => p,
                    Err(_) => return,
                }
            }
        };

        let proto_label = match parsed.protocol {
            HandshakeProtocol::HttpConnect => "connect",
            HandshakeProtocol::Socks5Bridge => "socks5",
            HandshakeProtocol::TransparentL4 => "l4",
        };
        let host_str = match &parsed.target.host {
            crate::layer2::TargetHost::Ipv4(ip) => ip.to_string(),
            crate::layer2::TargetHost::Ipv6(ip) => ip.to_string(),
            crate::layer2::TargetHost::Domain(d) => d.clone(),
        };

        // Stage 2: Convert & validate target against strict SSRF filter + Stage 3 Domain/App rules.
        let validated_target = match to_proto_validated_target(&parsed.target, false) {
            Ok(vt) => vt,
            Err(err) => {
                if let Some(ref mon) = self.traffic_monitor {
                    mon.record_blocked(
                        owner.as_ref(),
                        &host_str,
                        parsed.target.port,
                        None,
                        proto_label,
                        &node_name,
                        FlowVerdict::BlockedSsrf,
                        err.to_string(),
                        None,
                    );
                }
                write_client_proxy_forbidden(&mut client, parsed.protocol, self.clock.as_ref())
                    .await;
                return;
            }
        };

        let mut matched_rule_id = None;
        let mut require_sni_match = true;
        if let Some(ref mon) = self.traffic_monitor {
            require_sni_match = mon.policy().require_sni_match;
            match mon.evaluate_request(owner.as_ref(), &host_str, parsed.target.port) {
                InterceptDecision::Allow { rule_id } => matched_rule_id = rule_id,
                InterceptDecision::Deny {
                    verdict,
                    reason,
                    rule_id,
                } => {
                    mon.record_blocked(
                        owner.as_ref(),
                        &host_str,
                        parsed.target.port,
                        None,
                        proto_label,
                        &node_name,
                        verdict,
                        reason,
                        rule_id,
                    );
                    write_client_proxy_forbidden(&mut client, parsed.protocol, self.clock.as_ref())
                        .await;
                    return;
                }
            }
        }

        // Stage 3: Confirm Gate is permitted and send 200 / SOCKS5 OK strictly under fence!
        if !ensure_permitted_or_wait_pause(self, conn_gen, watch_rx).await
            || self.generation() != conn_gen
        {
            return;
        }
        let est_deadline = self.clock.now_ns().saturating_add(hs_timeout_ns);
        let est_bytes: &[u8] = match parsed.protocol {
            HandshakeProtocol::HttpConnect => HTTP_200_ESTABLISHED,
            HandshakeProtocol::Socks5Bridge => &[
                SOCKS5_VERSION,
                SOCKS5_REP_SUCCEEDED,
                0x00,
                SOCKS5_ATYP_IPV4,
                0,
                0,
                0,
                0,
                0,
                0,
            ],
            HandshakeProtocol::TransparentL4 => &[],
        };
        if !est_bytes.is_empty()
            && fenced_write_slice(
                self,
                conn_gen,
                Direction::Download,
                &client,
                est_bytes,
                est_deadline,
                watch_rx,
            )
            .await
            .is_err()
        {
            return;
        }

        // Stage 4 (P0-2): Zero-MITM TLS ClientHello SNI reassembly & consistency check BEFORE dialing!
        // Runs whenever `!initial_payload.is_empty() || !post_peek_eof` (never skipped on pipelined FIN!).
        let mut initial_payload = parsed.client_leftover;
        let mut sni_observed: Option<String> = None;
        let mut post_peek_eof = client_eof;

        if require_sni_match
            && matches!(
                parsed.protocol,
                HandshakeProtocol::HttpConnect | HandshakeProtocol::Socks5Bridge
            )
            && (!initial_payload.is_empty() || !post_peek_eof)
        {
            if initial_payload.len() > MAX_SNI_PEEK_BYTES {
                if let Some(ref mon) = self.traffic_monitor {
                    mon.record_blocked(
                        owner.as_ref(),
                        &host_str,
                        parsed.target.port,
                        None,
                        proto_label,
                        &node_name,
                        FlowVerdict::BlockedSniMismatch,
                        "TLS ClientHello 超过 32 KiB 窥探上限 (E_SNI_OVERSIZED)",
                        None,
                    );
                }
                return;
            }
            let sni_deadline = tokio::time::Instant::now() + self.handshake_timeout;
            let mut peek_chunk = [0u8; 4096];
            loop {
                if !initial_payload.is_empty() {
                    let inspect = parse_tls_client_hello_sni(&initial_payload);
                    match inspect {
                        SniInspectResult::NeedMoreBytes
                            if !post_peek_eof && initial_payload.len() < MAX_SNI_PEEK_BYTES => {}
                        other => {
                            match verify_sni_consistency(
                                &host_str,
                                parsed.target.port,
                                require_sni_match,
                                &other,
                            ) {
                                Ok(sni) => {
                                    sni_observed = sni;
                                    break;
                                }
                                Err(code) => {
                                    if let Some(ref mon) = self.traffic_monitor {
                                        let mismatch_sni = match other {
                                            SniInspectResult::Found(s) => Some(s),
                                            _ => None,
                                        };
                                        mon.record_blocked(
                                            owner.as_ref(),
                                            &host_str,
                                            parsed.target.port,
                                            mismatch_sni,
                                            proto_label,
                                            &node_name,
                                            FlowVerdict::BlockedSniMismatch,
                                            format!("TLS SNI 校验拦截 ({code})"),
                                            None,
                                        );
                                    }
                                    return;
                                }
                            }
                        }
                    }
                }

                if post_peek_eof {
                    if let Err(code) = verify_sni_consistency(
                        &host_str,
                        parsed.target.port,
                        require_sni_match,
                        &SniInspectResult::NeedMoreBytes,
                    ) {
                        if let Some(ref mon) = self.traffic_monitor {
                            mon.record_blocked(
                                owner.as_ref(),
                                &host_str,
                                parsed.target.port,
                                None,
                                proto_label,
                                &node_name,
                                FlowVerdict::BlockedSniMismatch,
                                format!("TLS SNI 不完整 ({code})"),
                                None,
                            );
                        }
                        return;
                    }
                    break;
                }

                let read_res = tokio::select! {
                    biased;
                    () = wait_for_revocation(conn_gen, watch_rx) => return,
                    r = tokio::time::timeout_at(sni_deadline, client.read(&mut peek_chunk)) => r,
                };
                match read_res {
                    Ok(Ok(0)) => {
                        post_peek_eof = true;
                    }
                    Ok(Ok(n)) => {
                        // NEVER silently drop bytes or exit unverified when exceeding MAX_SNI_PEEK_BYTES!
                        if initial_payload.len().saturating_add(n) > MAX_SNI_PEEK_BYTES {
                            if let Some(ref mon) = self.traffic_monitor {
                                mon.record_blocked(
                                    owner.as_ref(),
                                    &host_str,
                                    parsed.target.port,
                                    None,
                                    proto_label,
                                    &node_name,
                                    FlowVerdict::BlockedSniMismatch,
                                    "TLS ClientHello 超过 32 KiB 窥探上限 (E_SNI_OVERSIZED)",
                                    None,
                                );
                            }
                            return;
                        }
                        initial_payload.extend_from_slice(&peek_chunk[..n]);
                    }
                    Ok(Err(_)) | Err(_) => {
                        if let Some(ref mon) = self.traffic_monitor {
                            mon.record_blocked(
                                owner.as_ref(),
                                &host_str,
                                parsed.target.port,
                                None,
                                proto_label,
                                &node_name,
                                FlowVerdict::BlockedSniMismatch,
                                "TLS ClientHello 读取失败或超时 (E_SNI_PEEK_TIMEOUT)",
                                None,
                            );
                        }
                        return;
                    }
                }
            }
        }

        // Re-check Gate fence right before dialing upstream driver (waiting out AuditPaused).
        if !ensure_permitted_or_wait_pause(self, conn_gen, watch_rx).await
            || self.generation() != conn_gen
        {
            return;
        }

        // Stage 5: Dial outbound driver (survives same-generation AuditPaused!).
        let dial_start = std::time::Instant::now();
        let dial_timeout = self.upstream_connect_timeout.max(Duration::from_secs(5));
        let mut outbound = tokio::select! {
            biased;
            () = wait_for_revocation(conn_gen, watch_rx) => return,
            res = driver.dial_tcp(validated_target, dial_timeout) => {
                match res {
                    Ok(stream) => stream,
                    Err(err) => {
                        if let Some(ref mon) = self.traffic_monitor {
                            mon.record_blocked(
                                owner.as_ref(),
                                &host_str,
                                parsed.target.port,
                                sni_observed,
                                proto_label,
                                &node_name,
                                FlowVerdict::UpstreamError,
                                err.to_string(),
                                matched_rule_id,
                            );
                        }
                        let _ = write_client_proxy_bad_gateway(
                            &mut client,
                            HandshakeProtocol::TransparentL4,
                            self.clock.as_ref(),
                        )
                        .await;
                        return;
                    }
                }
            }
        };
        let rtt_ms = dial_start.elapsed().as_millis().max(1) as u64;

        // Post-dial fence check BEFORE registering active flow (zero leaked flows on revoke!).
        if !ensure_permitted_or_wait_pause(self, conn_gen, watch_rx).await
            || self.generation() != conn_gen
        {
            outbound.cancel_immediately();
            return;
        }

        // Register active flow using RAII `ActiveFlowGuard` (lock-free atomic byte counters!).
        let (flow_guard, mut kill_rx) = match &self.traffic_monitor {
            Some(mon) => {
                let (guard, rx) = mon.register_active_guard(
                    owner.as_ref(),
                    &host_str,
                    parsed.target.port,
                    sni_observed,
                    proto_label,
                    &node_name,
                    matched_rule_id,
                    Some(rtt_ms),
                );
                (Some(guard), rx)
            }
            None => {
                let (_tx, rx) = watch::channel(false);
                (None, rx)
            }
        };
        let counters = flow_guard.as_ref().map(|g| g.counters().clone());

        // Stage 6 (P0-1): Cancellation-safe explicit-offset (`PumpBuffer`) linearizable pump!
        // Every non-blocking write to BOTH `client` (`fenced_try_write`) AND `outbound`
        // (`poll_fenced_outbound_write_once`) executes strictly inside `fence.read()`!
        // Pre-seed `up` with verified `initial_payload` (<= 32 KiB <= PUMP_BUF_SIZE = 64 KiB).
        let mut up = PumpBuffer::with_prebuf(&initial_payload, post_peek_eof);
        let mut down = PumpBuffer::new();
        let (cli_r, cli_w) = client.split();
        let mut exit_verdict = FlowVerdict::Closed;
        let mut exit_reason = "正常关闭".to_string();
        let mut prefer_down = false;

        enum DirectPumpEvent {
            ClientReadable(io::Result<()>),
            ClientWritable(io::Result<()>),
            OutUpWritten(usize),
            OutUpShutdown,
            OutUpAuditPaused,
            OutUpRevoked,
            OutUpError,
            OutDownRead(io::Result<usize>),
        }

        loop {
            if up.state() == PumpState::Done && down.state() == PumpState::Done {
                break;
            }
            if *kill_rx.borrow() {
                outbound.cancel_immediately();
                exit_verdict = FlowVerdict::KilledByUser;
                exit_reason = "已被用户手动断开".into();
                break;
            }
            if !ensure_permitted_or_wait_pause(self, conn_gen, watch_rx).await
                || self.generation() != conn_gen
            {
                outbound.cancel_immediately();
                exit_verdict = FlowVerdict::RevokedByGate;
                exit_reason = "网关已撤权阻断".into();
                break;
            }

            if down.state() == PumpState::NeedHalfClose {
                match self.fenced_shutdown_write(conn_gen, &cli_w) {
                    FencedShutdownOutcome::Shutdown => {
                        down.on_half_closed();
                        continue;
                    }
                    FencedShutdownOutcome::AuditPaused => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    FencedShutdownOutcome::Revoked | FencedShutdownOutcome::Expired => {
                        outbound.cancel_immediately();
                        exit_verdict = FlowVerdict::RevokedByGate;
                        exit_reason = "网关已撤权阻断".into();
                        break;
                    }
                    FencedShutdownOutcome::IoError(_) => {
                        break;
                    }
                }
            }

            let want_cli_read = up.state() == PumpState::NeedRead;
            let want_cli_write = down.state() == PumpState::NeedWrite;
            let want_out_write = up.state() == PumpState::NeedWrite;
            let want_out_shutdown = up.state() == PumpState::NeedHalfClose;
            let want_out_read = down.state() == PumpState::NeedRead;
            let want_out_io = want_out_write || want_out_shutdown || want_out_read;
            prefer_down = !prefer_down;

            let ev = {
                let outbound_io = std::future::poll_fn(|cx| {
                    let poll_up = |ob: &mut crate::outbound::OutboundStream,
                                   cx: &mut std::task::Context<'_>|
                     -> std::task::Poll<DirectPumpEvent> {
                        if want_out_write {
                            match poll_fenced_outbound_write_once(
                                self,
                                conn_gen,
                                ob,
                                up.pending_write_slice(),
                                cx,
                            ) {
                                std::task::Poll::Pending => std::task::Poll::Pending,
                                std::task::Poll::Ready(FencedWriteOutcome::Written(n)) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpWritten(n))
                                }
                                std::task::Poll::Ready(FencedWriteOutcome::WouldBlock) => {
                                    std::task::Poll::Pending
                                }
                                std::task::Poll::Ready(FencedWriteOutcome::AuditPaused) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpAuditPaused)
                                }
                                std::task::Poll::Ready(
                                    FencedWriteOutcome::Revoked | FencedWriteOutcome::Expired,
                                ) => std::task::Poll::Ready(DirectPumpEvent::OutUpRevoked),
                                std::task::Poll::Ready(FencedWriteOutcome::IoError(_)) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpError)
                                }
                            }
                        } else if want_out_shutdown {
                            match poll_fenced_outbound_shutdown_once(self, conn_gen, ob, cx) {
                                std::task::Poll::Pending => std::task::Poll::Pending,
                                std::task::Poll::Ready(FencedShutdownOutcome::Shutdown) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpShutdown)
                                }
                                std::task::Poll::Ready(FencedShutdownOutcome::AuditPaused) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpAuditPaused)
                                }
                                std::task::Poll::Ready(
                                    FencedShutdownOutcome::Revoked | FencedShutdownOutcome::Expired,
                                ) => std::task::Poll::Ready(DirectPumpEvent::OutUpRevoked),
                                std::task::Poll::Ready(FencedShutdownOutcome::IoError(_)) => {
                                    std::task::Poll::Ready(DirectPumpEvent::OutUpError)
                                }
                            }
                        } else {
                            std::task::Poll::Pending
                        }
                    };

                    if prefer_down && want_out_read {
                        let mut rb = ReadBuf::new(down.read_slice_mut());
                        if let std::task::Poll::Ready(r) =
                            Pin::new(&mut outbound).poll_read(cx, &mut rb)
                        {
                            let n = rb.filled().len();
                            return std::task::Poll::Ready(DirectPumpEvent::OutDownRead(
                                r.map(|()| n),
                            ));
                        }
                    }

                    if let std::task::Poll::Ready(ev) = poll_up(&mut outbound, cx) {
                        return std::task::Poll::Ready(ev);
                    }

                    if !prefer_down && want_out_read {
                        let mut rb = ReadBuf::new(down.read_slice_mut());
                        if let std::task::Poll::Ready(r) =
                            Pin::new(&mut outbound).poll_read(cx, &mut rb)
                        {
                            let n = rb.filled().len();
                            return std::task::Poll::Ready(DirectPumpEvent::OutDownRead(
                                r.map(|()| n),
                            ));
                        }
                    }

                    std::task::Poll::Pending
                });

                let io_fut = async {
                    tokio::select! {
                        res = cli_r.readable(), if want_cli_read => {
                            DirectPumpEvent::ClientReadable(res)
                        }
                        res = cli_w.writable(), if want_cli_write => {
                            DirectPumpEvent::ClientWritable(res)
                        }
                        ev = outbound_io, if want_out_io => ev,
                    }
                };

                tokio::select! {
                    biased;
                    _ = kill_rx.changed() => {
                        if *kill_rx.borrow() {
                            outbound.cancel_immediately();
                            exit_verdict = FlowVerdict::KilledByUser;
                            exit_reason = "已被用户手动断开".into();
                            break;
                        }
                        continue;
                    }
                    changed = watch_rx.changed() => {
                        if changed.is_err() {
                            outbound.cancel_immediately();
                            exit_verdict = FlowVerdict::RevokedByGate;
                            exit_reason = "网关已关闭".into();
                            break;
                        }
                        let st = *watch_rx.borrow_and_update();
                        match st {
                            WatchState::Permitted { generation }
                            | WatchState::AuditPaused { generation, .. }
                                if generation == conn_gen => continue,
                            _ => {
                                outbound.cancel_immediately();
                                exit_verdict = FlowVerdict::RevokedByGate;
                                exit_reason = "网关已撤权阻断".into();
                                break;
                            }
                        }
                    }
                    ev = io_fut => ev,
                }
            };

            match ev {
                DirectPumpEvent::ClientReadable(Ok(())) => {
                    match cli_r.try_read(up.read_slice_mut()) {
                        Ok(0) => up.on_read_eof(),
                        Ok(n) => up.on_read_bytes(n),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => break,
                    }
                }
                DirectPumpEvent::ClientReadable(Err(_))
                | DirectPumpEvent::ClientWritable(Err(_)) => break,
                DirectPumpEvent::ClientWritable(Ok(())) => {
                    let (step, written) = try_flush_buffer_counted(
                        self,
                        conn_gen,
                        Direction::Download,
                        &cli_w,
                        &mut down,
                    );
                    if let Some(ref c) = counters {
                        c.add_down(written);
                    }
                    match step {
                        FlushStep::Continue | FlushStep::AuditPaused => {}
                        FlushStep::Revoked => {
                            outbound.cancel_immediately();
                            exit_verdict = FlowVerdict::RevokedByGate;
                            exit_reason = "网关已撤权阻断".into();
                            break;
                        }
                        FlushStep::StreamError(_) => break,
                    }
                }
                DirectPumpEvent::OutUpWritten(n) => {
                    up.on_written(n);
                    if let Some(ref c) = counters {
                        c.add_up(n as u64);
                    }
                }
                DirectPumpEvent::OutUpShutdown => {
                    up.on_half_closed();
                }
                DirectPumpEvent::OutUpAuditPaused => {
                    tokio::task::yield_now().await;
                }
                DirectPumpEvent::OutUpRevoked => {
                    outbound.cancel_immediately();
                    exit_verdict = FlowVerdict::RevokedByGate;
                    exit_reason = "网关已撤权阻断".into();
                    break;
                }
                DirectPumpEvent::OutUpError => {
                    exit_verdict = FlowVerdict::UpstreamError;
                    exit_reason = "隧道上行中断".into();
                    break;
                }
                DirectPumpEvent::OutDownRead(Ok(0)) => {
                    down.on_read_eof();
                }
                DirectPumpEvent::OutDownRead(Ok(n)) => {
                    down.on_read_bytes(n);
                    let (step, written) = try_flush_buffer_counted(
                        self,
                        conn_gen,
                        Direction::Download,
                        &cli_w,
                        &mut down,
                    );
                    if let Some(ref c) = counters {
                        c.add_down(written);
                    }
                    match step {
                        FlushStep::Continue | FlushStep::AuditPaused => {}
                        FlushStep::Revoked => {
                            outbound.cancel_immediately();
                            exit_verdict = FlowVerdict::RevokedByGate;
                            exit_reason = "网关已撤权阻断".into();
                            break;
                        }
                        FlushStep::StreamError(_) => break,
                    }
                }
                DirectPumpEvent::OutDownRead(Err(_)) => {
                    exit_verdict = FlowVerdict::UpstreamError;
                    exit_reason = "隧道下行中断".into();
                    break;
                }
            }
        }

        if let Some(guard) = flow_guard {
            guard.finish(exit_verdict, exit_reason);
        }
    }
}

async fn attribute_client_blocking(
    mon: &Arc<crate::intercept::TrafficMonitor>,
    client_port: u16,
    local_port: u16,
) -> Option<crate::intercept::ClientOwnerInfo> {
    let mon = Arc::clone(mon);
    tokio::task::spawn_blocking(move || mon.attribute_client(client_port, local_port))
        .await
        .ok()
        .flatten()
}

/// Resolves ONLY when `watch_rx` closes or leaves `conn_gen`'s permitted/audit-paused
/// states (`Blocked`, `Closed`, or a newer generation), allowing in-flight handshakes
/// and dials to survive transient same-generation `AuditPaused` windows cleanly.
async fn wait_for_revocation(conn_gen: u64, watch_rx: &mut watch::Receiver<WatchState>) {
    loop {
        let st = *watch_rx.borrow_and_update();
        match st {
            WatchState::Permitted { generation }
            | WatchState::AuditPaused { generation, .. }
                if generation == conn_gen => {}
            _ => return,
        }
        if watch_rx.changed().await.is_err() {
            return;
        }
    }
}

/// Execute a single non-blocking `AsyncWrite::poll_write` on `OutboundStream`
/// strictly inside `fence.read()` (zero writes after `Gate::block` or
/// `Gate::enter_audit_pause` returns!).
fn poll_fenced_outbound_write_once(
    gate: &Gate,
    conn_gen: u64,
    outbound: &mut crate::outbound::OutboundStream,
    slice: &[u8],
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<FencedWriteOutcome> {
    use tokio::io::AsyncWrite;

    let (fast_gen, fast_phase) = gate.fast_state();
    if fast_gen != conn_gen {
        return std::task::Poll::Ready(FencedWriteOutcome::Revoked);
    }
    match fast_phase {
        FencePhase::Blocked | FencePhase::Closed => {
            return std::task::Poll::Ready(FencedWriteOutcome::Revoked);
        }
        FencePhase::AuditPaused => {
            return std::task::Poll::Ready(FencedWriteOutcome::AuditPaused);
        }
        FencePhase::Permitted => {}
    }

    let Ok(guard) = gate.fence.read() else {
        return std::task::Poll::Ready(FencedWriteOutcome::Revoked);
    };
    if guard.generation != conn_gen {
        return std::task::Poll::Ready(FencedWriteOutcome::Revoked);
    }
    match guard.phase {
        FencePhase::Blocked | FencePhase::Closed => {
            return std::task::Poll::Ready(FencedWriteOutcome::Revoked);
        }
        FencePhase::AuditPaused => {
            return std::task::Poll::Ready(FencedWriteOutcome::AuditPaused);
        }
        FencePhase::Permitted => {}
    }
    if gate.clock.now_ns() >= guard.valid_until_ns {
        drop(guard);
        gate.expire_lease_if_due(conn_gen, REASON_LEASE_EXPIRED);
        return std::task::Poll::Ready(FencedWriteOutcome::Expired);
    }
    if slice.is_empty() {
        return std::task::Poll::Ready(FencedWriteOutcome::Written(0));
    }

    let poll_res = Pin::new(outbound).poll_write(cx, slice);
    let out = match poll_res {
        std::task::Poll::Pending => std::task::Poll::Pending,
        std::task::Poll::Ready(Ok(0)) => {
            std::task::Poll::Ready(FencedWriteOutcome::IoError(io::Error::new(
                io::ErrorKind::WriteZero,
                "fenced outbound poll_write returned 0 bytes",
            )))
        }
        std::task::Poll::Ready(Ok(n)) => {
            gate.upload_bytes.fetch_add(n as u64, Ordering::Relaxed);
            std::task::Poll::Ready(FencedWriteOutcome::Written(n))
        }
        std::task::Poll::Ready(Err(e)) => {
            std::task::Poll::Ready(FencedWriteOutcome::IoError(e))
        }
    };
    drop(guard);
    out
}

/// Execute a single non-blocking `AsyncWrite::poll_shutdown` on `OutboundStream`
/// strictly inside `fence.read()`.
fn poll_fenced_outbound_shutdown_once(
    gate: &Gate,
    conn_gen: u64,
    outbound: &mut crate::outbound::OutboundStream,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<FencedShutdownOutcome> {
    use tokio::io::AsyncWrite;

    let (fast_gen, fast_phase) = gate.fast_state();
    if fast_gen != conn_gen {
        return std::task::Poll::Ready(FencedShutdownOutcome::Revoked);
    }
    match fast_phase {
        FencePhase::Blocked | FencePhase::Closed => {
            return std::task::Poll::Ready(FencedShutdownOutcome::Revoked);
        }
        FencePhase::AuditPaused => {
            return std::task::Poll::Ready(FencedShutdownOutcome::AuditPaused);
        }
        FencePhase::Permitted => {}
    }

    let Ok(guard) = gate.fence.read() else {
        return std::task::Poll::Ready(FencedShutdownOutcome::Revoked);
    };
    if guard.generation != conn_gen {
        return std::task::Poll::Ready(FencedShutdownOutcome::Revoked);
    }
    match guard.phase {
        FencePhase::Blocked | FencePhase::Closed => {
            return std::task::Poll::Ready(FencedShutdownOutcome::Revoked);
        }
        FencePhase::AuditPaused => {
            return std::task::Poll::Ready(FencedShutdownOutcome::AuditPaused);
        }
        FencePhase::Permitted => {}
    }
    if gate.clock.now_ns() >= guard.valid_until_ns {
        drop(guard);
        gate.expire_lease_if_due(conn_gen, REASON_LEASE_EXPIRED);
        return std::task::Poll::Ready(FencedShutdownOutcome::Expired);
    }

    let poll_res = Pin::new(outbound).poll_shutdown(cx);
    let out = match poll_res {
        std::task::Poll::Pending => std::task::Poll::Pending,
        std::task::Poll::Ready(Ok(())) => {
            std::task::Poll::Ready(FencedShutdownOutcome::Shutdown)
        }
        std::task::Poll::Ready(Err(e)) => {
            std::task::Poll::Ready(FencedShutdownOutcome::IoError(e))
        }
    };
    drop(guard);
    out
}

struct ExternalStrictTarget {
    host: String,
    port: u16,
    proto_tag: &'static str,
    socks5_replay_greeting: bool,
}

struct ExternalStrictReject {
    proto_tag: &'static str,
    block_reason: Option<String>,
    send_http_403: bool,
    send_socks5_not_allowed: bool,
}

/// Fail-closed target parser for `ExternalPlain` mode when `TrafficPolicyMode != Observe`.
/// Incrementally reads HTTP `CONNECT` (up to 16 KiB) or SOCKS5 `0x00` `CMD=0x01`
/// bounded by `gate.handshake_timeout` and `watch_rx`. NEVER falls back to unchecked `"l4"`.
async fn inspect_external_strict_target(
    gate: &Gate,
    conn_gen: u64,
    client: &mut TcpStream,
    prebuf: &mut Vec<u8>,
    client_eof: &mut bool,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<ExternalStrictTarget, ExternalStrictReject> {
    use tokio::io::AsyncReadExt;

    let deadline = tokio::time::Instant::now() + gate.handshake_timeout;
    let deadline_ns = gate.clock.now_ns().saturating_add(
        gate.handshake_timeout
            .as_nanos()
            .min(u64::MAX as u128) as u64,
    );
    let mut chunk = [0u8; 2048];

    // Ensure at least 1 byte is available.
    if prebuf.is_empty() {
        if *client_eof {
            return Err(ExternalStrictReject {
                proto_tag: "external-strict",
                block_reason: Some("严格拦截模式拒绝空连接".into()),
                send_http_403: false,
                send_socks5_not_allowed: false,
            });
        }
        let read_res = tokio::select! {
            biased;
            () = wait_for_revocation(conn_gen, watch_rx) => {
                return Err(ExternalStrictReject {
                    proto_tag: "external-strict",
                    block_reason: None,
                    send_http_403: false,
                    send_socks5_not_allowed: false,
                });
            }
            r = tokio::time::timeout_at(deadline, client.read(&mut chunk)) => r,
        };
        match read_res {
            Ok(Ok(0)) => {
                *client_eof = true;
                return Err(ExternalStrictReject {
                    proto_tag: "external-strict",
                    block_reason: Some("严格拦截模式：客户端未发送目标即关闭".into()),
                    send_http_403: false,
                    send_socks5_not_allowed: false,
                });
            }
            Ok(Ok(n)) => prebuf.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => {
                return Err(ExternalStrictReject {
                    proto_tag: "external-strict",
                    block_reason: Some("严格拦截模式：读取代理目标超时或中断".into()),
                    send_http_403: false,
                    send_socks5_not_allowed: false,
                });
            }
        }
    }

    let first_byte = prebuf[0];

    // Branch 1: HTTP CONNECT (incremental up to MAX_CONNECT_HEADER_BYTES = 16 KiB).
    if first_byte.is_ascii_alphabetic() {
        loop {
            match parse_connect_request(prebuf.as_slice()) {
                Ok(ParseConnectOutcome::Complete(p)) => {
                    let host = match p.target.host {
                        TargetHost::Ipv4(ip) => ip.to_string(),
                        TargetHost::Ipv6(ip) => ip.to_string(),
                        TargetHost::Domain(d) => d,
                    };
                    return Ok(ExternalStrictTarget {
                        host,
                        port: p.target.port,
                        proto_tag: "connect",
                        socks5_replay_greeting: false,
                    });
                }
                Ok(ParseConnectOutcome::Partial) => {
                    if *client_eof || prebuf.len() >= MAX_CONNECT_HEADER_BYTES {
                        return Err(ExternalStrictReject {
                            proto_tag: "connect",
                            block_reason: Some("严格拦截模式：HTTP CONNECT 请求不完整或超过 16 KiB".into()),
                            send_http_403: true,
                            send_socks5_not_allowed: false,
                        });
                    }
                    let max_read = (MAX_CONNECT_HEADER_BYTES - prebuf.len()).min(chunk.len());
                    let read_res = tokio::select! {
                        biased;
                        () = wait_for_revocation(conn_gen, watch_rx) => {
                            return Err(ExternalStrictReject {
                                proto_tag: "connect",
                                block_reason: None,
                                send_http_403: false,
                                send_socks5_not_allowed: false,
                            });
                        }
                        r = tokio::time::timeout_at(deadline, client.read(&mut chunk[..max_read])) => r,
                    };
                    match read_res {
                        Ok(Ok(0)) => {
                            *client_eof = true;
                            return Err(ExternalStrictReject {
                                proto_tag: "connect",
                                block_reason: Some("严格拦截模式：HTTP CONNECT 头未完成即 EOF".into()),
                                send_http_403: true,
                                send_socks5_not_allowed: false,
                            });
                        }
                        Ok(Ok(n)) => prebuf.extend_from_slice(&chunk[..n]),
                        Ok(Err(_)) | Err(_) => {
                            return Err(ExternalStrictReject {
                                proto_tag: "connect",
                                block_reason: Some("严格拦截模式：HTTP CONNECT 目标读取超时".into()),
                                send_http_403: true,
                                send_socks5_not_allowed: false,
                            });
                        }
                    }
                }
                Err(_) => {
                    return Err(ExternalStrictReject {
                        proto_tag: "http",
                        block_reason: Some("严格拦截模式拒绝非 CONNECT 明文请求或畸形目标".into()),
                        send_http_403: true,
                        send_socks5_not_allowed: false,
                    });
                }
            }
        }
    }

    // Branch 2: SOCKS5 (`0x05`) -> negotiate client 0x00 greeting & inspect CMD=0x01 target.
    if first_byte == SOCKS5_VERSION {
        let mut s5_buf = std::mem::take(prebuf);
        async fn ensure_bytes(
            conn_gen: u64,
            deadline: tokio::time::Instant,
            buf: &mut Vec<u8>,
            need: usize,
            client: &mut TcpStream,
            watch_rx: &mut watch::Receiver<WatchState>,
        ) -> Result<(), bool> {
            use tokio::io::AsyncReadExt;
            let mut tmp = [0u8; 512];
            while buf.len() < need {
                let read_res = tokio::select! {
                    biased;
                    () = wait_for_revocation(conn_gen, watch_rx) => return Err(false),
                    r = tokio::time::timeout_at(deadline, client.read(&mut tmp)) => r,
                };
                match read_res {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(true),
                    Ok(Ok(n)) => {
                        if buf.len().saturating_add(n) > MAX_CONNECT_HEADER_BYTES {
                            return Err(true);
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                }
            }
            Ok(())
        }

        let map_s5_err = |log_block: bool, msg: &str| ExternalStrictReject {
            proto_tag: "socks5",
            block_reason: if log_block { Some(msg.to_string()) } else { None },
            send_http_403: false,
            send_socks5_not_allowed: log_block,
        };

        if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 2, client, watch_rx).await {
            return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 握手头读取失败"));
        }
        let nmethods = s5_buf[1] as usize;
        if nmethods == 0 {
            return Err(map_s5_err(true, "严格拦截模式：SOCKS5 无可用认证方法"));
        }
        if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 2 + nmethods, client, watch_rx).await {
            return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 认证方法列表不完整"));
        }
        let offers_none = s5_buf[2..2 + nmethods].contains(&SOCKS5_AUTH_NONE);
        s5_buf.drain(..2 + nmethods);
        if !offers_none {
            return Err(map_s5_err(true, "严格拦截模式：SOCKS5 客户端未支持 0x00 认证"));
        }
        if fenced_write_slice(
            gate,
            conn_gen,
            Direction::Download,
            client,
            &[SOCKS5_VERSION, SOCKS5_AUTH_NONE],
            deadline_ns,
            watch_rx,
        )
        .await
        .is_err()
        {
            return Err(map_s5_err(false, ""));
        }

        // Read SOCKS5 CONNECT header (`[VER, CMD, RSV, ATYP]`), keeping exact raw bytes to replay!
        if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 4, client, watch_rx).await {
            return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 目标请求头读取失败"));
        }
        if s5_buf[0] != SOCKS5_VERSION || s5_buf[1] != SOCKS5_CMD_CONNECT || s5_buf[2] != 0x00 {
            return Err(map_s5_err(true, "严格拦截模式仅允许 SOCKS5 CONNECT"));
        }
        let atyp = s5_buf[3];
        let (host, req_total_len) = match atyp {
            SOCKS5_ATYP_IPV4 => {
                if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 4 + 4 + 2, client, watch_rx).await {
                    return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 IPv4 目标不完整"));
                }
                let ip = Ipv4Addr::new(s5_buf[4], s5_buf[5], s5_buf[6], s5_buf[7]);
                (ip.to_string(), 10usize)
            }
            SOCKS5_ATYP_IPV6 => {
                if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 4 + 16 + 2, client, watch_rx).await {
                    return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 IPv6 目标不完整"));
                }
                let mut oct = [0u8; 16];
                oct.copy_from_slice(&s5_buf[4..20]);
                (Ipv6Addr::from(oct).to_string(), 22usize)
            }
            SOCKS5_ATYP_DOMAIN => {
                if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, 5, client, watch_rx).await {
                    return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 域名长度缺失"));
                }
                let dlen = s5_buf[4] as usize;
                if dlen == 0 {
                    return Err(map_s5_err(true, "严格拦截模式：SOCKS5 空域名目标"));
                }
                let total = 5 + dlen + 2;
                if let Err(lb) = ensure_bytes(conn_gen, deadline, &mut s5_buf, total, client, watch_rx).await {
                    return Err(map_s5_err(lb, "严格拦截模式：SOCKS5 域名目标不完整"));
                }
                let Ok(dom) = std::str::from_utf8(&s5_buf[5..5 + dlen]) else {
                    return Err(map_s5_err(true, "严格拦截模式：SOCKS5 非法 UTF-8 域名"));
                };
                (dom.to_string(), total)
            }
            _ => {
                return Err(map_s5_err(true, "严格拦截模式：不支持的 SOCKS5 地址类型"));
            }
        };
        let port = u16::from_be_bytes([s5_buf[req_total_len - 2], s5_buf[req_total_len - 1]]);
        // Preserve exact SOCKS5 CONNECT request bytes (+ any pipelined payload) in `prebuf`!
        *prebuf = s5_buf;
        return Ok(ExternalStrictTarget {
            host,
            port,
            proto_tag: "socks5",
            socks5_replay_greeting: true,
        });
    }

    // Unknown protocol byte: strictly fail closed with 0 upstream bytes!
    Err(ExternalStrictReject {
        proto_tag: "external-strict",
        block_reason: Some("严格拦截模式拒绝未知协议流量".into()),
        send_http_403: false,
        send_socks5_not_allowed: false,
    })
}

#[inline]
fn peek_http_connect_target(prebuf: &[u8]) -> Option<(String, u16)> {
    if !prebuf.starts_with(b"CONNECT ") {
        return None;
    }
    let line_end = prebuf.iter().position(|&b| b == b'\r' || b == b'\n')?;
    let line = std::str::from_utf8(&prebuf[..line_end]).ok()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    if method != "CONNECT" {
        return None;
    }
    let authority = parts.next()?;
    let (host, port_str) = if let Some(b) = authority.strip_prefix('[') {
        let (h, p) = b.split_once("]:")?;
        (h, p)
    } else {
        authority.rsplit_once(':')?
    };
    let port: u16 = port_str.parse().ok()?;
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_string(), port))
}

#[inline]
fn next_generation(current: u64) -> u64 {
    current
        .checked_add(1)
        .filter(|&g| g <= MAX_PACKED_GENERATION)
        .expect("gate generation counter overflowed 62-bit packed ceiling")
}

#[inline]
fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::ECONNABORTED | libc::EINTR)
    ) || matches!(
        err.kind(),
        io::ErrorKind::WouldBlock
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
    )
}

// ---------------------------------------------------------------------------
// 5. Waiting Queue (`wait_until_permitted`) & Dial Helpers
// ---------------------------------------------------------------------------

struct WaitOutcome {
    generation: u64,
    prebuf: Vec<u8>,
    client_eof: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitError {
    Closed,
    Timeout,
    ClientDisconnected,
}

/// Non-blocking check for client TCP RST / fatal error even when `prebuf` is
/// full (`>= MAX_PREBUF`) or client already sent half-close FIN (`client_eof`).
fn is_client_socket_dead(client: &TcpStream) -> bool {
    match client.take_error() {
        Ok(Some(_)) | Err(_) => return true,
        Ok(None) => {}
    }

    let fd = client.as_raw_fd();
    let mut pfd = libc::pollfd {
        fd,
        events: 0,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack-allocated `pollfd` for `fd` with timeout 0.
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
        return true;
    }

    #[cfg(target_os = "macos")]
    {
        // On macOS `<netinet/tcp.h>`, `TCP_CONNECTION_INFO` (0x106) starts with
        // `u_int8_t tcpi_state`, where `TCPS_CLOSED == 0`.
        const TCP_CONNECTION_INFO: libc::c_int = 0x106;
        const TCPS_CLOSED: u8 = 0;
        let mut info = [0u8; 256];
        let mut len = info.len() as libc::socklen_t;
        // SAFETY: Valid socket fd and writable stack buffer with exact `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_CONNECTION_INFO,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 && len >= 1 && info[0] == TCPS_CLOSED {
            return true;
        }
    }

    false
}

/// Wait until [`Gate`] transitions to `Permitted` within `recovery_wait_ns`
/// (`120s`), lazily pre-reading up to [`MAX_PREBUF`] (`16 KiB`) without parsing
/// and immediately reclaiming the pending slot on dead client / RST (including
/// after `MAX_PREBUF` is full or half-close EOF).
async fn wait_until_permitted(
    gate: &Gate,
    client: &mut TcpStream,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<WaitOutcome, WaitError> {
    let deadline_ns = gate.clock.now_ns().saturating_add(gate.recovery_wait_ns);
    let mut prebuf: Vec<u8> = Vec::new();
    let mut client_eof = false;
    let mut scratch = ZeroizingArray::<4096>::zeroed();
    const RST_POLL_INTERVAL_NS: MonotonicNs = 25 * NS_PER_MS;

    loop {
        if is_client_socket_dead(client) {
            return Err(WaitError::ClientDisconnected);
        }

        let now_ns = gate.clock.now_ns();
        if now_ns >= deadline_ns {
            return Err(WaitError::Timeout);
        }

        let watch_state = *watch_rx.borrow_and_update();
        match watch_state {
            WatchState::Closed => return Err(WaitError::Closed),
            WatchState::Permitted { generation } => {
                if gate.is_permitted_now() && gate.generation() == generation {
                    return Ok(WaitOutcome {
                        generation,
                        prebuf,
                        client_eof,
                    });
                }
                // `watch_rx` already marked `Permitted` as seen; do NOT park on
                // `watch_rx.changed()` for up to 120s! Expire if actually due,
                // otherwise yield so transient `AuditPaused` rollback or
                // concurrent renewal settles cleanly.
                if !gate.expire_lease_if_due(generation, REASON_LEASE_EXPIRED) {
                    tokio::task::yield_now().await;
                }
                continue;
            }
            WatchState::Blocked { .. } | WatchState::AuditPaused { .. } => {}
        }

        let rem_ns = deadline_ns - now_ns;
        let need_dead_poll = client_eof || prebuf.len() >= MAX_PREBUF;
        let sleep_ns = if need_dead_poll {
            rem_ns.min(RST_POLL_INTERVAL_NS)
        } else {
            rem_ns
        };
        let wall_before_ns = monotonic_now_ns();

        tokio::select! {
            biased;

            changed = watch_rx.changed() => {
                if changed.is_err() {
                    return Err(WaitError::Closed);
                }
            }

            res = client.readable(), if !client_eof && prebuf.len() < MAX_PREBUF => {
                match res {
                    Ok(()) => {
                        let remaining_cap = MAX_PREBUF - prebuf.len();
                        let to_read = remaining_cap.min(scratch.as_slice().len());
                        match client.try_read(&mut scratch.as_mut_slice()[..to_read]) {
                            Ok(0) => {
                                if prebuf.is_empty() {
                                    // Dead client closed without sending any request:
                                    // reclaim pending semaphore slot immediately!
                                    return Err(WaitError::ClientDisconnected);
                                }
                                // Client sent a bounded request and half-closed write side.
                                client_eof = true;
                            }
                            Ok(n) => {
                                prebuf.extend_from_slice(&scratch.as_slice()[..n]);
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => {
                                // Client RST / socket error: reclaim pending slot immediately!
                                return Err(WaitError::ClientDisconnected);
                            }
                        }
                    }
                    Err(_) => return Err(WaitError::ClientDisconnected),
                }
            }

            _ = tokio::time::sleep(Duration::from_nanos(sleep_ns)) => {
                if is_client_socket_dead(client) {
                    return Err(WaitError::ClientDisconnected);
                }
                let after_ns = gate.clock.now_ns();
                if after_ns >= deadline_ns {
                    return Err(WaitError::Timeout);
                }
                let wall_advanced = monotonic_now_ns() > wall_before_ns;
                if after_ns == now_ns && (!need_dead_poll || !wall_advanced) {
                    // Frozen VirtualClock (and either readable() handles RST or
                    // tokio time is paused): park on watch/client events instead of spinning.
                    tokio::select! {
                        biased;
                        changed = watch_rx.changed() => {
                            if changed.is_err() {
                                return Err(WaitError::Closed);
                            }
                        }
                        res = client.readable(), if !client_eof && prebuf.len() < MAX_PREBUF => {
                            if res.is_err() {
                                return Err(WaitError::ClientDisconnected);
                            }
                            let remaining_cap = MAX_PREBUF - prebuf.len();
                            let to_read = remaining_cap.min(scratch.as_slice().len());
                            match client.try_read(&mut scratch.as_mut_slice()[..to_read]) {
                                Ok(0) if prebuf.is_empty() => return Err(WaitError::ClientDisconnected),
                                Ok(0) => client_eof = true,
                                Ok(n) => prebuf.extend_from_slice(&scratch.as_slice()[..n]),
                                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(_) => return Err(WaitError::ClientDisconnected),
                            }
                        }
                    }
                }
            }
        }
    }
}

enum DialError {
    Revoked,
    ConnectFailed(String),
}

/// Dial the fixed loopback upstream while listening for revocation on `watch_rx`
/// and enforcing a sleep-advancing monotonic timeout via `gate.clock`.
async fn dial_loopback_fenced(
    gate: &Gate,
    conn_gen: u64,
    addr: SocketAddr,
    timeout: Duration,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<TcpStream, DialError> {
    debug_assert!(
        addr.ip().is_loopback(),
        "Gate may ONLY dial loopback upstream addresses"
    );
    let timeout_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
    let deadline_ns = gate.clock.now_ns().saturating_add(timeout_ns);
    let dial_fut = TcpStream::connect(addr);
    tokio::pin!(dial_fut);

    loop {
        let (fast_gen, fast_phase) = gate.fast_state();
        if fast_gen != conn_gen || matches!(fast_phase, FencePhase::Blocked | FencePhase::Closed) {
            return Err(DialError::Revoked);
        }
        let state = *watch_rx.borrow_and_update();
        match state {
            WatchState::Permitted { generation } | WatchState::AuditPaused { generation, .. }
                if generation == conn_gen => {}
            _ => return Err(DialError::Revoked),
        }

        let now_ns = gate.clock.now_ns();
        if now_ns >= deadline_ns {
            return Err(DialError::ConnectFailed("TimeoutError".to_string()));
        }
        let rem_ns = deadline_ns - now_ns;

        tokio::select! {
            biased;
            changed = watch_rx.changed() => {
                if changed.is_err() {
                    return Err(DialError::Revoked);
                }
            }
            res = &mut dial_fut => {
                return match res {
                    Ok(stream) => Ok(stream),
                    Err(e) => Err(DialError::ConnectFailed(format!("{}", e.kind()))),
                };
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock.now_ns();
                if after_ns >= deadline_ns {
                    return Err(DialError::ConnectFailed("TimeoutError".to_string()));
                }
                if after_ns == now_ns {
                    tokio::select! {
                        biased;
                        changed = watch_rx.changed() => {
                            if changed.is_err() {
                                return Err(DialError::Revoked);
                            }
                        }
                        res = &mut dial_fut => {
                            return match res {
                                Ok(stream) => Ok(stream),
                                Err(e) => Err(DialError::ConnectFailed(format!("{}", e.kind()))),
                            };
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 6. AuditPause Coordination & Cancellation-Safe Bidirectional Pump (§9.3)
// ---------------------------------------------------------------------------

/// Ensure `gate` is currently `Permitted` for `conn_gen`, parking cleanly if in
/// `AuditPaused` for the same `conn_gen` until resumed or deadline expires.
///
/// Returns `true` iff `Permitted` with `generation == conn_gen`, `false` if
/// revoked / closed / expired.
async fn ensure_permitted_or_wait_pause(
    gate: &Gate,
    conn_gen: u64,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> bool {
    loop {
        let state = *watch_rx.borrow_and_update();
        match state {
            WatchState::Closed | WatchState::Blocked { .. } => return false,
            WatchState::Permitted { generation } if generation != conn_gen => return false,
            WatchState::AuditPaused { generation, .. } if generation != conn_gen => return false,
            WatchState::Permitted { .. } => {
                // Re-check lock-free fast-path in case `block()` or
                // `enter_audit_pause()` flipped `packed_gate` nanoseconds before
                // publishing `watch_tx`.
                let (fast_gen, fast_phase) = gate.fast_state();
                if fast_gen != conn_gen
                    || matches!(fast_phase, FencePhase::Blocked | FencePhase::Closed)
                {
                    return false;
                }
                if fast_phase == FencePhase::AuditPaused {
                    // Brief yield while `enter_audit_pause` finishes `send_replace`.
                    tokio::task::yield_now().await;
                    continue;
                }
                return true;
            }
            WatchState::AuditPaused {
                pause_id,
                deadline_ns,
                ..
            } => {
                let now_ns = gate.clock.now_ns();
                if now_ns >= deadline_ns {
                    if gate.expire_audit_pause_if_due(conn_gen, pause_id, REASON_AUDIT_PAUSE_TIMEOUT)
                    {
                        return false;
                    }
                    // Either `resume_audit_pause` already succeeded or `pause_id`
                    // moved on: re-read `watch_rx` on the next loop iteration.
                    continue;
                }
                let rem_ns = deadline_ns - now_ns;
                tokio::select! {
                    biased;
                    changed = watch_rx.changed() => {
                        if changed.is_err() {
                            return false;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                        let after_ns = gate.clock.now_ns();
                        if after_ns >= deadline_ns {
                            if gate.expire_audit_pause_if_due(
                                conn_gen,
                                pause_id,
                                REASON_AUDIT_PAUSE_TIMEOUT,
                            ) {
                                return false;
                            }
                            continue;
                        }
                        if after_ns == now_ns {
                            // Frozen VirtualClock: park on watch_rx instead of busy-looping.
                            if watch_rx.changed().await.is_err() {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
}

enum FlushStep {
    Continue,
    AuditPaused,
    Revoked,
    StreamError(io::Error),
}

#[cfg(test)]
fn try_flush_buffer<W: FencedWriteTarget>(
    gate: &Gate,
    conn_gen: u64,
    direction: Direction,
    dst: &W,
    buf: &mut PumpBuffer,
) -> FlushStep {
    try_flush_buffer_counted(gate, conn_gen, direction, dst, buf).0
}

/// Drain as many buffered bytes as the kernel accepts right now via repeated
/// non-blocking [`Gate::fenced_try_write`] calls, returning `(step, bytes_written)`.
fn try_flush_buffer_counted<W: FencedWriteTarget>(
    gate: &Gate,
    conn_gen: u64,
    direction: Direction,
    dst: &W,
    buf: &mut PumpBuffer,
) -> (FlushStep, u64) {
    let mut written = 0u64;
    while buf.state() == PumpState::NeedWrite {
        match gate.fenced_try_write(conn_gen, direction, dst, buf.pending_write_slice()) {
            FencedWriteOutcome::Written(n) => {
                buf.on_written(n);
                written = written.saturating_add(n as u64);
            }
            FencedWriteOutcome::WouldBlock => {
                return (FlushStep::Continue, written);
            }
            FencedWriteOutcome::AuditPaused => {
                return (FlushStep::AuditPaused, written);
            }
            FencedWriteOutcome::Revoked | FencedWriteOutcome::Expired => {
                return (FlushStep::Revoked, written);
            }
            FencedWriteOutcome::IoError(e) => {
                return (FlushStep::StreamError(e), written);
            }
        }
    }
    (FlushStep::Continue, written)
}

enum PumpIoEvent {
    ClientReadable(io::Result<()>),
    UpstreamWritable(io::Result<()>),
    UpstreamReadable(io::Result<()>),
    ClientWritable(io::Result<()>),
}

/// Single-task cancellation-safe bidirectional forwarder.
///
/// Uses zero-allocation `TcpStream::split()`, explicit-offset [`PumpBuffer`]s,
/// and strictly cancellation-safe readiness futures (`readable`, `writable`,
/// `watch_rx.changed`). NEVER uses `write_all` or `copy_bidirectional`.
pub async fn run_bidirectional_pump(
    gate: &Gate,
    conn_gen: u64,
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    up: PumpBuffer,
    down: PumpBuffer,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> PumpExit {
    run_bidirectional_pump_counted(gate, conn_gen, client, upstream, up, down, watch_rx, None)
        .await
        .0
}

/// Single-task cancellation-safe bidirectional forwarder returning exact
/// per-connection `(PumpExit, up_bytes, down_bytes)` and optionally updating
/// live per-flow atomic counters on every kernel-accepted write.
#[allow(clippy::too_many_arguments)]
pub async fn run_bidirectional_pump_counted(
    gate: &Gate,
    conn_gen: u64,
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    mut up: PumpBuffer,
    mut down: PumpBuffer,
    watch_rx: &mut watch::Receiver<WatchState>,
    flow_counters: Option<&crate::intercept::FlowByteCounters>,
) -> (PumpExit, u64, u64) {
    let (cli_r, cli_w) = client.split();
    let (up_r, up_w) = upstream.split();
    let mut conn_up_bytes: u64 = 0;
    let mut conn_down_bytes: u64 = 0;

    loop {
        if up.state() == PumpState::Done && down.state() == PumpState::Done {
            return (PumpExit::CleanEof, conn_up_bytes, conn_down_bytes);
        }

        // 1. Enforce gate phase / pause before any socket readiness or I/O.
        if !ensure_permitted_or_wait_pause(gate, conn_gen, watch_rx).await {
            return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
        }

        // 2. Drive any pending synchronous fenced half-closes (`SHUT_WR`).
        if up.state() == PumpState::NeedHalfClose {
            match gate.fenced_shutdown_write(conn_gen, &up_w) {
                FencedShutdownOutcome::Shutdown => {
                    up.on_half_closed();
                    continue;
                }
                FencedShutdownOutcome::AuditPaused => {
                    tokio::task::yield_now().await;
                    continue;
                }
                FencedShutdownOutcome::Revoked | FencedShutdownOutcome::Expired => {
                    return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                }
                FencedShutdownOutcome::IoError(e) => {
                    return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                }
            }
        }
        if down.state() == PumpState::NeedHalfClose {
            match gate.fenced_shutdown_write(conn_gen, &cli_w) {
                FencedShutdownOutcome::Shutdown => {
                    down.on_half_closed();
                    continue;
                }
                FencedShutdownOutcome::AuditPaused => {
                    tokio::task::yield_now().await;
                    continue;
                }
                FencedShutdownOutcome::Revoked | FencedShutdownOutcome::Expired => {
                    return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                }
                FencedShutdownOutcome::IoError(e) => {
                    return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                }
            }
        }

        let io_fut = async {
            tokio::select! {
                res = cli_r.readable(), if up.state() == PumpState::NeedRead => {
                    PumpIoEvent::ClientReadable(res)
                }
                res = up_w.writable(), if up.state() == PumpState::NeedWrite => {
                    PumpIoEvent::UpstreamWritable(res)
                }
                res = up_r.readable(), if down.state() == PumpState::NeedRead => {
                    PumpIoEvent::UpstreamReadable(res)
                }
                res = cli_w.writable(), if down.state() == PumpState::NeedWrite => {
                    PumpIoEvent::ClientWritable(res)
                }
            }
        };

        // Outer `biased;` strictly prioritizes revocation / audit pause over I/O!
        let ev = tokio::select! {
            biased;
            changed = watch_rx.changed() => {
                if changed.is_err() {
                    return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                }
                continue;
            }
            ev = io_fut => ev,
        };

        match ev {
            PumpIoEvent::ClientReadable(Ok(())) => match cli_r.try_read(up.read_slice_mut()) {
                Ok(0) => up.on_read_eof(),
                Ok(n) => {
                    up.on_read_bytes(n);
                    let (step, w) = try_flush_buffer_counted(
                        gate,
                        conn_gen,
                        Direction::Upload,
                        &up_w,
                        &mut up,
                    );
                    conn_up_bytes = conn_up_bytes.saturating_add(w);
                    if let Some(c) = flow_counters {
                        c.add_up(w);
                    }
                    match step {
                        FlushStep::Continue | FlushStep::AuditPaused => {}
                        FlushStep::Revoked => {
                            return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                        }
                        FlushStep::StreamError(e) => {
                            return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes),
            },
            PumpIoEvent::UpstreamWritable(Ok(())) => {
                let (step, w) =
                    try_flush_buffer_counted(gate, conn_gen, Direction::Upload, &up_w, &mut up);
                conn_up_bytes = conn_up_bytes.saturating_add(w);
                if let Some(c) = flow_counters {
                    c.add_up(w);
                }
                match step {
                    FlushStep::Continue | FlushStep::AuditPaused => {}
                    FlushStep::Revoked => {
                        return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                    }
                    FlushStep::StreamError(e) => {
                        return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                    }
                }
            }
            PumpIoEvent::UpstreamReadable(Ok(())) => match up_r.try_read(down.read_slice_mut()) {
                Ok(0) => down.on_read_eof(),
                Ok(n) => {
                    down.on_read_bytes(n);
                    let (step, w) = try_flush_buffer_counted(
                        gate,
                        conn_gen,
                        Direction::Download,
                        &cli_w,
                        &mut down,
                    );
                    conn_down_bytes = conn_down_bytes.saturating_add(w);
                    if let Some(c) = flow_counters {
                        c.add_down(w);
                    }
                    match step {
                        FlushStep::Continue | FlushStep::AuditPaused => {}
                        FlushStep::Revoked => {
                            return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                        }
                        FlushStep::StreamError(e) => {
                            return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes),
            },
            PumpIoEvent::ClientWritable(Ok(())) => {
                let (step, w) =
                    try_flush_buffer_counted(gate, conn_gen, Direction::Download, &cli_w, &mut down);
                conn_down_bytes = conn_down_bytes.saturating_add(w);
                if let Some(c) = flow_counters {
                    c.add_down(w);
                }
                match step {
                    FlushStep::Continue | FlushStep::AuditPaused => {}
                    FlushStep::Revoked => {
                        return (PumpExit::Revoked, conn_up_bytes, conn_down_bytes);
                    }
                    FlushStep::StreamError(e) => {
                        return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
                    }
                }
            }
            PumpIoEvent::ClientReadable(Err(e))
            | PumpIoEvent::UpstreamWritable(Err(e))
            | PumpIoEvent::UpstreamReadable(Err(e))
            | PumpIoEvent::ClientWritable(Err(e)) => {
                return (PumpExit::StreamError(e), conn_up_bytes, conn_down_bytes);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 7. Fenced Layer-2 CONNECT / SOCKS5 -> RFC 1928/1929 SOCKS5 (`ManagedAuth`)
// ---------------------------------------------------------------------------

struct HandshakeResult {
    up_leftover: Vec<u8>,
    down_leftover: Vec<u8>,
    client_eof: bool,
    target_host: String,
    target_port: u16,
    proto_label: &'static str,
    rule_id: Option<String>,
}

#[derive(Debug)]
enum HandshakeError {
    Revoked,
    Timeout,
    Layer2(Layer2Error),
    Io,
}

/// Write an exact slice through [`Gate::fenced_try_write`] with explicit offset
/// tracking, `AuditPaused` suspension, revocation abort, and monotonic deadline.
async fn fenced_write_slice(
    gate: &Gate,
    conn_gen: u64,
    direction: Direction,
    dst: &TcpStream,
    data: &[u8],
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<(), HandshakeError> {
    let mut pos = 0usize;
    while pos < data.len() {
        if gate.clock.now_ns() >= deadline_ns {
            return Err(HandshakeError::Timeout);
        }
        if !ensure_permitted_or_wait_pause(gate, conn_gen, watch_rx).await {
            return Err(HandshakeError::Revoked);
        }
        let now_ns = gate.clock.now_ns();
        if now_ns >= deadline_ns {
            return Err(HandshakeError::Timeout);
        }

        match gate.fenced_try_write(conn_gen, direction, dst, &data[pos..]) {
            FencedWriteOutcome::Written(n) => {
                pos += n;
            }
            FencedWriteOutcome::AuditPaused => {
                tokio::task::yield_now().await;
            }
            FencedWriteOutcome::Revoked | FencedWriteOutcome::Expired => {
                return Err(HandshakeError::Revoked);
            }
            FencedWriteOutcome::IoError(_) => return Err(HandshakeError::Io),
            FencedWriteOutcome::WouldBlock => {
                let rem_ns = deadline_ns.saturating_sub(now_ns);
                tokio::select! {
                    biased;
                    changed = watch_rx.changed() => {
                        if changed.is_err() {
                            return Err(HandshakeError::Revoked);
                        }
                    }
                    res = dst.writable() => {
                        res.map_err(|_| HandshakeError::Io)?;
                    }
                    _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                        let after_ns = gate.clock.now_ns();
                        if after_ns >= deadline_ns {
                            return Err(HandshakeError::Timeout);
                        }
                        if after_ns == now_ns {
                            tokio::select! {
                                biased;
                                changed = watch_rx.changed() => {
                                    if changed.is_err() {
                                        return Err(HandshakeError::Revoked);
                                    }
                                }
                                res = dst.writable() => {
                                    res.map_err(|_| HandshakeError::Io)?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Read at least 1 byte (up to `buf.len()`) under the same `audit_pause`,
/// revocation watch, and monotonic deadline barrier.
async fn fenced_read_some(
    gate: &Gate,
    conn_gen: u64,
    src: &TcpStream,
    buf: &mut [u8],
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<usize, HandshakeError> {
    loop {
        if gate.clock.now_ns() >= deadline_ns {
            return Err(HandshakeError::Timeout);
        }
        if !ensure_permitted_or_wait_pause(gate, conn_gen, watch_rx).await {
            return Err(HandshakeError::Revoked);
        }
        let now_ns = gate.clock.now_ns();
        if now_ns >= deadline_ns {
            return Err(HandshakeError::Timeout);
        }
        let rem_ns = deadline_ns - now_ns;

        tokio::select! {
            biased;
            changed = watch_rx.changed() => {
                if changed.is_err() {
                    return Err(HandshakeError::Revoked);
                }
            }
            res = src.readable() => {
                res.map_err(|_| HandshakeError::Io)?;
                match src.try_read(buf) {
                    Ok(n) => return Ok(n),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(HandshakeError::Io),
                }
            }
            _ = tokio::time::sleep(Duration::from_nanos(rem_ns)) => {
                let after_ns = gate.clock.now_ns();
                if after_ns >= deadline_ns {
                    return Err(HandshakeError::Timeout);
                }
                if after_ns == now_ns {
                    tokio::select! {
                        biased;
                        changed = watch_rx.changed() => {
                            if changed.is_err() {
                                return Err(HandshakeError::Revoked);
                            }
                        }
                        res = src.readable() => {
                            res.map_err(|_| HandshakeError::Io)?;
                        }
                    }
                }
            }
        }
    }
}

/// Ensure `buf` contains at least `need` bytes by reading from `src` under the
/// fence.
#[allow(clippy::too_many_arguments)]
async fn fenced_read_at_least(
    gate: &Gate,
    conn_gen: u64,
    src: &TcpStream,
    buf: &mut Vec<u8>,
    need: usize,
    is_upstream: bool,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<(), HandshakeError> {
    let mut tmp = ZeroizingArray::<512>::zeroed();
    while buf.len() < need {
        let n = fenced_read_some(
            gate,
            conn_gen,
            src,
            tmp.as_mut_slice(),
            deadline_ns,
            watch_rx,
        )
        .await?;
        if n == 0 {
            return Err(HandshakeError::Layer2(if is_upstream {
                Layer2Error::UpstreamSocks5Protocol("unexpected EOF from upstream SOCKS5")
            } else {
                Layer2Error::UnexpectedEof
            }));
        }
        buf.extend_from_slice(&tmp.as_slice()[..n]);
    }
    Ok(())
}

#[allow(dead_code)]
fn zeroize_bytes(buf: &mut [u8]) {
    volatile_zeroize_bytes(buf);
}

/// Perform the upstream RFC 1928 / RFC 1929 authenticated SOCKS5 handshake
/// (`0x02` ONLY, `CMD=0x01`, `ATYP=0x03` for domains -> zero local DNS)
/// strictly through [`Gate::fenced_try_write`] and `audit_pause`.
///
/// Returns any leftover post-reply bytes read from `upstream`.
async fn fenced_upstream_socks5_connect(
    gate: &Gate,
    conn_gen: u64,
    upstream: &TcpStream,
    creds: &ProxyCredentials,
    target: &TargetAddr,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<Vec<u8>, HandshakeError> {
    let username = creds.username().as_bytes();
    let password = creds.password().expose_bytes();
    if username.is_empty()
        || username.len() > 255
        || password.is_empty()
        || password.len() > 255
    {
        return Err(HandshakeError::Layer2(Layer2Error::InvalidCredentials(
            "RFC 1929 username/password length out of 1..=255 range",
        )));
    }

    // 1. RFC 1928 greeting: offer ONLY 0x02 (Username/Password).
    fenced_write_slice(
        gate,
        conn_gen,
        Direction::Upload,
        upstream,
        &[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USERPASS],
        deadline_ns,
        watch_rx,
    )
    .await?;

    let mut up_buf = Vec::with_capacity(64);
    fenced_read_at_least(
        gate,
        conn_gen,
        upstream,
        &mut up_buf,
        2,
        true,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let ver = up_buf[0];
    let method = up_buf[1];
    up_buf.drain(..2);

    if ver != SOCKS5_VERSION {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamSocks5Protocol(
            "unexpected upstream SOCKS version in method reply",
        )));
    }
    if method == SOCKS5_AUTH_NONE {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamUnauthenticated));
    }
    if method == SOCKS5_AUTH_NO_ACCEPTABLE {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamNoAcceptableAuth));
    }
    if method != SOCKS5_AUTH_USERPASS {
        return Err(HandshakeError::Layer2(
            Layer2Error::UpstreamUnexpectedAuthMethod(method),
        ));
    }

    // 2. RFC 1929 subnegotiation inside a Drop-guarded volatile-zeroizing buffer
    //    so task cancellation/error/WouldBlock ALWAYS wipes the 256-bit password.
    {
        let mut auth_frame = ZeroizingBuf::with_capacity(3 + username.len() + password.len());
        auth_frame.push(SOCKS5_USERPASS_VERSION);
        auth_frame.push(username.len() as u8);
        auth_frame.extend_from_slice(username);
        auth_frame.push(password.len() as u8);
        auth_frame.extend_from_slice(password);

        fenced_write_slice(
            gate,
            conn_gen,
            Direction::Upload,
            upstream,
            auth_frame.as_slice(),
            deadline_ns,
            watch_rx,
        )
        .await?;
    }

    fenced_read_at_least(
        gate,
        conn_gen,
        upstream,
        &mut up_buf,
        2,
        true,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let auth_ver = up_buf[0];
    let auth_status = up_buf[1];
    up_buf.drain(..2);

    if auth_ver != SOCKS5_USERPASS_VERSION {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamSocks5Protocol(
            "unexpected RFC 1929 auth version",
        )));
    }
    if auth_status != SOCKS5_AUTH_STATUS_OK {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamAuthFailed(
            auth_status,
        )));
    }

    // 3. RFC 1928 CONNECT (`CMD=0x01`, `ATYP=0x03` for domains -> zero local DNS).
    let mut req_frame = Vec::with_capacity(7 + MAX_SOCKS5_DOMAIN_LEN);
    req_frame.extend_from_slice(&[SOCKS5_VERSION, SOCKS5_CMD_CONNECT, 0x00]);
    match &target.host {
        TargetHost::Domain(domain) => {
            if domain.is_empty() || domain.len() > MAX_SOCKS5_DOMAIN_LEN {
                return Err(HandshakeError::Layer2(Layer2Error::InvalidTarget(
                    "domain length out of SOCKS5 bounds",
                )));
            }
            req_frame.push(SOCKS5_ATYP_DOMAIN);
            req_frame.push(domain.len() as u8);
            req_frame.extend_from_slice(domain.as_bytes());
        }
        TargetHost::Ipv4(v4) => {
            req_frame.push(SOCKS5_ATYP_IPV4);
            req_frame.extend_from_slice(&v4.octets());
        }
        TargetHost::Ipv6(v6) => {
            req_frame.push(SOCKS5_ATYP_IPV6);
            req_frame.extend_from_slice(&v6.octets());
        }
    }
    req_frame.extend_from_slice(&target.port.to_be_bytes());

    fenced_write_slice(
        gate,
        conn_gen,
        Direction::Upload,
        upstream,
        &req_frame,
        deadline_ns,
        watch_rx,
    )
    .await?;

    // 4. Read RFC 1928 reply (`[VER, REP, RSV, ATYP, BND.ADDR, BND.PORT]`).
    fenced_read_at_least(
        gate,
        conn_gen,
        upstream,
        &mut up_buf,
        4,
        true,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let rep_ver = up_buf[0];
    let rep_code = up_buf[1];
    let rep_rsv = up_buf[2];
    let rep_atyp = up_buf[3];
    up_buf.drain(..4);

    if rep_ver != SOCKS5_VERSION || rep_rsv != 0x00 {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamSocks5Protocol(
            "invalid SOCKS5 CONNECT reply header",
        )));
    }
    let bnd_len = match rep_atyp {
        SOCKS5_ATYP_IPV4 => 4 + 2,
        SOCKS5_ATYP_IPV6 => 16 + 2,
        SOCKS5_ATYP_DOMAIN => {
            fenced_read_at_least(
                gate,
                conn_gen,
                upstream,
                &mut up_buf,
                1,
                true,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let domain_len = up_buf[0] as usize;
            up_buf.drain(..1);
            domain_len + 2
        }
        _other => {
            return Err(HandshakeError::Layer2(Layer2Error::UpstreamSocks5Protocol(
                "unsupported upstream SOCKS5 address type",
            )));
        }
    };
    fenced_read_at_least(
        gate,
        conn_gen,
        upstream,
        &mut up_buf,
        bnd_len,
        true,
        deadline_ns,
        watch_rx,
    )
    .await?;
    up_buf.drain(..bnd_len);

    if rep_code != SOCKS5_REP_SUCCEEDED {
        return Err(HandshakeError::Layer2(Layer2Error::UpstreamConnectRejected(
            rep_code,
        )));
    }

    Ok(up_buf)
}

/// Fenced client-side SOCKS5 `0x00` (no-auth) negotiation (`CMD=0x01 CONNECT` only).
async fn fenced_client_socks5_request(
    gate: &Gate,
    conn_gen: u64,
    client: &TcpStream,
    buf: &mut Vec<u8>,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) -> Result<TargetAddr, HandshakeError> {
    fenced_read_at_least(
        gate,
        conn_gen,
        client,
        buf,
        2,
        false,
        deadline_ns,
        watch_rx,
    )
    .await?;
    if buf[0] != SOCKS5_VERSION {
        return Err(HandshakeError::Layer2(Layer2Error::ClientSocks5Protocol(
            "expected SOCKS5 version byte",
        )));
    }
    let nmethods = buf[1] as usize;
    if nmethods == 0 {
        return Err(HandshakeError::Layer2(
            Layer2Error::ClientSocks5NoAcceptableAuth,
        ));
    }
    fenced_read_at_least(
        gate,
        conn_gen,
        client,
        buf,
        2 + nmethods,
        false,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let offers_none = buf[2..2 + nmethods].contains(&SOCKS5_AUTH_NONE);
    buf.drain(..2 + nmethods);

    if !offers_none {
        let _ = fenced_write_slice(
            gate,
            conn_gen,
            Direction::Download,
            client,
            &[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE],
            deadline_ns,
            watch_rx,
        )
        .await;
        return Err(HandshakeError::Layer2(
            Layer2Error::ClientSocks5NoAcceptableAuth,
        ));
    }

    fenced_write_slice(
        gate,
        conn_gen,
        Direction::Download,
        client,
        &[SOCKS5_VERSION, SOCKS5_AUTH_NONE],
        deadline_ns,
        watch_rx,
    )
    .await?;

    fenced_read_at_least(
        gate,
        conn_gen,
        client,
        buf,
        4,
        false,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let ver = buf[0];
    let cmd = buf[1];
    let rsv = buf[2];
    let atyp = buf[3];
    buf.drain(..4);

    if ver != SOCKS5_VERSION || rsv != 0x00 {
        return Err(HandshakeError::Layer2(Layer2Error::ClientSocks5Protocol(
            "malformed client SOCKS5 request header",
        )));
    }
    if cmd != SOCKS5_CMD_CONNECT {
        return Err(HandshakeError::Layer2(
            Layer2Error::UnsupportedSocks5Command(cmd),
        ));
    }

    let host = match atyp {
        SOCKS5_ATYP_IPV4 => {
            fenced_read_at_least(
                gate,
                conn_gen,
                client,
                buf,
                4,
                false,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            buf.drain(..4);
            TargetHost::Ipv4(ip)
        }
        SOCKS5_ATYP_IPV6 => {
            fenced_read_at_least(
                gate,
                conn_gen,
                client,
                buf,
                16,
                false,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[..16]);
            buf.drain(..16);
            TargetHost::Ipv6(Ipv6Addr::from(octets))
        }
        SOCKS5_ATYP_DOMAIN => {
            fenced_read_at_least(
                gate,
                conn_gen,
                client,
                buf,
                1,
                false,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let dlen = buf[0] as usize;
            buf.drain(..1);
            if dlen == 0 {
                return Err(HandshakeError::Layer2(Layer2Error::InvalidTarget(
                    "empty SOCKS5 domain target",
                )));
            }
            fenced_read_at_least(
                gate,
                conn_gen,
                client,
                buf,
                dlen,
                false,
                deadline_ns,
                watch_rx,
            )
            .await?;
            let domain = std::str::from_utf8(&buf[..dlen])
                .map_err(|_| {
                    HandshakeError::Layer2(Layer2Error::InvalidTarget(
                        "non-UTF8 SOCKS5 domain target",
                    ))
                })?
                .to_owned();
            buf.drain(..dlen);
            TargetHost::Domain(domain)
        }
        other => {
            return Err(HandshakeError::Layer2(
                Layer2Error::UnsupportedSocks5Atyp(other),
            ));
        }
    };

    fenced_read_at_least(
        gate,
        conn_gen,
        client,
        buf,
        2,
        false,
        deadline_ns,
        watch_rx,
    )
    .await?;
    let port = u16::from_be_bytes([buf[0], buf[1]]);
    buf.drain(..2);

    let target = TargetAddr { host, port };
    validate_target_addr(&target).map_err(HandshakeError::Layer2)?;
    Ok(target)
}

async fn write_fenced_http_error(
    gate: &Gate,
    conn_gen: u64,
    client: &TcpStream,
    err: &Layer2Error,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) {
    if let Some(resp) = err.http_client_response() {
        let _ = fenced_write_slice(
            gate,
            conn_gen,
            Direction::Download,
            client,
            resp,
            deadline_ns,
            watch_rx,
        )
        .await;
    }
}

async fn write_fenced_socks5_reply(
    gate: &Gate,
    conn_gen: u64,
    client: &TcpStream,
    rep_code: u8,
    deadline_ns: MonotonicNs,
    watch_rx: &mut watch::Receiver<WatchState>,
) {
    let frame = [
        SOCKS5_VERSION,
        rep_code,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let _ = fenced_write_slice(
        gate,
        conn_gen,
        Direction::Download,
        client,
        &frame,
        deadline_ns,
        watch_rx,
    )
    .await;
}

/// Run the minimal Layer-2 HTTP `CONNECT` / SOCKS5 `0x00` -> RFC 1928/1929
/// authenticated SOCKS5 (`0x02`) handshake strictly under the SAME
/// `audit_pause`, `conn_gen`, `CLOCK_MONOTONIC`, and `fenced_try_write` barrier,
/// enforcing optional `TrafficMonitor` domain/app rules BEFORE dialing upstream!
#[allow(clippy::too_many_arguments)]
async fn run_managed_layer2_handshake(
    gate: &Gate,
    conn_gen: u64,
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    client_buf_raw: Vec<u8>,
    mut client_eof: bool,
    creds: &ProxyCredentials,
    watch_rx: &mut watch::Receiver<WatchState>,
    traffic_monitor: Option<&Arc<crate::intercept::TrafficMonitor>>,
    owner: Option<&crate::intercept::ClientOwnerInfo>,
    managed_port: u16,
) -> Result<HandshakeResult, HandshakeError> {
    let deadline_ns = gate
        .clock
        .now_ns()
        .saturating_add(gate.handshake_timeout.as_nanos().min(u64::MAX as u128) as u64);

    // Hold raw client handshake bytes inside a pre-allocated volatile-zeroizing
    // buffer so HTTP CONNECT headers (including Proxy-Authorization) never
    // reallocate unzeroized copies and are wiped on every exit/cancel path.
    let mut client_buf =
        ZeroizingBuf::from_vec_min_capacity(client_buf_raw, MAX_CONNECT_HEADER_BYTES);
    let mut read_scratch = ZeroizingArray::<4096>::zeroed();
    if client_buf.is_empty() {
        if client_eof {
            return Err(HandshakeError::Layer2(Layer2Error::UnexpectedEof));
        }
        let n = fenced_read_some(
            gate,
            conn_gen,
            client,
            read_scratch.as_mut_slice(),
            deadline_ns,
            watch_rx,
        )
        .await?;
        if n == 0 {
            return Err(HandshakeError::Layer2(Layer2Error::UnexpectedEof));
        }
        client_buf.extend_from_slice(&read_scratch.as_slice()[..n]);
    }

    let first_byte = client_buf.as_slice()[0];

    // Branch A: Client SOCKS5 0x00 -> Upstream authenticated RFC 1929 SOCKS5 0x02.
    if first_byte == SOCKS5_VERSION {
        let target = match fenced_client_socks5_request(
            gate,
            conn_gen,
            client,
            client_buf.as_mut_vec_for_drain(),
            deadline_ns,
            watch_rx,
        )
        .await
        {
            Ok(t) => t,
            Err(HandshakeError::Layer2(l2)) => {
                if !matches!(l2, Layer2Error::ClientSocks5NoAcceptableAuth) {
                    write_fenced_socks5_reply(
                        gate,
                        conn_gen,
                        client,
                        l2.socks5_client_reply_code(),
                        deadline_ns,
                        watch_rx,
                    )
                    .await;
                }
                return Err(HandshakeError::Layer2(l2));
            }
            Err(e) => return Err(e),
        };

        let target_host = match &target.host {
            TargetHost::Ipv4(ip) => ip.to_string(),
            TargetHost::Ipv6(ip) => ip.to_string(),
            TargetHost::Domain(d) => d.clone(),
        };
        let mut matched_rule_id = None;
        if let Some(mon) = traffic_monitor {
            match mon.evaluate_request(owner, &target_host, target.port) {
                crate::intercept::InterceptDecision::Allow { rule_id } => {
                    matched_rule_id = rule_id;
                }
                crate::intercept::InterceptDecision::Deny {
                    verdict,
                    reason,
                    rule_id,
                } => {
                    mon.record_blocked(
                        owner,
                        &target_host,
                        target.port,
                        None,
                        "socks5",
                        format!("managed:{managed_port}"),
                        verdict,
                        reason,
                        rule_id,
                    );
                    write_fenced_socks5_reply(
                        gate,
                        conn_gen,
                        client,
                        crate::layer2::SOCKS5_REP_NOT_ALLOWED,
                        deadline_ns,
                        watch_rx,
                    )
                    .await;
                    return Err(HandshakeError::Layer2(Layer2Error::ForbiddenTarget(
                        "traffic policy blocked",
                    )));
                }
            }
        }

        let down_leftover = match fenced_upstream_socks5_connect(
            gate,
            conn_gen,
            upstream,
            creds,
            &target,
            deadline_ns,
            watch_rx,
        )
        .await
        {
            Ok(leftover) => leftover,
            Err(HandshakeError::Layer2(l2)) => {
                write_fenced_socks5_reply(
                    gate,
                    conn_gen,
                    client,
                    SOCKS5_REP_GENERAL_FAILURE,
                    deadline_ns,
                    watch_rx,
                )
                .await;
                return Err(HandshakeError::Layer2(l2));
            }
            Err(e) => return Err(e),
        };

        let ok_reply = [
            SOCKS5_VERSION,
            SOCKS5_REP_SUCCEEDED,
            0x00,
            SOCKS5_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        fenced_write_slice(
            gate,
            conn_gen,
            Direction::Download,
            client,
            &ok_reply,
            deadline_ns,
            watch_rx,
        )
        .await?;

        return Ok(HandshakeResult {
            up_leftover: client_buf.as_slice().to_vec(),
            down_leftover,
            client_eof,
            target_host,
            target_port: target.port,
            proto_label: "socks5",
            rule_id: matched_rule_id,
        });
    }

    // Branch B: Client HTTP CONNECT (`layer2::parse_connect_request`) -> Upstream RFC 1929 SOCKS5.
    if first_byte.is_ascii_alphabetic() {
        let parsed = loop {
            match parse_connect_request(client_buf.as_slice()) {
                Ok(ParseConnectOutcome::Complete(p)) => break p,
                Ok(ParseConnectOutcome::Partial) => {
                    if client_eof {
                        let err = Layer2Error::UnexpectedEof;
                        write_fenced_http_error(gate, conn_gen, client, &err, deadline_ns, watch_rx)
                            .await;
                        return Err(HandshakeError::Layer2(err));
                    }
                    if client_buf.len() >= MAX_CONNECT_HEADER_BYTES {
                        let err = Layer2Error::HeaderTooLarge {
                            limit: MAX_CONNECT_HEADER_BYTES,
                        };
                        write_fenced_http_error(gate, conn_gen, client, &err, deadline_ns, watch_rx)
                            .await;
                        return Err(HandshakeError::Layer2(err));
                    }
                    let max_read = (MAX_CONNECT_HEADER_BYTES - client_buf.len())
                        .min(read_scratch.as_slice().len());
                    let n = fenced_read_some(
                        gate,
                        conn_gen,
                        client,
                        &mut read_scratch.as_mut_slice()[..max_read],
                        deadline_ns,
                        watch_rx,
                    )
                    .await?;
                    if n == 0 {
                        client_eof = true;
                    } else {
                        client_buf.extend_from_slice(&read_scratch.as_slice()[..n]);
                    }
                }
                Err(l2) => {
                    write_fenced_http_error(gate, conn_gen, client, &l2, deadline_ns, watch_rx)
                        .await;
                    return Err(HandshakeError::Layer2(l2));
                }
            }
        };

        let up_leftover = client_buf.as_slice()[parsed.header_len..].to_vec();
        // Immediately wipe raw CONNECT request header bytes (may include Proxy-Authorization).
        drop(client_buf);
        drop(read_scratch);

        let target_host = match &parsed.target.host {
            TargetHost::Ipv4(ip) => ip.to_string(),
            TargetHost::Ipv6(ip) => ip.to_string(),
            TargetHost::Domain(d) => d.clone(),
        };
        let mut matched_rule_id = None;
        if let Some(mon) = traffic_monitor {
            match mon.evaluate_request(owner, &target_host, parsed.target.port) {
                crate::intercept::InterceptDecision::Allow { rule_id } => {
                    matched_rule_id = rule_id;
                }
                crate::intercept::InterceptDecision::Deny {
                    verdict,
                    reason,
                    rule_id,
                } => {
                    mon.record_blocked(
                        owner,
                        &target_host,
                        parsed.target.port,
                        None,
                        "connect",
                        format!("managed:{managed_port}"),
                        verdict,
                        reason,
                        rule_id,
                    );
                    let err = Layer2Error::ForbiddenTarget("traffic policy blocked");
                    write_fenced_http_error(gate, conn_gen, client, &err, deadline_ns, watch_rx)
                        .await;
                    return Err(HandshakeError::Layer2(err));
                }
            }
        }

        let down_leftover = match fenced_upstream_socks5_connect(
            gate,
            conn_gen,
            upstream,
            creds,
            &parsed.target,
            deadline_ns,
            watch_rx,
        )
        .await
        {
            Ok(leftover) => leftover,
            Err(HandshakeError::Layer2(l2)) => {
                // NEVER relays 407 or Proxy-Authenticate (maps to 502 Bad Gateway).
                write_fenced_http_error(gate, conn_gen, client, &l2, deadline_ns, watch_rx).await;
                return Err(HandshakeError::Layer2(l2));
            }
            Err(HandshakeError::Timeout) => {
                let err = Layer2Error::UpstreamHandshakeTimeout;
                let err_deadline_ns = gate.clock.now_ns().saturating_add(NS_PER_SEC);
                write_fenced_http_error(gate, conn_gen, client, &err, err_deadline_ns, watch_rx)
                    .await;
                return Err(HandshakeError::Timeout);
            }
            Err(e) => return Err(e),
        };

        fenced_write_slice(
            gate,
            conn_gen,
            Direction::Download,
            client,
            HTTP_200_ESTABLISHED,
            deadline_ns,
            watch_rx,
        )
        .await?;

        return Ok(HandshakeResult {
            up_leftover,
            down_leftover,
            client_eof,
            target_host,
            target_port: parsed.target.port,
            proto_label: "connect",
            rule_id: matched_rule_id,
        });
    }

    // Unknown leading byte: fail closed with ZERO bytes sent to client or upstream!
    Err(HandshakeError::Layer2(Layer2Error::UnknownProtocolByte(
        first_byte,
    )))
}

// ---------------------------------------------------------------------------
// 8. Comprehensive Unit & Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::VirtualClock;
    use crate::ipc::SessionSecret;
    use crate::types::{EXTERNAL_UPSTREAM_PORT, NS_PER_MS, NS_PER_SEC};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Mock write target for deterministic fence linearizability & partial-write tests.
    struct MockWriteTarget {
        max_per_write: usize,
        fail_would_block: AtomicBool,
        writes_observed: AtomicUsize,
        bytes_written: AtomicUsize,
        shutdown_called: AtomicBool,
        /// Flag set by a test thread IMMEDIATELY after `block()` or `enter_audit_pause()` returns.
        after_fence_flag: Option<Arc<AtomicBool>>,
        /// Incremented if ANY write is ever executed after `after_fence_flag` became `true`!
        writes_after_fence: AtomicUsize,
    }

    impl MockWriteTarget {
        fn new(max_per_write: usize) -> Self {
            Self {
                max_per_write,
                fail_would_block: AtomicBool::new(false),
                writes_observed: AtomicUsize::new(0),
                bytes_written: AtomicUsize::new(0),
                shutdown_called: AtomicBool::new(false),
                after_fence_flag: None,
                writes_after_fence: AtomicUsize::new(0),
            }
        }

        fn with_fence_flag(mut self, flag: Arc<AtomicBool>) -> Self {
            self.after_fence_flag = Some(flag);
            self
        }
    }

    impl FencedWriteTarget for MockWriteTarget {
        fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
            if let Some(flag) = &self.after_fence_flag {
                if flag.load(Ordering::Acquire) {
                    self.writes_after_fence.fetch_add(1, Ordering::SeqCst);
                }
            }
            if self.fail_would_block.load(Ordering::Acquire) {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            }
            let n = buf.len().min(self.max_per_write);
            self.writes_observed.fetch_add(1, Ordering::Relaxed);
            self.bytes_written.fetch_add(n, Ordering::Relaxed);
            Ok(n)
        }

        fn shutdown_write_nonblocking(&self) -> io::Result<()> {
            if let Some(flag) = &self.after_fence_flag {
                if flag.load(Ordering::Acquire) {
                    self.writes_after_fence.fetch_add(1, Ordering::SeqCst);
                }
            }
            self.shutdown_called.store(true, Ordering::Release);
            Ok(())
        }
    }

    fn make_virtual_gate(port: u16) -> (Arc<VirtualClock>, Arc<Gate>) {
        let clock = Arc::new(VirtualClock::from_secs(1_000));
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port })
                .with_clock(clock.clone()),
        );
        (clock, gate)
    }

    // --- Fence Bit Packing & State Machine Tests ---

    #[test]
    fn packed_gate_round_trips_all_phases_and_generations() {
        let gens = [0u64, 1, 42, 1_000_000, MAX_PACKED_GENERATION];
        let phases = [
            FencePhase::Blocked,
            FencePhase::AuditPaused,
            FencePhase::Permitted,
            FencePhase::Closed,
        ];
        for g in gens {
            for p in phases {
                let packed = pack_gate(g, p);
                assert_eq!(unpack_gate(packed), (g, p));
            }
        }
    }

    #[test]
    fn fenced_write_and_shutdown_enforce_phase_gen_and_strict_clock_expiry() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let dst = MockWriteTarget::new(1024);

        // Starts blocked at generation 0.
        assert_eq!(gate.fast_state(), (0, FencePhase::Blocked));
        assert!(matches!(
            gate.fenced_try_write(0, Direction::Upload, &dst, b"hello"),
            FencedWriteOutcome::Revoked
        ));
        assert!(matches!(
            gate.fenced_shutdown_write(0, &dst),
            FencedShutdownOutcome::Revoked
        ));
        assert_eq!(dst.writes_observed.load(Ordering::Relaxed), 0);

        // Permit until t = 1005.0s.
        let deadline = 1_005 * NS_PER_SEC;
        assert!(gate.permit(deadline, "all checks ok"));
        assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

        // Stale/wrong generation is rejected.
        assert!(matches!(
            gate.fenced_try_write(1, Direction::Upload, &dst, b"hello"),
            FencedWriteOutcome::Revoked
        ));

        // Valid write succeeds and updates exact direction counter.
        match gate.fenced_try_write(0, Direction::Upload, &dst, b"hello") {
            FencedWriteOutcome::Written(5) => {}
            other => panic!("expected Written(5), got {other:?}"),
        }
        assert_eq!(gate.upload_bytes(), 5);
        assert_eq!(gate.download_bytes(), 0);

        match gate.fenced_try_write(0, Direction::Download, &dst, b"world!!") {
            FencedWriteOutcome::Written(7) => {}
            other => panic!("expected Written(7), got {other:?}"),
        }
        assert_eq!(gate.upload_bytes(), 5);
        assert_eq!(gate.download_bytes(), 7);

        // 1ns before expiry is still valid (`now < valid_until_ns`).
        clock.set_ns(deadline - 1);
        assert!(matches!(
            gate.fenced_try_write(0, Direction::Upload, &dst, b"x"),
            FencedWriteOutcome::Written(1)
        ));

        // Exact boundary (`now == valid_until_ns`) fails closed (simulating macOS sleep wake)
        // with ZERO bytes written, and revokes generation 0 -> 1 immediately!
        clock.set_ns(deadline);
        let writes_before = dst.writes_observed.load(Ordering::Relaxed);
        assert!(matches!(
            gate.fenced_try_write(0, Direction::Upload, &dst, b"must-not-write"),
            FencedWriteOutcome::Expired
        ));
        assert_eq!(dst.writes_observed.load(Ordering::Relaxed), writes_before);
        assert_eq!(gate.fast_state(), (1, FencePhase::Blocked));
    }

    #[test]
    fn linearizability_zero_writes_after_block_or_audit_pause_returns() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let deadline = clock.now_ns() + 60 * NS_PER_SEC;
        assert!(gate.permit(deadline, "permitted"));

        // Test 1: Zero user-space writes after `block()` returns across 8 contending reader threads.
        let blocked_returned = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let dst = Arc::new(MockWriteTarget::new(64).with_fence_flag(Arc::clone(&blocked_returned)));
        let start_barrier = Arc::new(Barrier::new(9));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let g = Arc::clone(&gate);
            let d = Arc::clone(&dst);
            let s = Arc::clone(&stop);
            let b = Arc::clone(&start_barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                while !s.load(Ordering::Relaxed) {
                    let _ = g.fenced_try_write(0, Direction::Upload, d.as_ref(), b"payload");
                }
            }));
        }

        start_barrier.wait();
        std::thread::sleep(Duration::from_millis(2));
        let new_gen = gate.block("hard revoke");
        // Immediately after `block()` returns, flip the observation flag:
        // ANY write executing after this point violates linearizability!
        blocked_returned.store(true, Ordering::Release);
        assert_eq!(new_gen, 1);

        std::thread::sleep(Duration::from_millis(5));
        stop.store(true, Ordering::Release);
        for h in handles {
            h.join().expect("reader thread panicked");
        }
        assert_eq!(
            dst.writes_after_fence.load(Ordering::SeqCst),
            0,
            "ZERO user-space writes may execute after block() returns!"
        );

        // Test 2: Zero user-space writes after `enter_audit_pause()` returns.
        assert!(gate.permit(deadline, "re-permitted"));
        let pause_returned = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::new(AtomicBool::new(false));
        let dst2 = Arc::new(MockWriteTarget::new(64).with_fence_flag(Arc::clone(&pause_returned)));
        let b2 = Arc::new(Barrier::new(9));

        let mut handles2 = Vec::new();
        for _ in 0..8 {
            let g = Arc::clone(&gate);
            let d = Arc::clone(&dst2);
            let s = Arc::clone(&stop2);
            let b = Arc::clone(&b2);
            handles2.push(std::thread::spawn(move || {
                b.wait();
                while !s.load(Ordering::Relaxed) {
                    let _ = g.fenced_try_write(1, Direction::Download, d.as_ref(), b"chunk");
                }
            }));
        }

        b2.wait();
        std::thread::sleep(Duration::from_millis(2));
        let pause_id = gate.enter_audit_pause(clock.now_ns() + 200 * NS_PER_MS, "ps recheck");
        pause_returned.store(true, Ordering::Release);
        assert!(pause_id.is_some());
        assert_eq!(gate.generation(), 1, "audit pause must NOT bump generation");

        std::thread::sleep(Duration::from_millis(5));
        stop2.store(true, Ordering::Release);
        for h in handles2 {
            h.join().expect("reader thread panicked");
        }
        assert_eq!(
            dst2.writes_after_fence.load(Ordering::SeqCst),
            0,
            "ZERO user-space writes may execute after enter_audit_pause() returns!"
        );
    }

    #[test]
    fn block_if_generation_and_renew_lease_watch_semantics() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let mut rx = gate.subscribe();
        assert_eq!(*rx.borrow_and_update(), WatchState::Blocked { generation: 0 });

        assert!(gate.permit(clock.now_ns() + 5 * NS_PER_SEC, "ready"));
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), WatchState::Permitted { generation: 0 });

        // Routine lease renewals MUST NOT broadcast on watch_tx (zero connection wakeups!).
        assert!(gate.renew_lease(clock.now_ns() + 9 * NS_PER_SEC));
        assert!(!rx.has_changed().unwrap());
        assert!(gate.permit(clock.now_ns() + 12 * NS_PER_SEC, "renewed"));
        assert!(!rx.has_changed().unwrap());

        // Stale generation block_if_generation is ignored.
        assert!(!gate.block_if_generation(99, "stale"));
        assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

        // Matching generation revokes 0 -> 1 and publishes on watch_tx.
        assert!(gate.block_if_generation(0, "upstream connect failed"));
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), WatchState::Blocked { generation: 1 });

        // Duplicate call for old generation 0 does NOT double-increment to 2!
        assert!(!gate.block_if_generation(0, "duplicate upstream failure"));
        assert_eq!(gate.generation(), 1);
    }

    #[test]
    fn audit_pause_resume_and_deadline_expiry_semantics() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let lease_dl = clock.now_ns() + 5 * NS_PER_SEC;

        // Cannot enter audit pause when Blocked.
        assert!(gate
            .enter_audit_pause(clock.now_ns() + 200 * NS_PER_MS, "blocked")
            .is_none());

        assert!(gate.permit(lease_dl, "ready"));
        let pause_dl = clock.now_ns() + 200 * NS_PER_MS;
        let pause_id = gate
            .enter_audit_pause(pause_dl, "ps recheck")
            .expect("should enter audit pause");
        assert!(pause_id >= 1);
        assert_eq!(gate.fast_state(), (0, FencePhase::AuditPaused));

        // Re-entering audit pause while already paused fails (no chaining!).
        assert!(gate
            .enter_audit_pause(clock.now_ns() + 400 * NS_PER_MS, "chain attempt")
            .is_none());

        // Resuming strictly before deadline preserves generation 0.
        clock.set_ns(pause_dl - 1);
        assert!(gate.resume_audit_pause(None));
        assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

        // Enter second pause and let clock hit exact deadline -> resume fails closed!
        let pause_dl2 = clock.now_ns() + 200 * NS_PER_MS;
        let pause_id2 = gate
            .enter_audit_pause(pause_dl2, "ps recheck 2")
            .expect("second pause");
        assert_ne!(pause_id2, pause_id);
        clock.set_ns(pause_dl2);
        assert!(!gate.resume_audit_pause(None));
        assert_eq!(gate.fast_state(), (1, FencePhase::Blocked));
    }

    // --- PumpBuffer State Transition Tests ---

    #[test]
    fn pump_buffer_explicit_offset_and_half_close_transitions() {
        let mut pb = PumpBuffer::new();
        assert_eq!(pb.state(), PumpState::NeedRead);
        assert_eq!(pb.pos(), 0);
        assert_eq!(pb.len(), 0);

        // Read 10 bytes -> NeedWrite
        pb.read_slice_mut()[..10].copy_from_slice(b"0123456789");
        pb.on_read_bytes(10);
        assert_eq!(pb.state(), PumpState::NeedWrite);
        assert_eq!(pb.pending_write_slice(), b"0123456789");

        // Partial write of 4 bytes -> stays NeedWrite with exact remaining slice!
        pb.on_written(4);
        assert_eq!(pb.state(), PumpState::NeedWrite);
        assert_eq!(pb.pos(), 4);
        assert_eq!(pb.len(), 10);
        assert_eq!(pb.buffered_remaining(), 6);
        assert_eq!(pb.pending_write_slice(), b"456789");

        // Partial write of 6 bytes -> resets cleanly to NeedRead.
        pb.on_written(6);
        assert_eq!(pb.state(), PumpState::NeedRead);
        assert_eq!(pb.pos(), 0);
        assert_eq!(pb.len(), 0);

        // Clean EOF -> NeedHalfClose -> Done.
        pb.on_read_eof();
        assert_eq!(pb.state(), PumpState::NeedHalfClose);
        pb.on_half_closed();
        assert_eq!(pb.state(), PumpState::Done);
    }

    #[test]
    fn pump_buffer_prebuf_with_half_close_drains_before_shutdown() {
        let mut pb = PumpBuffer::with_prebuf(b"GET / HTTP/1.0\r\n\r\n", true);
        assert_eq!(pb.state(), PumpState::NeedWrite);
        assert!(pb.read_eof());

        pb.on_written(6);
        assert_eq!(pb.state(), PumpState::NeedWrite);
        assert_eq!(pb.pending_write_slice(), b"HTTP/1.0\r\n\r\n");

        pb.on_written(12);
        // Because `read_eof == true`, draining transitions straight to NeedHalfClose!
        assert_eq!(pb.state(), PumpState::NeedHalfClose);
        pb.on_half_closed();
        assert_eq!(pb.state(), PumpState::Done);
    }

    // --- Watchdog Task Tests ---

    #[tokio::test]
    async fn deadline_watchdog_fires_on_virtual_clock_expiry_and_exits_on_close() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let mut rx = gate.subscribe();
        let watchdog = gate.spawn_deadline_watchdog();

        // While Blocked, watchdog sleeps passively (zero polling).
        tokio::task::yield_now().await;
        assert_eq!(gate.phase(), FencePhase::Blocked);

        // Permit until +2s.
        let dl = clock.now_ns() + 2 * NS_PER_SEC;
        assert!(gate.permit(dl, "ready"));
        assert_eq!(*rx.borrow_and_update(), WatchState::Permitted { generation: 0 });

        // Advance virtual clock past deadline (simulating macOS sleep!) and wake watchdog.
        clock.set_ns(dl);
        gate.wake_watchdog();

        tokio::time::timeout(Duration::from_secs(1), rx.changed())
            .await
            .expect("watchdog should fire promptly")
            .unwrap();
        assert_eq!(*rx.borrow_and_update(), WatchState::Blocked { generation: 1 });

        // Close terminates the watchdog cleanly.
        gate.close("shutdown");
        tokio::time::timeout(Duration::from_secs(1), watchdog)
            .await
            .expect("watchdog task should exit on close")
            .unwrap();
    }

    // --- RouteAdmissionCoalescer Tests ---

    #[tokio::test]
    async fn coalescer_merges_waiting_batch_with_zero_timed_cache_and_cancel_isolation() {
        let calls = Arc::new(AtomicUsize::new(0));
        let probe_started = Arc::new(Notify::new());
        let allow_finish = Arc::new(Notify::new());

        let probe = {
            let calls = Arc::clone(&calls);
            let probe_started = Arc::clone(&probe_started);
            let allow_finish = Arc::clone(&allow_finish);
            Arc::new(FnRouteProbe(move || {
                let calls = Arc::clone(&calls);
                let probe_started = Arc::clone(&probe_started);
                let allow_finish = Arc::clone(&allow_finish);
                async move {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    probe_started.notify_one();
                    allow_finish.notified().await;
                    AdmissionVerdict::Admitted {
                        route_key: format!("route-v{n}"),
                    }
                }
            }))
        };

        let coalescer = Arc::new(RouteAdmissionCoalescer::with_timeout(
            probe,
            Duration::from_secs(5),
        ));

        // Start Probe 1 (holding serial_lock) so we can deterministically queue
        // 50 concurrent callers into Batch 2 while Probe 1 is in flight!
        let c0 = Arc::clone(&coalescer);
        let t0 = tokio::spawn(async move { c0.admit().await });
        probe_started.notified().await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Queue 50 concurrent callers into Batch 2; cancel the FIRST caller (t_cancel)
        // to prove caller cancellation does NOT abort the batch for the other 49!
        let c_cancel = Arc::clone(&coalescer);
        let t_cancel = tokio::spawn(async move { c_cancel.admit().await });
        tokio::task::yield_now().await;

        let mut batch_tasks = Vec::with_capacity(49);
        for _ in 0..49 {
            let c = Arc::clone(&coalescer);
            batch_tasks.push(tokio::spawn(async move { c.admit().await }));
        }
        // Let all 50 join `next_batch` while Probe 1 still holds `serial_lock`.
        tokio::time::sleep(Duration::from_millis(10)).await;
        t_cancel.abort();

        // Release Probe 1 -> Runner 2 grabs serial_lock, clears `next_batch`, and
        // starts Probe 2!
        allow_finish.notify_one();
        let v0 = t0.await.unwrap();
        assert_eq!(
            v0,
            AdmissionVerdict::Admitted {
                route_key: "route-v1".to_string()
            }
        );

        // Wait until Probe 2 has started (`next_batch` is now None!).
        probe_started.notified().await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        // Now a 51st caller arrives AFTER Probe 2 started -> MUST trigger Probe 3
        // (ZERO timed cache!).
        let c51 = Arc::clone(&coalescer);
        let t51 = tokio::spawn(async move { c51.admit().await });
        tokio::time::sleep(Duration::from_millis(10)).await;

        // Finish Probe 2 -> all 49 surviving callers get `route-v2`.
        allow_finish.notify_one();
        for t in batch_tasks {
            assert_eq!(
                t.await.unwrap(),
                AdmissionVerdict::Admitted {
                    route_key: "route-v2".to_string()
                }
            );
        }

        // Probe 3 must start for Caller 51!
        probe_started.notified().await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        allow_finish.notify_one();
        assert_eq!(
            t51.await.unwrap(),
            AdmissionVerdict::Admitted {
                route_key: "route-v3".to_string()
            }
        );
    }

    // --- End-to-End Loopback Pump, AuditPause, Half-Close, Queue & Layer-2 Tests ---

    #[tokio::test]
    async fn external_plain_preserves_http_half_close_and_audit_pause_integrity() {
        // Echo-then-half-close mock loopback upstream.
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            let (mut sock, _) = up_listener.accept().await.unwrap();
            let mut received = Vec::new();
            sock.read_to_end(&mut received).await.unwrap();
            // After observing client's half-close EOF, send full reversed/identical payload back!
            sock.write_all(&received).await.unwrap();
            sock.shutdown().await.unwrap();
            received
        });

        let clock = Arc::new(SystemMonotonicClock::new());
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_clock(clock),
        );
        assert!(gate.permit(
            gate.clock().now_ns() + 30 * NS_PER_SEC,
            "permitted"
        ));

        let gw_listener = Gate::bind_loopback(0).await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

        // 256 KiB deterministic payload to exercise multiple 64 KiB pump cycles + mid-transfer AuditPaused!
        let payload: Vec<u8> = (0..(256 * 1024))
            .map(|i| ((i * 31 + 17) & 0xff) as u8)
            .collect();
        let expected_sha = Sha256::digest(&payload);

        let mut client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();

        // Send first half, trigger AuditPaused mid-stream, resume, send second half + SHUT_WR!
        client.write_all(&payload[..128 * 1024]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;

        let pause_dl = gate.clock().now_ns() + 500 * NS_PER_MS;
        assert!(gate.enter_audit_pause(pause_dl, "mid-stream ps recheck").is_some());
        let up_snapshot = gate.upload_bytes();

        // Queue second half into kernel while paused; Gate must NOT advance bytes during pause!
        let payload_tail = payload[128 * 1024..].to_vec();
        let (mut cli_r, mut cli_w) = client.into_split();
        let writer_task = tokio::spawn(async move {
            cli_w.write_all(&payload_tail).await.unwrap();
            cli_w.shutdown().await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            gate.upload_bytes(),
            up_snapshot,
            "zero bytes may be written by Gate during AuditPaused"
        );

        // Resume on the SAME generation -> remaining bytes + half-close flush intact!
        assert!(gate.resume_audit_pause(None));
        writer_task.await.unwrap();

        let mut echoed = Vec::new();
        cli_r.read_to_end(&mut echoed).await.unwrap();

        let upstream_got = up_task.await.unwrap();
        assert_eq!(upstream_got.len(), payload.len());
        assert_eq!(Sha256::digest(&upstream_got), expected_sha);
        assert_eq!(echoed.len(), payload.len());
        assert_eq!(Sha256::digest(&echoed), expected_sha);
        assert_eq!(gate.upload_bytes(), payload.len() as u64);
        assert_eq!(gate.download_bytes(), payload.len() as u64);

        gate.close("done");
        gw_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn client_rst_does_not_revoke_gate_but_upstream_connect_failure_does() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = up_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let gate = Gate::with_upstream(UpstreamMode::ExternalPlain { port: up_port });
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

        let gw_listener = Gate::bind_loopback(0).await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

        // Stream A stays open; Stream B disconnects abruptly.
        let mut stream_a = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let mut stream_b = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        stream_b.write_all(b"ping").await.unwrap();
        drop(stream_b); // abrupt close/reset
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Gate MUST remain Permitted at generation 0, and Stream A still works!
        assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));
        stream_a.write_all(b"alive").await.unwrap();
        let mut resp = [0u8; 5];
        stream_a.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"alive");

        // Now point upstream at a closed port -> connect failure MUST call block_if_generation!
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let gen_after_switch =
            gate.set_upstream(UpstreamMode::ExternalPlain { port: dead_port }, "switch to dead");
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "permitted"));
        assert_eq!(gate.fast_state(), (gen_after_switch, FencePhase::Permitted));

        let mut fail_client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let mut eof_buf = [0u8; 16];
        let n = fail_client.read(&mut eof_buf).await.unwrap();
        assert_eq!(n, 0);

        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            gate.fast_state(),
            (gen_after_switch + 1, FencePhase::Blocked),
            "upstream connect failure must revoke the failing generation"
        );

        gate.close("done");
        gw_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn pending_queue_cap_dead_client_reclaim_and_prebuf_forwarding() {
        let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up_port = up_listener.local_addr().unwrap().port();
        let up_task = tokio::spawn(async move {
            let (mut s, _) = up_listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(&buf[..n]).await.unwrap();
            s.shutdown().await.unwrap();
        });

        // Use small max_pending = 2 to verify cap, 3rd immediate EOF, and dead-client reclaim.
        let gate = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }).with_max_pending(2),
        );
        let gw_listener = Gate::bind_loopback(0).await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

        // 2 clients enter waiting queue while gate is Blocked.
        let mut c1 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let c2 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        // Wait until both permits are held.
        for _ in 0..50 {
            if gate.pending_connections() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(gate.pending_connections(), 2);

        // 3rd client exceeds max_pending -> immediately EOF-closed!
        let mut c3 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        let mut b = [0u8; 8];
        let n = tokio::time::timeout(Duration::from_secs(1), c3.read(&mut b))
            .await
            .expect("3rd client should get immediate EOF")
            .unwrap();
        assert_eq!(n, 0);

        // Drop c2 (dead client) -> pending slot MUST be reclaimed immediately!
        drop(c2);
        for _ in 0..50 {
            if gate.pending_connections() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            gate.pending_connections(),
            1,
            "dead client slot must be reclaimed immediately"
        );

        // Send prebuf bytes on c1 while still Blocked, then permit -> bytes forwarded intact!
        c1.write_all(b"prebuf-hello").await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "recovered"));

        let mut echoed = vec![0u8; 12];
        c1.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"prebuf-hello");

        up_task.await.unwrap();
        gate.close("done");
        gw_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn managed_auth_connect_to_socks5_and_security_rejections() {
        let creds = Arc::new(
            ProxyCredentials::new(
                "gw_user_128bit".to_string(),
                SessionSecret::from_str_checked("gw_pass_256bit_secret").unwrap(),
            )
            .unwrap(),
        );

        // Mock RFC 1928/1929 SOCKS5 server verifying 0x02 auth, ATYP=0x03, and echoing payload.
        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let expected_user = creds.username().as_bytes().to_vec();
        let expected_pass = creds.password().expose_bytes().to_vec();

        let socks_task = tokio::spawn(async move {
            let (mut s, _) = socks_listener.accept().await.unwrap();
            // 1. Method greeting
            let mut hdr = [0u8; 3];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            // 2. RFC 1929 auth
            let mut av = [0u8; 2];
            s.read_exact(&mut av).await.unwrap();
            assert_eq!(av[0], 0x01);
            let mut u = vec![0u8; av[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let mut pl = [0u8; 1];
            s.read_exact(&mut pl).await.unwrap();
            let mut p = vec![0u8; pl[0] as usize];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, expected_user);
            assert_eq!(p, expected_pass);
            s.write_all(&[0x01, 0x00]).await.unwrap();

            // 3. RFC 1928 CONNECT with ATYP=0x03 (zero local DNS!)
            let mut req = [0u8; 5];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; req[4] as usize];
            s.read_exact(&mut host).await.unwrap();
            let mut port_be = [0u8; 2];
            s.read_exact(&mut port_be).await.unwrap();
            assert_eq!(host, b"api.anthropic.com");
            assert_eq!(u16::from_be_bytes(port_be), 443);

            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            // 4. Echo tunneled bytes
            let mut msg = [0u8; 11];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"hello-tls!!");
            s.write_all(b"server-ack!").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let gate = Gate::with_upstream(UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        });
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "managed ready"));

        let gw_listener = Gate::bind_loopback(0).await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

        // Case 1: Valid CONNECT with client Proxy-Authorization (stripped!) -> 200 + tunnel echo.
        let mut client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        client
            .write_all(
                b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nProxy-Authorization: Basic dGVzdDp0ZXN0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut resp_head = [0u8; 39];
        client.read_exact(&mut resp_head).await.unwrap();
        assert_eq!(&resp_head, b"HTTP/1.1 200 Connection Established\r\n\r\n");

        client.write_all(b"hello-tls!!").await.unwrap();
        let mut ack = [0u8; 11];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"server-ack!");
        socks_task.await.unwrap();

        // Case 2: Plaintext HTTP GET returns 405 Method Not Allowed.
        // Start a dummy TCP accept socket so loopback connect succeeds without triggering upstream-down block.
        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_port = sink_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((_s, _)) = sink_listener.accept().await {}
        });
        gate.set_upstream(
            UpstreamMode::ManagedAuth {
                port: sink_port,
                creds: Arc::clone(&creds),
            },
            "test sink",
        );
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

        let mut c_get = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        c_get
            .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp_405 = Vec::new();
        c_get.read_to_end(&mut resp_405).await.unwrap();
        assert!(
            String::from_utf8_lossy(&resp_405).starts_with("HTTP/1.1 405 Method Not Allowed"),
            "expected 405, got {:?}",
            String::from_utf8_lossy(&resp_405)
        );

        // Case 3: CONNECT with non-zero Content-Length / Transfer-Encoding rejected with 400.
        let mut c_cl = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        c_cl.write_all(
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_400 = Vec::new();
        c_cl.read_to_end(&mut resp_400).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_400).starts_with("HTTP/1.1 400 Bad Request"));

        let mut c_te = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        c_te.write_all(
            b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp_te = Vec::new();
        c_te.read_to_end(&mut resp_te).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_te).starts_with("HTTP/1.1 400 Bad Request"));

        // Case 4: CONNECT to loopback IP rejected with 403.
        let mut c_loop = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        c_loop
            .write_all(b"CONNECT 127.0.0.1:7893 HTTP/1.1\r\nHost: 127.0.0.1:7893\r\n\r\n")
            .await
            .unwrap();
        let mut resp_403 = Vec::new();
        c_loop.read_to_end(&mut resp_403).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_403).starts_with("HTTP/1.1 403 Forbidden"));

        // Case 5: Upstream SOCKS5 accepting 0x00 (unauthenticated) MUST fail closed with 502 (NEVER 407!).
        let bad_socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_port = bad_socks.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = bad_socks.accept().await.unwrap();
            let mut hdr = [0u8; 3];
            if s.read_exact(&mut hdr).await.is_ok() {
                let _ = s.write_all(&[0x05, 0x00]).await; // illegally accepts No-Auth!
            }
        });
        gate.set_upstream(
            UpstreamMode::ManagedAuth {
                port: bad_port,
                creds: Arc::clone(&creds),
            },
            "test unauth socks",
        );
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

        let mut c_unauth = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        c_unauth
            .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut resp_502 = Vec::new();
        c_unauth.read_to_end(&mut resp_502).await.unwrap();
        let resp_502_str = String::from_utf8_lossy(&resp_502);
        assert!(
            resp_502_str.starts_with("HTTP/1.1 502 Bad Gateway"),
            "expected 502 on unauthenticated upstream, got {resp_502_str:?}"
        );
        assert!(!resp_502_str.contains("407"));
        assert!(!resp_502_str.contains("Proxy-Authenticate"));

        gate.close("done");
        gw_task.await.unwrap().unwrap();
    }

    #[test]
    fn fenced_shutdown_write_and_partial_flush_audit_pause_preserve_offsets() {
        let (clock, gate) = make_virtual_gate(EXTERNAL_UPSTREAM_PORT);
        let dst = MockWriteTarget::new(4); // writes at most 4 bytes per syscall

        let dl = clock.now_ns() + 10 * NS_PER_SEC;
        assert!(gate.permit(dl, "ready"));

        let mut pb = PumpBuffer::with_prebuf(b"ABCDEFGHIJ", true);
        // Simulate partial write of 4 bytes followed by WouldBlock -> stays NeedWrite at pos=4.
        match gate.fenced_try_write(0, Direction::Upload, &dst, pb.pending_write_slice()) {
            FencedWriteOutcome::Written(4) => pb.on_written(4),
            other => panic!("expected Written(4), got {other:?}"),
        }
        assert_eq!(pb.pos(), 4);
        assert_eq!(pb.pending_write_slice(), b"EFGHIJ");

        // Enter AuditPaused mid-buffer -> try_flush_buffer returns AuditPaused WITHOUT changing pos!
        assert!(gate
            .enter_audit_pause(clock.now_ns() + 200 * NS_PER_MS, "ps recheck")
            .is_some());
        assert!(matches!(
            try_flush_buffer(&gate, 0, Direction::Upload, &dst, &mut pb),
            FlushStep::AuditPaused
        ));
        assert!(matches!(
            gate.fenced_shutdown_write(0, &dst),
            FencedShutdownOutcome::AuditPaused
        ));
        assert_eq!(pb.pos(), 4);
        assert_eq!(pb.pending_write_slice(), b"EFGHIJ");
        assert!(!dst.shutdown_called.load(Ordering::Acquire));

        // Resume -> try_flush_buffer drains remaining 6 bytes (4 + 2) and transitions to NeedHalfClose!
        assert!(gate.resume_audit_pause(None));
        assert!(matches!(
            try_flush_buffer(&gate, 0, Direction::Upload, &dst, &mut pb),
            FlushStep::Continue
        ));
        assert_eq!(pb.state(), PumpState::NeedHalfClose);
        assert_eq!(dst.bytes_written.load(Ordering::Relaxed), 10);
        assert_eq!(gate.upload_bytes(), 10);

        // Shutdown succeeds inside fence.read() while Permitted.
        assert!(matches!(
            gate.fenced_shutdown_write(0, &dst),
            FencedShutdownOutcome::Shutdown
        ));
        assert!(dst.shutdown_called.load(Ordering::Acquire));
        pb.on_half_closed();
        assert_eq!(pb.state(), PumpState::Done);

        // Expiry check on fenced_shutdown_write (simulated sleep wake).
        clock.set_ns(dl);
        assert!(matches!(
            gate.fenced_shutdown_write(0, &dst),
            FencedShutdownOutcome::Expired
        ));
        assert_eq!(gate.fast_state(), (1, FencePhase::Blocked));
    }

    #[tokio::test]
    async fn managed_auth_socks5_bridge_audit_pause_and_coalescer_rejection() {
        let creds = Arc::new(
            ProxyCredentials::new(
                "user128".to_string(),
                SessionSecret::from_str_checked("pass256_secret").unwrap(),
            )
            .unwrap(),
        );

        let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks_port = socks_listener.local_addr().unwrap().port();
        let upstream_ready = Arc::new(Notify::new());
        let upstream_ready_clone = Arc::clone(&upstream_ready);
        let socks_task = tokio::spawn(async move {
            let (mut s, _) = socks_listener.accept().await.unwrap();
            let mut hdr = [0u8; 3];
            s.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();

            let mut av = [0u8; 2];
            s.read_exact(&mut av).await.unwrap();
            let mut u = vec![0u8; av[1] as usize];
            s.read_exact(&mut u).await.unwrap();
            let mut pl = [0u8; 1];
            s.read_exact(&mut pl).await.unwrap();
            let mut p = vec![0u8; pl[0] as usize];
            s.read_exact(&mut p).await.unwrap();
            assert_eq!(u, b"user128");
            assert_eq!(p, b"pass256_secret");
            s.write_all(&[0x01, 0x00]).await.unwrap();

            let mut req = [0u8; 5];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[0x05, 0x01, 0x00, 0x03]);
            let mut host = vec![0u8; req[4] as usize];
            s.read_exact(&mut host).await.unwrap();
            let mut port_be = [0u8; 2];
            s.read_exact(&mut port_be).await.unwrap();
            assert_eq!(host, b"claude.ai");
            assert_eq!(u16::from_be_bytes(port_be), 443);

            // Signal test to enter AuditPaused BEFORE upstream finishes CONNECT reply!
            upstream_ready_clone.notify_one();
            tokio::time::sleep(Duration::from_millis(25)).await;
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let mut msg = [0u8; 4];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let gate = Gate::with_upstream(UpstreamMode::ManagedAuth {
            port: socks_port,
            creds: Arc::clone(&creds),
        });
        assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

        let gw_listener = Gate::bind_loopback(0).await.unwrap();
        let gw_port = gw_listener.local_addr().unwrap().port();
        let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

        // Client uses SOCKS5 0x00 -> bridged under AuditPaused to upstream 0x02!
        let mut client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut mrep = [0u8; 2];
        client.read_exact(&mut mrep).await.unwrap();
        assert_eq!(mrep, [0x05, 0x00]);

        let mut creq = vec![0x05, 0x01, 0x00, 0x03, 9];
        creq.extend_from_slice(b"claude.ai");
        creq.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&creq).await.unwrap();

        // Enter AuditPaused right in the middle of the ManagedAuth handshake!
        upstream_ready.notified().await;
        assert!(gate
            .enter_audit_pause(gate.clock().now_ns() + 500 * NS_PER_MS, "mid-handshake pause")
            .is_some());
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Resume on the SAME generation -> SOCKS5 reply + payload complete cleanly!
        assert!(gate.resume_audit_pause(None));

        let mut srep = [0u8; 10];
        client.read_exact(&mut srep).await.unwrap();
        assert_eq!(&srep[..2], &[0x05, 0x00]);

        client.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        client.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
        socks_task.await.unwrap();

        gate.close("done");
        gw_task.await.unwrap().unwrap();

        // Now verify RouteAdmissionCoalescer rejection triggers block_if_generation!
        let reject_probe = Arc::new(FnRouteProbe(|| async {
            AdmissionVerdict::Rejected {
                reason: "route drift detected".to_string(),
                detail: "node changed".to_string(),
            }
        }));
        let coalescer = Arc::new(RouteAdmissionCoalescer::new(reject_probe));
        let gate2 = Gate::new(
            GateConfig::new(UpstreamMode::ExternalPlain { port: socks_port })
                .with_coalescer(coalescer),
        );
        assert!(gate2.permit(gate2.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

        let gw2 = Gate::bind_loopback(0).await.unwrap();
        let gw2_port = gw2.local_addr().unwrap().port();
        let gw2_task = tokio::spawn(Arc::clone(&gate2).serve_listener(gw2));

        let mut cli2 = TcpStream::connect(("127.0.0.1", gw2_port)).await.unwrap();
        let mut eof = [0u8; 8];
        let n = cli2.read(&mut eof).await.unwrap();
        assert_eq!(n, 0);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(gate2.fast_state(), (1, FencePhase::Blocked));

        gate2.close("done");
        gw2_task.await.unwrap().unwrap();
    }
}
