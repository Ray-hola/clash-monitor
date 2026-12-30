//! M2 linearizable revocation fence, waiting queue saturation, concurrency
//! stress, TCP half-close preservation, mid-partial-write `audit_pause`, and
//! zero-cache `RouteAdmissionCoalescer` integration tests for `cfc-gateway`.
//!
//! Covers all six M2 verification pillars from `docs/M-1-ARCHITECTURE-DECISIONS.md` (§9):
//! 1. 128 pending queue saturation -> 129th immediately EOF-rejected; dead client
//!    TCP RST (idle and pre-buffered) in pending immediately reclaims the slot.
//! 2. 32 concurrent streams + slow readers -> upload & download SHA-256 bit-exact.
//! 3. TCP half-close (`SHUT_WR`) preserves downstream response (both active stream
//!    and pre-buffered while blocked).
//! 4. Mid-partial-write `audit_pause` -> pauses with zero drop/dup and zero
//!    in-pause writes -> resumes on same generation -> 100% SHA-256 identical.
//! 5. Linearizable revocation under multi-thread & 128-stream load -> strictly 0
//!    post-revoke user-space writes.
//! 6. `RouteAdmissionCoalescer`: 50 concurrent waiters share exactly 1 probe,
//!    51st arriving after probe starts triggers a fresh probe (zero timed cache),
//!    plus cancellation isolation, timeout, and gate fail-closed rejection.

use cfc_gateway::clock::{monotonic_now_ns, SystemMonotonicClock, VirtualClock};
use cfc_gateway::gate::{
    AdmissionVerdict, Direction, FencePhase, FencedShutdownOutcome, FencedWriteOutcome,
    FencedWriteTarget, FnRouteProbe, Gate, GateConfig, PumpBuffer, PumpState,
    RouteAdmissionCoalescer, PUMP_BUF_SIZE,
};
use cfc_gateway::layer2::UpstreamMode;
use cfc_gateway::types::{
    EXTERNAL_UPSTREAM_PORT, MAX_PENDING, NS_PER_SEC, RECHECK_LIMIT_NS,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::os::unix::io::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};

// ---------------------------------------------------------------------------
// Shared Test Helpers
// ---------------------------------------------------------------------------

/// Ensure the test process soft `RLIMIT_NOFILE` has enough file descriptor
/// headroom for 128-connection loopback stress tests (default macOS soft limit
/// can be as low as 256 in non-interactive shells).
fn ensure_nofile_headroom(min_soft: u64) {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a properly aligned writable `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let desired = min_soft as libc::rlim_t;
    if rl.rlim_cur >= desired {
        return;
    }
    // Cap at macOS OPEN_MAX (10240) because Darwin rejects RLIM_INFINITY here.
    let cap = (10_240 as libc::rlim_t).min(rl.rlim_max);
    let target = desired.min(cap);
    if target > rl.rlim_cur {
        rl.rlim_cur = target;
        // SAFETY: Raising soft `RLIMIT_NOFILE` within `rlim_max` needs no privilege.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    }
}

/// Configure `SO_LINGER { l_onoff: 1, l_linger: 0 }` so dropping `stream` sends
/// an immediate TCP `RST` instead of a graceful `FIN`.
fn set_linger_rst(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `stream` owns a live socket fd and `linger` is valid for its size.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast::<libc::c_void>(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "setsockopt(SO_LINGER) failed: {}",
        io::Error::last_os_error()
    );
}

/// Shrink kernel socket receive/send buffers on a live socket fd to induce
/// realistic partial writes and `WouldBlock` backpressure on loopback TCP.
fn set_socket_buf_sizes<F: AsRawFd>(sock: &F, rcvbuf: libc::c_int, sndbuf: libc::c_int) {
    // SAFETY: `sock` borrows a valid live socket descriptor for the syscall.
    unsafe {
        let _ = libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&rcvbuf as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&sndbuf as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Generate a high-entropy deterministic byte buffer prefixed by its 4-byte
/// big-endian `seed` header so any dropped, duplicated, or shifted byte
/// immediately flips the SHA-256 digest.
fn deterministic_payload(seed: u32, body_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&seed.to_be_bytes());
    let mut state = (seed as u64)
        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
        .wrapping_add(0xD1B5_4A32_D192_ED03);
    for _ in 0..body_len {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push((z & 0xff) as u8);
    }
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn finalize_sha256(hasher: Sha256) -> [u8; 32] {
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

async fn wait_until<F>(timeout: Duration, mut predicate: F, desc: &str)
where
    F: FnMut() -> bool,
{
    let timeout_ns = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
    let deadline_ns = monotonic_now_ns().saturating_add(timeout_ns);
    loop {
        if predicate() {
            return;
        }
        assert!(
            monotonic_now_ns() < deadline_ns,
            "timed out after {timeout:?} waiting for condition: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Minimal `std`-only `JoinAll` future so all N futures are polled once in the
/// same executor tick before yielding (guaranteeing deterministic batching on
/// single-threaded Tokio tests without needing the `futures` crate).
struct JoinAll<T> {
    futures: Vec<Option<Pin<Box<dyn Future<Output = T> + Send>>>>,
    outputs: Vec<Option<T>>,
}

impl<T> JoinAll<T> {
    fn new(futs: Vec<Pin<Box<dyn Future<Output = T> + Send>>>) -> Self {
        let len = futs.len();
        Self {
            futures: futs.into_iter().map(Some).collect(),
            outputs: (0..len).map(|_| None).collect(),
        }
    }
}

impl<T: Unpin> Future for JoinAll<T> {
    type Output = Vec<T>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.as_mut().get_mut();
        let mut all_done = true;
        for idx in 0..this.futures.len() {
            if let Some(fut) = this.futures[idx].as_mut() {
                match fut.as_mut().poll(cx) {
                    Poll::Ready(val) => {
                        this.outputs[idx] = Some(val);
                        this.futures[idx] = None;
                    }
                    Poll::Pending => {
                        all_done = false;
                    }
                }
            }
        }
        if all_done {
            let results = this
                .outputs
                .iter_mut()
                .map(|slot| slot.take().expect("all futures completed"))
                .collect();
            Poll::Ready(results)
        } else {
            Poll::Pending
        }
    }
}

// ---------------------------------------------------------------------------
// 1. 128 Pending Saturation -> 129th EOF Rejected; Dead Client RST Frees Slot
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_1_pending_128_saturation_129th_eof_and_rst_reclaims_slot() {
    ensure_nofile_headroom(2_048);
    assert_eq!(MAX_PENDING, 128, "canonical waiting queue cap must be 128");

    // Loopback echo upstream used after the gate permits the replacement client.
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();
    let up_accept = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                if sock.read_to_end(&mut req).await.is_ok() {
                    let _ = sock.write_all(&req).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    // Gate starts Blocked by default with canonical `MAX_PENDING = 128`.
    let gate = Gate::new(GateConfig::new(UpstreamMode::ExternalPlain { port: up_port }));
    assert_eq!(gate.fast_state(), (0, FencePhase::Blocked));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    // Saturate all 128 pending slots sequentially to stay well below macOS somaxconn.
    let mut pending_clients = Vec::with_capacity(MAX_PENDING);
    for _ in 0..MAX_PENDING {
        let client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
        pending_clients.push(client);
    }

    wait_until(
        Duration::from_secs(5),
        || gate.pending_connections() == MAX_PENDING,
        "all 128 clients enter pending queue",
    )
    .await;
    assert_eq!(gate.pending_connections(), 128);

    // 129th connection MUST be immediately rejected with clean EOF (0 bytes).
    let mut client_129 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    let mut eof_buf = [0u8; 16];
    let n_129 = tokio::time::timeout(Duration::from_secs(2), client_129.read(&mut eof_buf))
        .await
        .expect("129th pending connection must receive immediate EOF")
        .expect("129th read should return clean EOF");
    assert_eq!(n_129, 0, "129th connection must be EOF-closed");
    assert_eq!(gate.pending_connections(), 128);

    // Dead client #1 (idle in pending): force immediate TCP RST via SO_LINGER(1, 0).
    let dead_idle = pending_clients.remove(0);
    set_linger_rst(&dead_idle);
    drop(dead_idle);

    wait_until(
        Duration::from_secs(2),
        || gate.pending_connections() == 127,
        "idle pending client RST reclaims slot immediately",
    )
    .await;

    // Dead client #2 (had lazily pre-buffered bytes while pending): TCP RST still frees slot.
    let mut dead_prebuf = pending_clients.remove(0);
    dead_prebuf.write_all(b"prebuf-before-rst").await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    set_linger_rst(&dead_prebuf);
    drop(dead_prebuf);

    wait_until(
        Duration::from_secs(2),
        || gate.pending_connections() == 126,
        "pre-buffered pending client RST reclaims slot immediately",
    )
    .await;

    // Two replacement clients immediately occupy the 2 reclaimed slots -> back to 128.
    let mut replacement_a = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    let replacement_b = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    wait_until(
        Duration::from_secs(3),
        || gate.pending_connections() == 128,
        "replacement clients refill reclaimed pending slots to 128",
    )
    .await;

    // Re-saturated queue rejects a fresh 129th overflow connection with EOF again.
    let mut overflow_again = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    let n_overflow = tokio::time::timeout(Duration::from_secs(2), overflow_again.read(&mut eof_buf))
        .await
        .expect("overflow client after refill must receive immediate EOF")
        .expect("overflow read should return clean EOF");
    assert_eq!(n_overflow, 0);

    // Pre-buffer a half-closed request on `replacement_a`, drop all other 127 idle
    // pending clients, verify they reclaim down to 1, then permit and verify echo.
    let probe_payload = b"reclaimed-slot-forwarded-intact";
    replacement_a.write_all(probe_payload).await.unwrap();
    replacement_a.shutdown().await.unwrap();

    drop(replacement_b);
    drop(pending_clients);
    wait_until(
        Duration::from_secs(3),
        || gate.pending_connections() == 1,
        "dropped idle clients reclaim all 127 slots leaving only replacement_a",
    )
    .await;

    assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "recovered"));
    let mut echoed = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), replacement_a.read_to_end(&mut echoed))
        .await
        .expect("replacement client should receive upstream echo after permit")
        .unwrap();
    assert_eq!(echoed, probe_payload);

    wait_until(
        Duration::from_secs(2),
        || gate.pending_connections() == 0 && gate.active_connections() == 0,
        "all pending and active connections drained",
    )
    .await;

    gate.close("test_1 done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
    up_accept.abort();
}

// ---------------------------------------------------------------------------
// 2. 32 Concurrent Streams + Slow Readers -> SHA-256 Bit-Exact
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_2_32_concurrent_streams_and_slow_readers_sha256_bit_exact() {
    ensure_nofile_headroom(1_024);

    const NUM_STREAMS: u32 = 32;
    const SLOW_READER_COUNT: u32 = 8;

    let upstream_records: Arc<StdMutex<HashMap<u32, (usize, [u8; 32])>>> =
        Arc::new(StdMutex::new(HashMap::new()));

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();

    let up_records_srv = Arc::clone(&upstream_records);
    let up_accept = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let records = Arc::clone(&up_records_srv);
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let mut hdr = [0u8; 4];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let stream_id = u32::from_be_bytes(hdr);
                let mut hasher = Sha256::new();
                hasher.update(hdr);
                let mut total_read = 4usize;

                if sock.write_all(&hdr).await.is_err() {
                    return;
                }

                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            hasher.update(&buf[..n]);
                            total_read += n;
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
                let _ = sock.shutdown().await;
                let digest = finalize_sha256(hasher);
                records
                    .lock()
                    .unwrap()
                    .insert(stream_id, (total_read, digest));
            });
        }
    });

    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port })
            .with_clock(Arc::new(SystemMonotonicClock::new())),
    );
    assert!(gate.permit(gate.clock().now_ns() + 60 * NS_PER_SEC, "stress permitted"));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    let mut expected_meta = Vec::with_capacity(NUM_STREAMS as usize);
    let mut total_expected_bytes = 0u64;
    let mut handles = Vec::with_capacity(NUM_STREAMS as usize);

    for stream_id in 0..NUM_STREAMS {
        // Non-64KiB-aligned lengths (> 4 pump buffers) to catch offset/boundary bugs.
        let body_len = 256 * 1024 + (stream_id as usize) * 197;
        let payload = deterministic_payload(stream_id, body_len);
        let expected_len = payload.len();
        let expected_sha = sha256_bytes(&payload);
        expected_meta.push((stream_id, expected_len, expected_sha));
        total_expected_bytes += expected_len as u64;

        let is_slow_reader = stream_id < SLOW_READER_COUNT;
        let is_fragmented_writer = (SLOW_READER_COUNT..16).contains(&stream_id);

        handles.push(tokio::spawn(async move {
            let client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
            let _ = client.set_nodelay(true);
            if is_slow_reader {
                // Force tight receive window so Gate's download direction repeatedly
                // hits partial writes & `WouldBlock` while streaming.
                set_socket_buf_sizes(&client, 8 * 1024, 16 * 1024);
            }

            let (mut cli_r, mut cli_w) = client.into_split();

            let writer_task = tokio::spawn(async move {
                if is_fragmented_writer {
                    for chunk in payload.chunks(1_531) {
                        cli_w.write_all(chunk).await.unwrap();
                        tokio::task::yield_now().await;
                    }
                } else {
                    cli_w.write_all(&payload).await.unwrap();
                }
                cli_w.shutdown().await.unwrap();
            });

            let mut down_hasher = Sha256::new();
            let mut down_len = 0usize;
            if is_slow_reader {
                let mut small_buf = [0u8; 4 * 1024];
                loop {
                    let n = cli_r.read(&mut small_buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    down_hasher.update(&small_buf[..n]);
                    down_len += n;
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            } else {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    let n = cli_r.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    down_hasher.update(&buf[..n]);
                    down_len += n;
                }
            }

            writer_task.await.unwrap();
            let down_sha = finalize_sha256(down_hasher);
            assert_eq!(
                down_len, expected_len,
                "stream {stream_id}: download byte count mismatch"
            );
            assert_eq!(
                down_sha, expected_sha,
                "stream {stream_id}: download SHA-256 mismatch (slow_reader={is_slow_reader})"
            );
        }));
    }

    tokio::time::timeout(Duration::from_secs(30), async {
        for h in handles {
            h.await.unwrap();
        }
    })
    .await
    .expect("all 32 concurrent streams should complete well within 30s");

    wait_until(
        Duration::from_secs(5),
        || {
            upstream_records.lock().unwrap().len() == NUM_STREAMS as usize
                && gate.active_connections() == 0
        },
        "all 32 upstream handlers finish and active connections drain to 0",
    )
    .await;

    {
        let records = upstream_records.lock().unwrap();
        for (stream_id, expected_len, expected_sha) in expected_meta {
            let &(got_len, got_sha) = records
                .get(&stream_id)
                .unwrap_or_else(|| panic!("missing upstream record for stream {stream_id}"));
            assert_eq!(
                got_len, expected_len,
                "stream {stream_id}: upstream upload byte count mismatch"
            );
            assert_eq!(
                got_sha, expected_sha,
                "stream {stream_id}: upstream upload SHA-256 mismatch"
            );
        }
    }

    assert_eq!(gate.upload_bytes(), total_expected_bytes);
    assert_eq!(gate.download_bytes(), total_expected_bytes);
    assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

    gate.close("test_2 done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
    up_accept.abort();
}

// ---------------------------------------------------------------------------
// 3. TCP Half-Close Preserves Downstream Response
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_3_tcp_half_close_preserves_downstream_response() {
    let active_req = deterministic_payload(3001, 128 * 1024 + 333);
    let active_resp = deterministic_payload(3002, 192 * 1024 + 17);
    let prebuf_req = deterministic_payload(3003, 4 * 1024 - 4);
    let prebuf_resp = deterministic_payload(3004, 96 * 1024 + 91);

    let active_req_sha = sha256_bytes(&active_req);
    let active_resp_sha = sha256_bytes(&active_resp);
    let prebuf_req_sha = sha256_bytes(&prebuf_req);
    let prebuf_resp_sha = sha256_bytes(&prebuf_resp);

    let active_eof_seen_before_reply = Arc::new(AtomicBool::new(false));
    let prebuf_eof_seen_before_reply = Arc::new(AtomicBool::new(false));

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();

    let active_resp_srv = active_resp.clone();
    let prebuf_resp_srv = prebuf_resp.clone();
    let active_eof_flag = Arc::clone(&active_eof_seen_before_reply);
    let prebuf_eof_flag = Arc::clone(&prebuf_eof_seen_before_reply);
    let active_req_len = active_req.len();
    let prebuf_req_len = prebuf_req.len();

    let up_task = tokio::spawn(async move {
        // Connection 1: Active stream half-close -> wait for clean EOF BEFORE sending reply.
        let (mut s1, _) = up_listener.accept().await.unwrap();
        let mut got1 = Vec::new();
        s1.read_to_end(&mut got1).await.unwrap();
        assert_eq!(got1.len(), active_req_len);
        assert_eq!(sha256_bytes(&got1), active_req_sha);
        active_eof_flag.store(true, Ordering::Release);

        // Deliberately wait after observing EOF to confirm Gate keeps downstream alive.
        tokio::time::sleep(Duration::from_millis(30)).await;
        for chunk in active_resp_srv.chunks(24 * 1024) {
            s1.write_all(chunk).await.unwrap();
        }
        s1.shutdown().await.unwrap();

        // Connection 2: Pre-buffered half-close (sent while Blocked) -> wait for EOF BEFORE reply.
        let (mut s2, _) = up_listener.accept().await.unwrap();
        let mut got2 = Vec::new();
        s2.read_to_end(&mut got2).await.unwrap();
        assert_eq!(got2.len(), prebuf_req_len);
        assert_eq!(sha256_bytes(&got2), prebuf_req_sha);
        prebuf_eof_flag.store(true, Ordering::Release);

        tokio::time::sleep(Duration::from_millis(20)).await;
        s2.write_all(&prebuf_resp_srv).await.unwrap();
        s2.shutdown().await.unwrap();
    });

    let gate = Gate::with_upstream(UpstreamMode::ExternalPlain { port: up_port });
    assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "permitted"));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    // Path A: Active stream writes full request, immediately SHUT_WR half-closes,
    // and receives the entire 192 KiB downstream response intact.
    let mut cli1 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    cli1.write_all(&active_req).await.unwrap();
    cli1.shutdown().await.unwrap();

    let mut resp1 = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), cli1.read_to_end(&mut resp1))
        .await
        .expect("active half-close downstream response timed out")
        .unwrap();
    assert!(
        active_eof_seen_before_reply.load(Ordering::Acquire),
        "upstream must observe clean SHUT_WR EOF before replying"
    );
    assert_eq!(resp1.len(), active_resp.len());
    assert_eq!(sha256_bytes(&resp1), active_resp_sha);
    wait_until(
        Duration::from_secs(2),
        || gate.active_connections() == 0,
        "Path A active half-close stream drained before Path B",
    )
    .await;

    // Path B: Client sends request AND half-closes while Gate is Blocked (pending prebuf).
    gate.block("block before prebuf half-close");
    let mut cli2 = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    cli2.write_all(&prebuf_req).await.unwrap();
    cli2.shutdown().await.unwrap();

    wait_until(
        Duration::from_secs(2),
        || gate.pending_connections() == 1,
        "half-closed prebuf client stays queued in pending",
    )
    .await;
    // Allow `wait_until_permitted` to drain `prebuf_req` and record `client_eof = true`.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        gate.pending_connections(),
        1,
        "client with non-empty prebuf + half-close must NOT be discarded"
    );

    assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "re-permitted"));
    let mut resp2 = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), cli2.read_to_end(&mut resp2))
        .await
        .expect("prebuf half-close downstream response timed out")
        .unwrap();
    assert!(
        prebuf_eof_seen_before_reply.load(Ordering::Acquire),
        "upstream must observe clean SHUT_WR EOF after prebuf drain"
    );
    assert_eq!(resp2.len(), prebuf_resp.len());
    assert_eq!(sha256_bytes(&resp2), prebuf_resp_sha);

    tokio::time::timeout(Duration::from_secs(3), up_task)
        .await
        .expect("upstream task should complete cleanly")
        .unwrap();

    assert_eq!(
        gate.upload_bytes(),
        (active_req.len() + prebuf_req.len()) as u64
    );
    assert_eq!(
        gate.download_bytes(),
        (active_resp.len() + prebuf_resp.len()) as u64
    );

    gate.close("test_3 done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// 4. Mid-Partial-Write `audit_pause` -> Zero Drop/Dup -> Resume -> 100% SHA-256
// ---------------------------------------------------------------------------

/// Mock write target forcing small prime-sized partial writes and intermittent
/// `WouldBlock`s while strictly checking zero writes occur while paused.
struct PartialAuditMockTarget {
    max_chunk: usize,
    call_count: AtomicUsize,
    paused_flag: Arc<AtomicBool>,
    writes_while_paused: AtomicUsize,
    shutdown_called: AtomicBool,
    captured: StdMutex<Vec<u8>>,
}

impl PartialAuditMockTarget {
    fn new(max_chunk: usize, paused_flag: Arc<AtomicBool>) -> Self {
        Self {
            max_chunk,
            call_count: AtomicUsize::new(0),
            paused_flag,
            writes_while_paused: AtomicUsize::new(0),
            shutdown_called: AtomicBool::new(false),
            captured: StdMutex::new(Vec::new()),
        }
    }
}

impl FencedWriteTarget for PartialAuditMockTarget {
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
        if self.paused_flag.load(Ordering::SeqCst) {
            self.writes_while_paused.fetch_add(1, Ordering::SeqCst);
        }
        let call = self.call_count.fetch_add(1, Ordering::Relaxed);
        if call % 3 == 1 {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        let n = buf.len().min(self.max_chunk);
        self.captured.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn shutdown_write_nonblocking(&self) -> io::Result<()> {
        if self.paused_flag.load(Ordering::SeqCst) {
            self.writes_while_paused.fetch_add(1, Ordering::SeqCst);
        }
        self.shutdown_called.store(true, Ordering::Release);
        Ok(())
    }
}

#[test]
fn test_4a_mid_partial_write_audit_pause_deterministic_offsets_zero_drop_dup() {
    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain {
            port: EXTERNAL_UPSTREAM_PORT,
        })
        .with_clock(clock.clone()),
    );
    assert!(gate.permit(clock.now_ns() + 60 * NS_PER_SEC, "ready"));

    let paused_flag = Arc::new(AtomicBool::new(false));
    let target = PartialAuditMockTarget::new(137, Arc::clone(&paused_flag));

    // > 4 full 64 KiB pump buffers, odd trailing bytes.
    let payload = deterministic_payload(4001, 4 * PUMP_BUF_SIZE + 777);
    let expected_sha = sha256_bytes(&payload);

    let mut pb = PumpBuffer::new();
    let mut input_offset = 0usize;
    let mut pauses_exercised = 0usize;
    let mut write_steps_since_pause = 0usize;

    loop {
        match pb.state() {
            PumpState::NeedRead => {
                if input_offset >= payload.len() {
                    pb.on_read_eof();
                } else {
                    let remaining = payload.len() - input_offset;
                    let chunk_len = remaining.min(PUMP_BUF_SIZE);
                    pb.read_slice_mut()[..chunk_len]
                        .copy_from_slice(&payload[input_offset..input_offset + chunk_len]);
                    pb.on_read_bytes(chunk_len);
                    input_offset += chunk_len;
                }
            }
            PumpState::NeedWrite => {
                // Inject `audit_pause` strictly MID-PARTIAL-WRITE (`0 < pos < len`)
                // multiple times across different buffer positions and cycles.
                if pb.pos() > 0 && pb.pos() < pb.len() && write_steps_since_pause >= 173 {
                    let saved_pos = pb.pos();
                    let saved_len = pb.len();
                    let saved_bytes = gate.upload_bytes();

                    let pause_dl = clock.now_ns() + RECHECK_LIMIT_NS;
                    let pause_id = gate
                        .enter_audit_pause(pause_dl, "mid-partial-write ps recheck")
                        .expect("must enter audit_pause from Permitted");
                    assert!(pause_id >= 1);
                    assert_eq!(gate.fast_state(), (0, FencePhase::AuditPaused));

                    paused_flag.store(true, Ordering::SeqCst);

                    // Repeated write & shutdown attempts during pause MUST fail with
                    // `AuditPaused` and emit 0 bytes without altering explicit offsets.
                    for _ in 0..5 {
                        assert!(matches!(
                            gate.fenced_try_write(
                                0,
                                Direction::Upload,
                                &target,
                                pb.pending_write_slice()
                            ),
                            FencedWriteOutcome::AuditPaused
                        ));
                    }
                    assert!(matches!(
                        gate.fenced_shutdown_write(0, &target),
                        FencedShutdownOutcome::AuditPaused
                    ));
                    assert_eq!(pb.pos(), saved_pos);
                    assert_eq!(pb.len(), saved_len);
                    assert_eq!(gate.upload_bytes(), saved_bytes);
                    assert_eq!(target.writes_while_paused.load(Ordering::SeqCst), 0);

                    // Advance virtual clock right up to 1ns before RECHECK_LIMIT_NS (200ms).
                    clock.set_ns(pause_dl - 1);
                    paused_flag.store(false, Ordering::SeqCst);
                    assert!(
                        gate.resume_audit_pause(Some(clock.now_ns() + 60 * NS_PER_SEC)),
                        "resume at deadline - 1ns must preserve generation"
                    );
                    assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

                    pauses_exercised += 1;
                    write_steps_since_pause = 0;
                    continue;
                }

                match gate.fenced_try_write(0, Direction::Upload, &target, pb.pending_write_slice())
                {
                    FencedWriteOutcome::Written(n) => {
                        pb.on_written(n);
                        write_steps_since_pause += 1;
                    }
                    FencedWriteOutcome::WouldBlock => {}
                    other => panic!("unexpected fenced_try_write outcome: {other:?}"),
                }
            }
            PumpState::NeedHalfClose => {
                // Also verify `audit_pause` right before `NeedHalfClose` preserves EOF!
                let pause_dl = clock.now_ns() + RECHECK_LIMIT_NS;
                assert!(gate
                    .enter_audit_pause(pause_dl, "pre-half-close ps recheck")
                    .is_some());
                paused_flag.store(true, Ordering::SeqCst);
                assert!(matches!(
                    gate.fenced_shutdown_write(0, &target),
                    FencedShutdownOutcome::AuditPaused
                ));
                assert!(!target.shutdown_called.load(Ordering::Acquire));

                clock.advance_ms(50);
                paused_flag.store(false, Ordering::SeqCst);
                assert!(gate.resume_audit_pause(None));

                assert!(matches!(
                    gate.fenced_shutdown_write(0, &target),
                    FencedShutdownOutcome::Shutdown
                ));
                assert!(target.shutdown_called.load(Ordering::Acquire));
                pb.on_half_closed();
            }
            PumpState::Done => break,
        }
    }

    assert!(
        pauses_exercised >= 8,
        "expected >= 8 mid-partial-write pauses, got {pauses_exercised}"
    );
    assert_eq!(target.writes_while_paused.load(Ordering::SeqCst), 0);

    let captured = target.captured.lock().unwrap();
    assert_eq!(captured.len(), payload.len());
    assert_eq!(sha256_bytes(&captured), expected_sha);
    assert_eq!(gate.upload_bytes(), payload.len() as u64);
    assert_eq!(gate.generation(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_4b_mid_partial_write_audit_pause_loopback_tcp_sha256_identical() {
    // 1 MiB + 513 bytes guarantees loopback kernel buffers saturate mid-stream,
    // forcing `run_bidirectional_pump` into `NeedWrite` with partial offsets.
    let payload = deterministic_payload(4002, 1024 * 1024 + 513);
    let expected_len = payload.len();
    let expected_sha = sha256_bytes(&payload);

    let upload_midway = Arc::new(Notify::new());
    let upload_paused_ready = Arc::new(Notify::new());
    let download_midway = Arc::new(Notify::new());
    let download_paused_ready = Arc::new(Notify::new());

    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    set_socket_buf_sizes(&up_listener, 8 * 1024, 8 * 1024);
    let up_port = up_listener.local_addr().unwrap().port();

    let up_mid_srv = Arc::clone(&upload_midway);
    let up_ready_srv = Arc::clone(&upload_paused_ready);
    let up_task = tokio::spawn(async move {
        let (mut sock, _) = up_listener.accept().await.unwrap();
        set_socket_buf_sizes(&sock, 8 * 1024, 8 * 1024);

        // Read first >= 32 KiB, then stall reading so Gate saturates upstream send buffer.
        let mut received = Vec::with_capacity(expected_len);
        let mut tmp = [0u8; 8 * 1024];
        let mut signaled_midway = false;
        loop {
            let n = sock.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&tmp[..n]);
            if !signaled_midway && received.len() >= 32 * 1024 {
                signaled_midway = true;
                up_mid_srv.notify_one();
                // Wait until test enters `AuditPaused`, then drain socket while paused!
                up_ready_srv.notified().await;
            }
        }
        assert_eq!(received.len(), expected_len);
        assert_eq!(sha256_bytes(&received), expected_sha);

        // Echo full 1 MiB payload back downstream so test can also pause download mid-write.
        sock.write_all(&received).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port })
            .with_clock(Arc::new(SystemMonotonicClock::new())),
    );
    assert!(gate.permit(gate.clock().now_ns() + 60 * NS_PER_SEC, "ready"));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    let client = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    set_socket_buf_sizes(&client, 8 * 1024, 8 * 1024);
    let (mut cli_r, mut cli_w) = client.into_split();

    let payload_for_writer = payload.clone();
    let client_writer = tokio::spawn(async move {
        cli_w.write_all(&payload_for_writer).await.unwrap();
        cli_w.shutdown().await.unwrap();
    });

    let down_mid_cli = Arc::clone(&download_midway);
    let down_ready_cli = Arc::clone(&download_paused_ready);
    let client_reader = tokio::spawn(async move {
        let mut echoed = Vec::with_capacity(expected_len);
        let mut tmp = [0u8; 8 * 1024];
        let mut signaled_midway = false;
        loop {
            let n = cli_r.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            echoed.extend_from_slice(&tmp[..n]);
            if !signaled_midway && echoed.len() >= 32 * 1024 {
                signaled_midway = true;
                down_mid_cli.notify_one();
                // Wait until test enters `AuditPaused`, then drain socket while paused!
                down_ready_cli.notified().await;
            }
        }
        echoed
    });

    // --- Phase 1: Mid-partial-write `audit_pause` during UPLOAD ---
    tokio::time::timeout(Duration::from_secs(5), upload_midway.notified())
        .await
        .expect("upload should reach midway stall point");
    // Give Gate time to fill kernel send buffers and block in `NeedWrite`.
    tokio::time::sleep(Duration::from_millis(25)).await;

    assert!(
        gate.enter_audit_pause(
            gate.clock().now_ns() + 2 * NS_PER_SEC,
            "upload mid-partial-write audit pause",
        )
        .is_some()
    );
    let up_at_pause = gate.upload_bytes();
    assert!(
        up_at_pause > 0 && up_at_pause < expected_len as u64,
        "upload pause must occur strictly mid-stream (observed {up_at_pause}/{expected_len})"
    );
    // Let upstream drain the kernel receive buffer so Gate's upstream socket becomes
    // writable WHILE AuditPaused; Gate MUST write 0 user-space bytes during pause.
    upload_paused_ready.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gate.upload_bytes(),
        up_at_pause,
        "zero user-space upload bytes may be written during AuditPaused"
    );
    assert_eq!(gate.fast_state(), (0, FencePhase::AuditPaused));
    assert!(gate.resume_audit_pause(None));
    assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

    // --- Phase 2: Mid-partial-write `audit_pause` during DOWNLOAD ---
    tokio::time::timeout(Duration::from_secs(5), download_midway.notified())
        .await
        .expect("download should reach midway stall point");
    tokio::time::sleep(Duration::from_millis(25)).await;

    assert!(
        gate.enter_audit_pause(
            gate.clock().now_ns() + 2 * NS_PER_SEC,
            "download mid-partial-write audit pause",
        )
        .is_some()
    );
    let down_at_pause = gate.download_bytes();
    assert!(
        down_at_pause > 0 && down_at_pause < expected_len as u64,
        "download pause must occur strictly mid-stream (observed {down_at_pause}/{expected_len})"
    );
    download_paused_ready.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gate.download_bytes(),
        down_at_pause,
        "zero user-space download bytes may be written during AuditPaused"
    );
    assert_eq!(gate.fast_state(), (0, FencePhase::AuditPaused));
    assert!(gate.resume_audit_pause(None));
    assert_eq!(gate.fast_state(), (0, FencePhase::Permitted));

    tokio::time::timeout(Duration::from_secs(10), client_writer)
        .await
        .expect("client writer timed out")
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(10), client_reader)
        .await
        .expect("client reader timed out")
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), up_task)
        .await
        .expect("upstream task timed out")
        .unwrap();

    assert_eq!(echoed.len(), expected_len);
    assert_eq!(sha256_bytes(&echoed), expected_sha);
    assert_eq!(gate.upload_bytes(), expected_len as u64);
    assert_eq!(gate.download_bytes(), expected_len as u64);
    assert_eq!(gate.generation(), 0);

    gate.close("test_4b done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
}

// ---------------------------------------------------------------------------
// 5. Linearizable Revocation Under Load -> 0 Post-Revoke User-Space Writes
// ---------------------------------------------------------------------------

struct LinearizabilityTarget {
    revoked_returned: Arc<AtomicBool>,
    writes_before_revoke: AtomicUsize,
    writes_after_revoke: AtomicUsize,
}

impl LinearizabilityTarget {
    fn new(revoked_returned: Arc<AtomicBool>) -> Self {
        Self {
            revoked_returned,
            writes_before_revoke: AtomicUsize::new(0),
            writes_after_revoke: AtomicUsize::new(0),
        }
    }
}

impl FencedWriteTarget for LinearizabilityTarget {
    fn try_write_nonblocking(&self, buf: &[u8]) -> io::Result<usize> {
        if self.revoked_returned.load(Ordering::SeqCst) {
            self.writes_after_revoke.fetch_add(1, Ordering::SeqCst);
        }
        // Widen the in-flight syscall window inside `fence.read()` so the writer
        // (`block()` / `enter_audit_pause()`) genuinely contends with active readers.
        for _ in 0..64 {
            std::hint::spin_loop();
        }
        if self.revoked_returned.load(Ordering::SeqCst) {
            self.writes_after_revoke.fetch_add(1, Ordering::SeqCst);
        }
        self.writes_before_revoke.fetch_add(1, Ordering::Relaxed);
        Ok(buf.len().min(64))
    }

    fn shutdown_write_nonblocking(&self) -> io::Result<()> {
        if self.revoked_returned.load(Ordering::SeqCst) {
            self.writes_after_revoke.fetch_add(1, Ordering::SeqCst);
        }
        for _ in 0..32 {
            std::hint::spin_loop();
        }
        if self.revoked_returned.load(Ordering::SeqCst) {
            self.writes_after_revoke.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

#[test]
fn test_5a_linearizable_revocation_multithread_fence_zero_post_revoke_writes() {
    const READER_THREADS: usize = 16;

    let clock = Arc::new(VirtualClock::from_secs(1_000));
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain {
            port: EXTERNAL_UPSTREAM_PORT,
        })
        .with_clock(clock.clone()),
    );

    enum RevokeAction {
        Block,
        BlockIfGeneration,
        AuditPause,
        Close,
    }

    let rounds = [
        RevokeAction::Block,
        RevokeAction::Block,
        RevokeAction::BlockIfGeneration,
        RevokeAction::BlockIfGeneration,
        RevokeAction::AuditPause,
        RevokeAction::AuditPause,
        RevokeAction::Block,
        RevokeAction::Close,
    ];

    for (round_idx, action) in rounds.iter().enumerate() {
        let deadline = clock.now_ns() + 60 * NS_PER_SEC;
        assert!(gate.permit(deadline, format!("round-{round_idx}")));
        let active_gen = gate.generation();

        let revoked_returned = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let target = Arc::new(LinearizabilityTarget::new(Arc::clone(&revoked_returned)));
        let start_barrier = Arc::new(Barrier::new(READER_THREADS + 1));

        let mut threads = Vec::with_capacity(READER_THREADS);
        for tid in 0..READER_THREADS {
            let g = Arc::clone(&gate);
            let t = Arc::clone(&target);
            let s = Arc::clone(&stop);
            let b = Arc::clone(&start_barrier);
            let dir = if tid % 2 == 0 {
                Direction::Upload
            } else {
                Direction::Download
            };
            threads.push(std::thread::spawn(move || {
                b.wait();
                let mut iter = 0usize;
                while !s.load(Ordering::Relaxed) {
                    if iter % 16 == 15 {
                        let _ = g.fenced_shutdown_write(active_gen, t.as_ref());
                    } else {
                        let _ = g.fenced_try_write(active_gen, dir, t.as_ref(), b"stress-payload");
                    }
                    iter += 1;
                }
            }));
        }

        start_barrier.wait();

        // Wait until contending readers have executed writes under load before revoking.
        let wait_deadline_ns = monotonic_now_ns().saturating_add(2 * NS_PER_SEC);
        while target.writes_before_revoke.load(Ordering::Relaxed) < 200 {
            assert!(
                monotonic_now_ns() < wait_deadline_ns,
                "round {round_idx}: readers failed to execute writes before revoke"
            );
            std::thread::yield_now();
        }

        // Execute the linearizable fence transition and IMMEDIATELY flip observation flag.
        match action {
            RevokeAction::Block => {
                let next_gen = gate.block("hard block under contention");
                revoked_returned.store(true, Ordering::SeqCst);
                assert_eq!(next_gen, active_gen + 1);
            }
            RevokeAction::BlockIfGeneration => {
                let did_block = gate.block_if_generation(active_gen, "gen-fenced revoke");
                revoked_returned.store(true, Ordering::SeqCst);
                assert!(did_block);
                assert_eq!(gate.generation(), active_gen + 1);
            }
            RevokeAction::AuditPause => {
                let pause_id =
                    gate.enter_audit_pause(clock.now_ns() + RECHECK_LIMIT_NS, "audit pause");
                revoked_returned.store(true, Ordering::SeqCst);
                assert!(pause_id.is_some());
                assert_eq!(gate.generation(), active_gen);
            }
            RevokeAction::Close => {
                let next_gen = gate.close("permanent close under contention");
                revoked_returned.store(true, Ordering::SeqCst);
                assert_eq!(next_gen, active_gen + 1);
            }
        }

        // Keep all 16 threads hammering post-revoke to catch any late write leak.
        std::thread::sleep(Duration::from_millis(5));
        stop.store(true, Ordering::Release);
        for h in threads {
            h.join().expect("reader stress thread panicked");
        }

        assert_eq!(
            target.writes_after_revoke.load(Ordering::SeqCst),
            0,
            "round {round_idx}: ZERO user-space writes may execute after fence returns!"
        );

        // If this round was `AuditPause`, resume cleanly before the next round.
        if matches!(action, RevokeAction::AuditPause) {
            assert!(gate.resume_audit_pause(None));
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_5b_linearizable_revocation_128_active_streams_zero_post_revoke_bytes() {
    ensure_nofile_headroom(4_096);
    const ACTIVE_STREAMS: usize = 128;

    let stop_load = Arc::new(AtomicBool::new(false));
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_port = up_listener.local_addr().unwrap().port();

    let stop_up = Arc::clone(&stop_load);
    let up_accept = tokio::spawn(async move {
        while let Ok((mut sock, _)) = up_listener.accept().await {
            let stop = Arc::clone(&stop_up);
            tokio::spawn(async move {
                let _ = sock.set_nodelay(true);
                let mut buf = [0u8; 8 * 1024];
                while !stop.load(Ordering::Relaxed) {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: up_port })
            .with_clock(Arc::new(SystemMonotonicClock::new())),
    );
    assert!(gate.permit(
        gate.clock().now_ns() + 60 * NS_PER_SEC,
        "128-stream revocation load"
    ));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    let live_streams = Arc::new(AtomicUsize::new(0));
    let (blast_tx, blast_rx_template) = watch::channel(false);
    let mut client_handles = Vec::with_capacity(ACTIVE_STREAMS);

    // Ramp up in batches of 16 to avoid overflowing macOS `somaxconn = 128`.
    // Each stream verifies an end-to-end echo first, then parks on `blast_rx` so
    // all 128 streams enter full bidirectional load simultaneously without
    // starving connection ramp-up of later batches.
    for batch in 0..(ACTIVE_STREAMS / 16) {
        let mut batch_ready = Vec::with_capacity(16);
        for offset in 0..16 {
            let stream_idx = batch * 16 + offset;
            let live = Arc::clone(&live_streams);
            let stop = Arc::clone(&stop_load);
            let mut blast_rx = blast_rx_template.clone();
            let ready_notify = Arc::new(Notify::new());
            let ready_tx = Arc::clone(&ready_notify);
            batch_ready.push(ready_notify);

            client_handles.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
                let _ = stream.set_nodelay(true);

                // Prove end-to-end tunnel is active before counting as live.
                let ping = (stream_idx as u32).to_be_bytes();
                stream.write_all(&ping).await.unwrap();
                let mut pong = [0u8; 4];
                stream.read_exact(&mut pong).await.unwrap();
                assert_eq!(pong, ping);

                live.fetch_add(1, Ordering::AcqRel);
                ready_tx.notify_one();

                // Wait for all 128 streams to come online before blasting together.
                while !*blast_rx.borrow_and_update() {
                    if blast_rx.changed().await.is_err() {
                        return;
                    }
                }

                let (mut r, mut w) = stream.into_split();
                let stop_r = Arc::clone(&stop);
                let reader = tokio::spawn(async move {
                    let mut buf = [0u8; 8 * 1024];
                    while !stop_r.load(Ordering::Relaxed) {
                        match r.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                });

                let chunk = vec![(stream_idx & 0xff) as u8; 4 * 1024];
                while !stop.load(Ordering::Relaxed) {
                    if w.write_all(&chunk).await.is_err() {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
                let _ = reader.await;
            }));
        }
        for n in batch_ready {
            tokio::time::timeout(Duration::from_secs(5), n.notified())
                .await
                .expect("client batch should establish end-to-end echo");
        }
    }

    // Confirm all 128 streams are simultaneously active, then start full bidirectional load.
    wait_until(
        Duration::from_secs(5),
        || {
            live_streams.load(Ordering::Acquire) == ACTIVE_STREAMS
                && gate.active_connections() == ACTIVE_STREAMS
        },
        "all 128 streams established and active",
    )
    .await;
    let _ = blast_tx.send(true);

    wait_until(
        Duration::from_secs(10),
        || {
            gate.active_connections() == ACTIVE_STREAMS
                && gate.upload_bytes() >= 512 * 1024
                && gate.download_bytes() >= 512 * 1024
        },
        "all 128 streams actively moving >= 512 KiB bidirectional traffic",
    )
    .await;

    // Linearizable hard revocation while all 128 streams are hammering both directions!
    let new_gen = gate.block("linearizable revocation under 128-stream load");
    let up_at_revoke = gate.upload_bytes();
    let down_at_revoke = gate.download_bytes();
    assert_eq!(new_gen, 1);
    assert_eq!(gate.fast_state(), (1, FencePhase::Blocked));

    // Gate must proactively tear down all 128 streams while peers are still blasting.
    wait_until(
        Duration::from_secs(5),
        || gate.active_connections() == 0,
        "all 128 active streams close promptly on revocation",
    )
    .await;

    // Extra settle window to prove zero straggler user-space writes occur post-revoke.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        gate.upload_bytes(),
        up_at_revoke,
        "ZERO post-revoke user-space upload bytes permitted"
    );
    assert_eq!(
        gate.download_bytes(),
        down_at_revoke,
        "ZERO post-revoke user-space download bytes permitted"
    );
    assert_eq!(gate.active_connections(), 0);

    stop_load.store(true, Ordering::Release);
    tokio::time::timeout(Duration::from_secs(5), async {
        for h in client_handles {
            let _ = h.await;
        }
    })
    .await
    .expect("client stress tasks should exit after revocation");

    gate.close("test_5b done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
    up_accept.abort();
}

// ---------------------------------------------------------------------------
// 6. RouteAdmissionCoalescer: 50 Waiters = 1 Probe, 51st Triggers Fresh Probe
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_6a_coalescer_50_concurrent_waiters_single_probe_and_51st_fresh_probe() {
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
                let seq = calls.fetch_add(1, Ordering::SeqCst) + 1;
                probe_started.notify_one();
                allow_finish.notified().await;
                AdmissionVerdict::Admitted {
                    route_key: format!("probe-{seq}"),
                }
            }
        }))
    };

    let coalescer = Arc::new(RouteAdmissionCoalescer::with_timeout(
        probe,
        Duration::from_secs(5),
    ));

    // Poll all 50 concurrent waiters together before yielding on the single-threaded
    // runtime so all 50 register in the exact same `next_batch` slot before runner 1 starts.
    let waiter_futs: Vec<Pin<Box<dyn Future<Output = AdmissionVerdict> + Send>>> = (0..50)
        .map(|_| {
            let c = Arc::clone(&coalescer);
            Box::pin(async move { c.admit().await })
                as Pin<Box<dyn Future<Output = AdmissionVerdict> + Send>>
        })
        .collect();
    let batch_50_task = tokio::spawn(JoinAll::new(waiter_futs));

    // Probe #1 starts (`next_batch` was already cleared to `None` before check_route!).
    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("probe #1 should start for the 50 concurrent waiters");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "50 concurrent waiters must coalesce into exactly 1 live probe"
    );

    // 51st waiter arrives AFTER probe #1 has started -> MUST queue a fresh probe #2.
    let c51 = Arc::clone(&coalescer);
    let waiter_51 = tokio::spawn(async move { c51.admit().await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "probe #2 must stay serialized behind in-flight probe #1"
    );

    // Release probe #1 -> all 50 waiters receive `"probe-1"`.
    allow_finish.notify_one();
    let verdicts_50 = tokio::time::timeout(Duration::from_secs(2), batch_50_task)
        .await
        .expect("50-waiter batch should complete promptly")
        .unwrap();
    assert_eq!(verdicts_50.len(), 50);
    for (idx, verdict) in verdicts_50.into_iter().enumerate() {
        assert_eq!(
            verdict,
            AdmissionVerdict::Admitted {
                route_key: "probe-1".to_string()
            },
            "waiter {idx} should receive shared probe-1 verdict"
        );
    }

    // 51st waiter MUST trigger fresh probe #2!
    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("51st waiter must trigger fresh probe #2");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "51st waiter must invoke a second live probe"
    );

    allow_finish.notify_one();
    let verdict_51 = tokio::time::timeout(Duration::from_secs(2), waiter_51)
        .await
        .expect("51st waiter should complete")
        .unwrap();
    assert_eq!(
        verdict_51,
        AdmissionVerdict::Admitted {
            route_key: "probe-2".to_string()
        }
    );

    // Zero timed cache: a 52nd waiter arriving after probe #2 finishes triggers probe #3.
    let c52 = Arc::clone(&coalescer);
    let waiter_52 = tokio::spawn(async move { c52.admit().await });
    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("52nd waiter must trigger fresh probe #3 (zero timed cache)");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    allow_finish.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), waiter_52)
            .await
            .unwrap()
            .unwrap(),
        AdmissionVerdict::Admitted {
            route_key: "probe-3".to_string()
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn test_6b_coalescer_cancel_isolation_timeout_and_gate_rejection() {
    // Part 1: Multi-thread queued 50-waiter batch + aborting the batch creator does
    // NOT abort the live probe for the remaining 49 waiters; 51st triggers fresh probe.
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
                let seq = calls.fetch_add(1, Ordering::SeqCst) + 1;
                probe_started.notify_one();
                allow_finish.notified().await;
                AdmissionVerdict::Admitted {
                    route_key: format!("mt-probe-{seq}"),
                }
            }
        }))
    };

    let coalescer = Arc::new(RouteAdmissionCoalescer::with_timeout(
        probe,
        Duration::from_secs(5),
    ));

    // Hold `serial_lock` with priming probe #1 so all 50 waiters deterministically
    // coalesce into batch #2 even under multi-threaded scheduling.
    let c_prime = Arc::clone(&coalescer);
    let t_prime = tokio::spawn(async move { c_prime.admit().await });
    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("priming probe #1 should start");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Waiter #1 creates batch #2 and spawns runner #2; we will abort it!
    let creator_entered = Arc::new(AtomicUsize::new(0));
    let c_creator = Arc::clone(&coalescer);
    let creator_flag = Arc::clone(&creator_entered);
    let t_creator = tokio::spawn(async move {
        creator_flag.fetch_add(1, Ordering::Release);
        c_creator.admit().await
    });
    wait_until(
        Duration::from_secs(2),
        || creator_entered.load(Ordering::Acquire) == 1,
        "batch creator entered admit()",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(10)).await;

    // Remaining 49 concurrent waiters join batch #2.
    let others_entered = Arc::new(AtomicUsize::new(0));
    let mut survivors = Vec::with_capacity(49);
    for _ in 0..49 {
        let c = Arc::clone(&coalescer);
        let entered = Arc::clone(&others_entered);
        survivors.push(tokio::spawn(async move {
            entered.fetch_add(1, Ordering::Release);
            c.admit().await
        }));
    }
    wait_until(
        Duration::from_secs(2),
        || others_entered.load(Ordering::Acquire) == 49,
        "all 49 surviving waiters entered admit()",
    )
    .await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Abort the batch creator before probe #2 even starts.
    t_creator.abort();
    let _ = t_creator.await;

    // Release priming probe #1 -> runner #2 starts probe #2 for the 49 survivors.
    allow_finish.notify_one();
    assert_eq!(
        t_prime.await.unwrap(),
        AdmissionVerdict::Admitted {
            route_key: "mt-probe-1".to_string()
        }
    );

    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("batch #2 probe should start despite creator cancellation");
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 51st caller arrives after probe #2 started -> must trigger fresh probe #3.
    let c51 = Arc::clone(&coalescer);
    let t51 = tokio::spawn(async move { c51.admit().await });
    tokio::time::sleep(Duration::from_millis(15)).await;

    allow_finish.notify_one();
    for h in survivors {
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), h)
                .await
                .unwrap()
                .unwrap(),
            AdmissionVerdict::Admitted {
                route_key: "mt-probe-2".to_string()
            }
        );
    }

    tokio::time::timeout(Duration::from_secs(2), probe_started.notified())
        .await
        .expect("51st waiter must start fresh probe #3");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    allow_finish.notify_one();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), t51)
            .await
            .unwrap()
            .unwrap(),
        AdmissionVerdict::Admitted {
            route_key: "mt-probe-3".to_string()
        }
    );

    // Part 2: Probe timeout fails closed to `AdmissionVerdict::Rejected`.
    let slow_probe = Arc::new(FnRouteProbe(|| async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        AdmissionVerdict::Admitted {
            route_key: "too-late".to_string(),
        }
    }));
    let timeout_coalescer =
        RouteAdmissionCoalescer::with_timeout(slow_probe, Duration::from_millis(40));
    let timeout_verdict = timeout_coalescer.admit().await;
    assert!(
        matches!(timeout_verdict, AdmissionVerdict::Rejected { .. }),
        "timed-out route probe must reject fail-closed, got {timeout_verdict:?}"
    );

    // Part 3: Rejected admission in Gate revokes `conn_gen` via `block_if_generation`
    // and closes the accepted client with EOF without dialing upstream.
    let reject_probe = Arc::new(FnRouteProbe(|| async {
        AdmissionVerdict::Rejected {
            reason: "route drift detected".to_string(),
            detail: "controller leaf changed".to_string(),
        }
    }));
    let reject_coalescer = Arc::new(RouteAdmissionCoalescer::new(reject_probe));

    let dummy_up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dummy_port = dummy_up.local_addr().unwrap().port();
    let gate = Gate::new(
        GateConfig::new(UpstreamMode::ExternalPlain { port: dummy_port })
            .with_coalescer(reject_coalescer),
    );
    assert!(gate.permit(gate.clock().now_ns() + 30 * NS_PER_SEC, "ready"));

    let gw_listener = Gate::bind_loopback(0).await.unwrap();
    let gw_port = gw_listener.local_addr().unwrap().port();
    let gw_task = tokio::spawn(Arc::clone(&gate).serve_listener(gw_listener));

    let mut cli = TcpStream::connect(("127.0.0.1", gw_port)).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(2), cli.read(&mut buf))
        .await
        .expect("rejected admission should close client promptly")
        .unwrap();
    assert_eq!(n, 0);

    wait_until(
        Duration::from_secs(2),
        || gate.fast_state() == (1, FencePhase::Blocked),
        "rejected coalescer verdict revokes generation 0 -> 1",
    )
    .await;

    gate.close("test_6b done");
    tokio::time::timeout(Duration::from_secs(2), gw_task)
        .await
        .expect("listener should shut down on close")
        .unwrap()
        .unwrap();
}
