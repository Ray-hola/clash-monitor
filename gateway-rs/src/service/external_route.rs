//! External selector recovery. Reading a shared fallback never authorizes
//! writes to the pool, GLOBAL, or the individual nodes.
use super::*;

const INVALID: &str = "Clash 专用代理路径校验失败";
const FIXED: &str = "专用入口回到固定节点 · 等待复核自动组";
const CHANGED: &str = "复查期间代理路径已变化，等待重新核验";
const RESTORED: &str = "已恢复可信自动组，等待重新核验出口";
const CONFIG_REWRITTEN: &str = "复查期间配置重写，暂不切换";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
}

fn read_config_with_stamp(
    path: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, FileStamp, String), &'static str> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| INVALID)?;
    let meta = file.metadata().map_err(|_| INVALID)?;
    if !meta.file_type().is_file() || meta.size() == 0 || meta.size() > max_bytes as u64 {
        return Err(INVALID);
    }
    let stamp = FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    };
    let mut buf = Vec::with_capacity(meta.size() as usize);
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|_| INVALID)?;
    if buf.len() > max_bytes {
        return Err(INVALID);
    }
    let digest = digest_sha256_hex(&buf);
    Ok((buf, stamp, digest))
}

struct Observation {
    key: String,
    group: String,
    leaf: String,
    protocol: String,
    view: Option<ObservedFailoverView>,
    global: Option<String>,
    can_restore: bool,
    tun: String,
    controller: PathBuf,
}

impl Observation {
    fn matches(&self, pin: Option<&str>) -> bool {
        match pin {
            Some(digest) => self
                .view
                .as_ref()
                .is_some_and(|v| ct_eq_slices(v.digest_v2.as_bytes(), digest.as_bytes())),
            None => true,
        }
    }

    fn automatic(&self) -> bool {
        self.view
            .as_ref()
            .is_none_or(ObservedFailoverView::automatic)
    }
}

// The controller graph and the same YAML bytes must supply both the listener
// and the digest. Never infer trust from the displayed node name or latency.
fn candidate(
    group: &str,
    proxies: &BTreeMap<String, ControllerProxyEntry>,
    yaml: &[u8],
) -> Result<Option<(ExternalFailoverCandidate, String)>, &'static str> {
    if group.is_empty() || group == "." || group == ".." {
        return Err(FAILOVER_INVALID_NOTE);
    }
    let root = &proxies[group];
    let mut pools = root
        .all
        .iter()
        .filter_map(|k| proxies.get(k))
        .filter(|p| p.kind.eq_ignore_ascii_case("fallback"));
    let Some(pool) = pools.next() else {
        return Ok(None);
    };
    if pools.next().is_some()
        || !root.kind.eq_ignore_ascii_case("selector")
        || root.dialer_proxy.is_some()
        || pool.dialer_proxy.is_some()
        || root
            .now
            .as_ref()
            .is_none_or(|n| n != &pool.name && !pool.all.contains(n))
        || pool
            .now
            .as_deref()
            .is_none_or(|n| !pool.all.iter().any(|m| m == n))
    {
        return Err(FAILOVER_INVALID_NOTE);
    }
    let mut seen = HashSet::with_capacity(pool.all.len());
    let mut members = Vec::with_capacity(pool.all.len());
    for name in &pool.all {
        if name.is_empty() || name == "." || name == ".." || !seen.insert(name.as_str()) {
            return Err(FAILOVER_INVALID_NOTE);
        }
        members.push(name.as_str());
    }
    let cand = ExternalFailoverCandidate::from_yaml_bytes(
        yaml,
        group,
        &pool.name,
        pool.test_url.as_deref().unwrap_or_default(),
        &members,
    )
    .map_err(|_| FAILOVER_INVALID_NOTE)?;
    for (name, definition) in members.iter().zip(&cand.ordered_members) {
        let leaf = proxies.get(*name).ok_or(FAILOVER_INVALID_NOTE)?;
        if !leaf.is_leaf()
            || leaf.dialer_proxy.is_some()
            || leaf.provider_name.is_some()
            || definition
                .get("type")
                .and_then(|v| v.as_str())
                .is_none_or(|kind| !kind.eq_ignore_ascii_case(&leaf.kind))
        {
            return Err(FAILOVER_INVALID_NOTE);
        }
    }
    let digest = cand
        .validate_and_digest_v2()
        .map_err(|_| FAILOVER_INVALID_NOTE)?;
    Ok(Some((cand, digest)))
}

async fn observe(backend: &GatewayBackend, migrate: bool) -> Result<Observation, &'static str> {
    let controller = backend
        .config
        .find_external_controller_socket()
        .ok_or(INVALID)?;
    let cfg_path = backend.config.resolved_external_config_path();
    let (yaml, stamp_before, digest_before) =
        read_config_with_stamp(&cfg_path, 2 * 1024 * 1024)?;
    let client = UnixHttpClient::new(controller.clone());
    // Re-read the pair only on a timeout, never on an invalid graph, and
    // never retry a write. No lease is renewed by this read.
    let read = || async { Ok((client.get_configs().await?, client.get_proxies().await?)) };
    let (cfg, proxies) = tokio::time::timeout(Duration::from_millis(1100), async {
        match read().await {
            Err(MihomoError::Timeout(_)) => read().await,
            result => result,
        }
    })
    .await
    .map_err(|_| "专用入口复核超时")?
    .map_err(|_| INVALID)?;
    let tun = cfg
        .tun_device
        .filter(|device| {
            cfg.tun_enable
                && cfg.tun_auto_route
                && device.starts_with("utun")
                && device.len() > 4
                && device[4..].bytes().all(|b| b.is_ascii_digit())
        })
        .ok_or("Clash 未启用 TUN 或自动路由")?;
    let (_, stamp_after, digest_after) =
        read_config_with_stamp(&cfg_path, 2 * 1024 * 1024).map_err(|_| CONFIG_REWRITTEN)?;
    if stamp_after != stamp_before || digest_after != digest_before {
        return Err(CONFIG_REWRITTEN);
    }
    let listeners = extract_external_listeners_from_yaml(&yaml).map_err(|_| INVALID)?;
    let raw = proxies
        .iter()
        .map(|(name, p)| {
            (
                name.clone(),
                json!({
                    "type":p.kind,"now":p.now,"all":p.all,"dialer-proxy":p.dialer_proxy,
                }),
            )
        })
        .collect();
    let port = backend.config.external_upstream_port;
    let group = validate_external_entry(&listeners, &raw, port).map_err(|_| INVALID)?;
    let mut chain = vec![group.as_str()];
    let mut leaf = &proxies[&group];
    while !leaf.all.is_empty() {
        let next = leaf.now.as_deref().ok_or(INVALID)?;
        if chain.contains(&next) {
            return Err(INVALID);
        }
        chain.push(next);
        leaf = proxies.get(next).ok_or(INVALID)?;
    }
    let key = digest_sha256_hex(json!([port, chain]).to_string().as_bytes());
    // Existing unregistered automatic routes may use providers or a different
    // pool size. They remain observable but cannot authorize a restore. A
    // registered pin always requires a complete, matching view (including V1).
    let root = &proxies[&group];
    let automatic_pool = root
        .all
        .iter()
        .find(|m| {
            proxies
                .get(*m)
                .is_some_and(|p| p.kind.eq_ignore_ascii_case("fallback"))
        })
        .is_some_and(|pool| root.now.as_ref() == Some(pool));
    let cand = match candidate(&group, &proxies, &yaml) {
        Err(_) if automatic_pool => None,
        result => result?,
    };
    let mut can_restore = false;
    let view = if let Some((c, digest_v2)) = &cand {
        let pool = &proxies[&c.fallback_group];
        let selected = proxies[&group].now.clone().ok_or(INVALID)?;
        let isolated =
            is_external_group_isolated(&group, Some(&pool.name), &proxies, &listeners, &cfg.mode);
        can_restore = isolated
            || external_selector_is_private(
                &group,
                Some(&pool.name),
                &proxies,
                &listeners,
                &cfg.mode,
                true,
            );
        Some(ObservedFailoverView {
            group: group.clone(),
            fallback_group: pool.name.clone(),
            members: pool.all.clone(),
            selected,
            active: leaf.name.clone(),
            test_url: c.test_url.clone(),
            digest_v2: digest_v2.clone(),
            isolated,
            healthy_backups: pool
                .all
                .iter()
                .filter(|m| *m != &leaf.name && proxies[*m].alive == Some(true))
                .count(),
            total_backups: pool.all.len().saturating_sub(1),
        })
    } else {
        None
    };

    if migrate {
        migrate_legacy_pin(backend, cand.map(|(c, _)| c)).await?;
    }
    Ok(Observation {
        key,
        group,
        leaf: leaf.name.clone(),
        protocol: leaf.kind.to_ascii_lowercase(),
        view,
        global: proxies.get("GLOBAL").and_then(|g| g.now.clone()),
        can_restore,
        tun,
        controller,
    })
}

// Only an exact V1 match can register the corresponding V2 digest. The
// existing pin store refuses damaged V2 records and never falls back to V1.
async fn migrate_legacy_pin(
    backend: &GatewayBackend,
    cand: Option<ExternalFailoverCandidate>,
) -> Result<(), &'static str> {
    let dir = &backend.config.support_dir;
    {
        let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
        if st.policy.config().route_pin.is_some() || st.mode != ProxyMode::ExternalTun {
            return Ok(());
        }
    }
    match fs::symlink_metadata(dir.join(crate::mihomo::EXTERNAL_PIN_V1_FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(FAILOVER_INVALID_NOTE),
        Ok(_) => {}
    }
    let _lock = backend.config_io_lock.lock().await;
    if backend.current_mode() != ProxyMode::ExternalTun {
        return Err(CHANGED);
    }
    let store = PinStore::new(dir);
    let pin =
        tokio::task::spawn_blocking(move || store.migrate_or_read_external_pin(cand.as_ref()))
            .await
            .map_err(|_| FAILOVER_INVALID_NOTE)?
            .map_err(|_| FAILOVER_INVALID_NOTE)?;
    let digest = pin.digest_v2().ok_or(FAILOVER_INVALID_NOTE)?.to_owned();
    let now = backend.clock.now_ns();
    let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
    if st.policy.closed() || st.mode != ProxyMode::ExternalTun {
        return Err(CHANGED);
    }
    st.cached_external_pin = Some(digest.clone());
    st.rebuild_policy_fail_closed(
        now,
        ProxyMode::ExternalTun,
        Some(digest),
        true,
        &backend.config,
    );
    sync_gate_from_policy(&st.policy, &backend.gate, now);
    Ok(())
}

pub(super) async fn admission(
    backend: &GatewayBackend,
    expected: Option<String>,
) -> AdmissionVerdict {
    if let Ok(obs) = observe(backend, false).await {
        let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
        if st.mode == ProxyMode::ExternalTun
            && obs.tun == st.policy.tun_device()
            && obs.automatic()
            && expected.as_ref() == Some(&obs.key)
            && expected == st.active_route_key
            && obs.matches(st.policy.config().route_pin.as_deref())
        {
            return AdmissionVerdict::Admitted { route_key: obs.key };
        }
    }
    AdmissionVerdict::Rejected {
        reason: INVALID.into(),
        detail: CHANGED.into(),
    }
}

async fn restore(
    backend: &GatewayBackend,
    prior: &Observation,
    pin: &str,
) -> Result<(), &'static str> {
    let _lock = backend.config_io_lock.lock().await;
    restore_locked(backend, prior, pin).await
}

async fn restore_locked(
    backend: &GatewayBackend,
    prior: &Observation,
    pin: &str,
) -> Result<(), &'static str> {
    let generation = backend.current_generation();
    let fresh = observe(backend, false).await?;
    if !fresh.can_restore || fresh.global != prior.global {
        return Err(FAILOVER_UNSHARED_NOTE);
    }
    if fresh.controller != prior.controller
        || fresh.key != prior.key
        || fresh.automatic()
        || !fresh.matches(Some(pin))
        || fresh.tun != prior.tun
        || PinStore::new(&backend.config.support_dir)
            .read_v2_pin(ProxyMode::ExternalTun)
            .map_err(|_| FAILOVER_INVALID_NOTE)?
            .as_deref()
            != Some(pin)
    {
        return Err(CHANGED);
    }
    let view = fresh.view.as_ref().ok_or(FAILOVER_INVALID_NOTE)?;
    {
        let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
        if st.effective_generation() != generation
            || !st.rechecking_pool
            || !st.policy.recheck_context_valid_ns(backend.clock.now_ns())
            || st.policy.config().route_pin.as_deref() != Some(pin)
            || fresh.tun != st.policy.tun_device()
            || backend.gate.phase() != FencePhase::Blocked
        {
            return Err(CHANGED);
        }
    }
    UnixHttpClient::new(fresh.controller.clone())
        .put_select(&view.group, &view.fallback_group)
        .await
        .map_err(|_| "专用入口恢复请求未确认")?;
    let after = observe(backend, false).await?;
    if !after.automatic()
        || !after.matches(Some(pin))
        || !after.can_restore
        || after.global != fresh.global
        || after.controller != fresh.controller
        || after.tun != fresh.tun
    {
        return Err("自动切换组恢复未确认");
    }
    // Never admit or reuse the old route here. A subsequent normal observation
    // must establish a route before fresh VPN and HTTPS probes can run.
    Ok(())
}

/// Active leaf delay recheck on external `transport_failure` (matches `failover.py::maintain`).
///
/// Strictly forbids probing leaves whenever `!view.isolated` (including `GLOBAL -> fallback`),
/// never writes `put_select` for automatic groups, and re-validates context before each leaf probe.
pub(super) async fn recheck_external_pool_on_transport_failure(backend: &GatewayBackend) {
    let pin = {
        let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
        if st.mode != ProxyMode::ExternalTun || st.policy.closed() || st.route_view.is_none() {
            return;
        }
        let Some(pin) = st.policy.config().route_pin.clone() else {
            return;
        };
        pin
    };
    if !backend.try_begin_recheck_pool(true) {
        return;
    }
    let note = {
        let _lock = backend.config_io_lock.lock().await;
        recheck_external_pool_locked(backend, &pin).await
    };
    backend.finish_recheck_pool(note.into());
}

async fn recheck_external_pool_locked(backend: &GatewayBackend, pin: &str) -> &'static str {
    let generation = backend.current_generation();
    let fresh = match observe(backend, false).await {
        Ok(obs) => obs,
        Err(msg) => return msg,
    };
    if !fresh.matches(Some(pin))
        || PinStore::new(&backend.config.support_dir)
            .read_v2_pin(ProxyMode::ExternalTun)
            .ok()
            .flatten()
            .as_deref()
            != Some(pin)
    {
        return FAILOVER_INVALID_NOTE;
    }
    if !fresh.automatic() {
        return match restore_locked(backend, &fresh, pin).await {
            Ok(()) => RESTORED,
            Err(msg) => msg,
        };
    }
    let Some(view) = fresh.view.as_ref() else {
        return FAILOVER_INVALID_NOTE;
    };
    // Shared fallback (including `GLOBAL -> fallback`) is strictly read-only for active probing.
    if !view.isolated {
        return FAILOVER_UNSHARED_NOTE;
    }
    if !TEST_URLS.contains(&view.test_url.as_str()) {
        return "沿用代理组自身的定期检测";
    }
    let expected_selected = view.selected.clone();
    let test_url = view.test_url.clone();
    let mut probe_order = Vec::with_capacity(view.members.len());
    probe_order.push(view.active.clone());
    for member in &view.members {
        if member != &view.active {
            probe_order.push(member.clone());
        }
    }
    let client = UnixHttpClient::new(fresh.controller.clone());
    for leaf in probe_order {
        let ok_ctx = {
            let st = backend.state.read().unwrap_or_else(|e| e.into_inner());
            st.effective_generation() == generation
                && st.rechecking_pool
                && st.policy.recheck_context_valid_ns(backend.clock.now_ns())
                && st.policy.config().route_pin.as_deref() == Some(pin)
                && fresh.tun == st.policy.tun_device()
                && backend.gate.phase() == FencePhase::Blocked
        };
        if !ok_ctx {
            return CHANGED;
        }
        let check = match observe(backend, false).await {
            Ok(obs) => obs,
            Err(msg) => return msg,
        };
        let Some(check_view) = check.view.as_ref() else {
            return FAILOVER_INVALID_NOTE;
        };
        if !check_view.isolated {
            return FAILOVER_UNSHARED_NOTE;
        }
        if check.controller != fresh.controller
            || check.tun != fresh.tun
            || !check.matches(Some(pin))
            || check_view.selected != expected_selected
        {
            return CHANGED;
        }
        if client
            .get_leaf_delay(&leaf, &test_url, 3500, Duration::from_secs(4))
            .await
            .is_ok_and(|d| d > 0)
        {
            return "可信节点测速有响应，等待出口和 HTTPS 复核";
        }
    }
    "可信节点测速均未确认，保持阻断并继续复查"
}

pub(super) async fn poll_external_route_once(backend: &GatewayBackend) {
    let result = observe(backend, true).await;
    let now = backend.clock.now_ns();
    let (obs, pin) = {
        let mut st = backend.state.write().unwrap_or_else(|e| e.into_inner());
        if st.mode != ProxyMode::ExternalTun || st.policy.closed() {
            return;
        }
        let pin = st.policy.config().route_pin.clone();
        let obs = result.as_ref().ok();
        let tun_changed =
            obs.is_some_and(|o| st.policy.tun_current_ns(now) && o.tun != st.policy.tun_device());
        let valid = !tun_changed && obs.is_some_and(|o| o.matches(pin.as_deref()));
        let automatic = obs.is_some_and(Observation::automatic);
        let note = match &result {
            Err(msg) => *msg,
            Ok(_) if tun_changed => "TUN 设备已变化，等待重新核验",
            Ok(_) if !valid => FAILOVER_INVALID_NOTE,
            Ok(o) if !automatic && !o.can_restore => FAILOVER_UNSHARED_NOTE,
            Ok(_) if !automatic => FIXED,
            Ok(_) => "",
        };
        let route = obs.filter(|_| valid && automatic).map(|o| o.key.clone());
        let wake = route.is_some() && st.active_route_key != route;
        st.selected_group = obs.map(|o| o.group.clone());
        st.selected_leaf = obs.map(|o| o.leaf.clone());
        st.selected_protocol = obs.map(|o| o.protocol.clone());
        st.active_route_key = route.clone();
        st.selection_mode = if obs.is_some_and(|o| o.view.is_some()) && automatic {
            ProxySelectionMode::Automatic
        } else {
            ProxySelectionMode::Manual
        };
        st.route_view = obs.and_then(|o| o.view.clone());
        if !note.is_empty() {
            if note != FIXED || st.route_note.is_empty() || st.route_note == RESTORED {
                st.route_note = note.into();
            }
        } else if (wake && st.route_note != RESTORED)
            || (st.policy.ready() && st.route_note == RESTORED)
        {
            st.route_note.clear();
        }
        st.policy.step_ns(
            now,
            Event::RouteChange {
                route_key: route,
                digest_changed: !valid,
                automatic,
                reason: (!note.is_empty()).then(|| note.to_string()),
            },
        );
        sync_gate_from_policy(&st.policy, &backend.gate, now);
        if wake {
            backend.vpn_wake.notify_one();
        }
        let (Ok(obs), Some(pin)) = (result, pin) else {
            return;
        };
        if !valid || automatic || !obs.can_restore {
            return;
        }
        (obs, pin)
    };
    if backend.try_begin_recheck_pool(true) {
        let note = restore(backend, &obs, &pin).await.err().unwrap_or(RESTORED);
        backend.finish_recheck_pool(note.into());
    }
}
