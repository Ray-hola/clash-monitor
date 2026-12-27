//! Cache only parsed listener fields. Every check still validates the live proxy graph.
use crate::net::Result;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{Arc, Mutex},
};

const LIMIT: u64 = 2 * 1024 * 1024;
const CHANGED: &str = "检测期间 Clash 专用入口配置发生变化";
const UNREADABLE: &str = "无法读取 Clash 入口配置";
static CACHE: Mutex<Option<Arc<Snapshot>>> = Mutex::new(None);

#[derive(PartialEq)]
struct Stamp(u64, u64, u64, i64, i64, i64, i64);

fn stamp(m: Metadata) -> Result<Stamp> {
    if !m.is_file() {
        return Err(UNREADABLE.into());
    }
    if m.len() > LIMIT {
        return Err("Clash 配置过大".into());
    }
    Ok(Stamp(
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

// An open descriptor pins the inode. Vnode notifications catch in-place rewrites
// even when size and timestamp match. A failed watch disables reuse.
#[cfg(target_os = "macos")]
mod vnode {
    use std::{
        fs::File,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        ptr,
        sync::atomic::{AtomicBool, Ordering},
    };
    pub struct Watch {
        queue: OwnedFd,
        changed: AtomicBool,
    }
    impl Watch {
        pub fn new(file: &File) -> Option<Self> {
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return None;
            }
            // SAFETY: kqueue returned a new descriptor owned solely by this watch.
            let queue = unsafe { OwnedFd::from_raw_fd(fd) };
            let event = libc::kevent64_s {
                ident: file.as_raw_fd() as u64,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_ENABLE,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_DELETE
                    | libc::NOTE_LINK
                    | libc::NOTE_RENAME
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_REVOKE,
                data: 0,
                udata: 0,
                ext: [0; 2],
            };
            // SAFETY: one valid change, no output array or retained user pointers.
            if unsafe { libc::kevent64(fd, &event, 1, ptr::null_mut(), 0, 0, ptr::null()) } != 0 {
                return None;
            }
            Some(Self {
                queue,
                changed: AtomicBool::new(false),
            })
        }

        pub fn unchanged(&self) -> bool {
            const KEVENT_FLAG_IMMEDIATE: u32 = 0x1; // Darwin sys/event.h
            let mut event = std::mem::MaybeUninit::uninit();
            // SAFETY: zero changes, room for one event; its contents are not read.
            let n = unsafe {
                libc::kevent64(
                    self.queue.as_raw_fd(),
                    ptr::null(),
                    0,
                    event.as_mut_ptr(),
                    1,
                    KEVENT_FLAG_IMMEDIATE,
                    ptr::null(),
                )
            };
            if n != 0 {
                self.changed.store(true, Ordering::Release);
            }
            !self.changed.load(Ordering::Acquire)
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod vnode {
    pub struct Watch;
    impl Watch {
        pub fn new(_: &std::fs::File) -> Option<Self> {
            None
        }
        pub fn unchanged(&self) -> bool {
            false
        }
    }
}

pub struct Snapshot {
    watch: Option<vnode::Watch>,
    _file: File,
    stamp: Stamp,
    digest: [u8; 32],
    managed: bool,
    pub entries: Value,
}

impl Snapshot {
    fn unchanged(&self, path: &Path) -> Result<bool> {
        Ok(
            self.stamp == stamp(fs::metadata(path).map_err(|_| UNREADABLE)?)?
                && !self.watch.as_ref().is_some_and(|w| !w.unchanged()),
        )
    }

    pub fn verify(&self, path: &Path) -> Result<()> {
        // An identical replacement during the live controller request is safe
        // only after re-reading the whole profile under a new file watch.
        if !self.unchanged(path)? && load(path, self.managed)?.digest != self.digest {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

pub fn load(path: &Path, managed: bool) -> Result<Arc<Snapshot>> {
    let mut cache = CACHE.lock().map_err(|_| "无法确认入口配置状态")?;
    if let Some(previous) = cache.as_ref() {
        if previous.managed == managed && previous.watch.is_some() && previous.unchanged(path)? {
            return Ok(Arc::clone(previous));
        }
    }
    *cache = None;
    let mut snapshot = read_snapshot(path, managed)?;
    if !snapshot.unchanged(path)? {
        let next = read_snapshot(path, managed)?;
        if next.digest != snapshot.digest || !next.unchanged(path)? {
            return Err(CHANGED.into());
        }
        snapshot = next;
    }
    if snapshot.watch.is_some() {
        *cache = Some(snapshot.clone());
    }
    Ok(snapshot)
}

fn read_snapshot(path: &Path, managed: bool) -> Result<Arc<Snapshot>> {
    let file = File::open(path).map_err(|_| UNREADABLE)?;
    let watch = vnode::Watch::new(&file);
    let initial = stamp(file.metadata().map_err(|_| UNREADABLE)?)?;
    let mut data = Vec::with_capacity(initial.2 as usize);
    (&file)
        .take(LIMIT + 1)
        .read_to_end(&mut data)
        .map_err(|_| UNREADABLE)?;
    if data.len() as u64 != initial.2 {
        return Err(CHANGED.into());
    }
    let mut config: Value = serde_yaml::from_slice(&data).map_err(|_| "Clash 入口配置格式无效")?;
    let entries = if managed {
        config
    } else {
        config
            .get_mut("listeners")
            .ok_or("缺少专用监听配置")?
            .take()
    };
    // Never keep unrelated configuration, endpoints, or credentials in the cache.
    let entries = Value::Array(
        entries
            .as_array()
            .ok_or("缺少专用监听配置")?
            .iter()
            .map(|entry| {
                serde_json::json!({
                    "port": entry["port"], "listen": entry["listen"],
                    "type": entry["type"], "proxy": entry["proxy"]
                })
            })
            .collect(),
    );
    Ok(Arc::new(Snapshot {
        watch,
        _file: file,
        stamp: initial,
        digest: Sha256::digest(&data).into(),
        managed,
        entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net;
    use serde_json::json;
    const GOOD: &str = "listeners:\n  - {port: 7893, type: mixed, listen: 127.0.0.1, proxy: node, password: unused}\n";

    #[test]
    fn identical_rewrite_preserves_result_but_same_listener_new_endpoint_revokes_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let config = format!("{GOOD}proxies: [{{name: node, server: a.example}}]\n");
        fs::write(&path, &config).unwrap();
        let first = load(&path, false).unwrap();
        fs::write(&path, &config).unwrap();
        first.verify(&path).unwrap();
        let next = dir.path().join("replacement");
        fs::write(&next, &config).unwrap();
        fs::rename(next, &path).unwrap();
        first.verify(&path).unwrap();
        fs::write(&path, config.replace("a.example", "b.example")).unwrap();
        assert!(first.verify(&path).is_err());
        let changed = load(&path, false).unwrap();
        assert_eq!(changed.entries, first.entries);
        assert_ne!(changed.digest, first.digest);
    }

    #[test]
    fn changes_revoke_cached_entries_and_old_results() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.yaml");
        fs::write(&file, GOOD).unwrap();
        let first = load(&file, false).unwrap();
        assert!(!first.entries.to_string().contains("unused"));
        let good = json!({"node":{"type":"Vless"}});
        net::validate_entry(&first.entries, &good).unwrap();
        assert!(net::validate_entry(
            &load(&file, false).unwrap().entries,
            &json!({"node":{"type":"Direct"}})
        )
        .is_err());
        fs::write(&file, GOOD.replace("7893", "7894")).unwrap();
        assert!(first.verify(&file).is_err());
        let second = load(&file, false).unwrap();
        assert!(net::validate_entry(&second.entries, &good).is_err());
        let replacement = dir.path().join("replacement");
        fs::write(&replacement, GOOD).unwrap();
        fs::rename(replacement, &file).unwrap();
        assert!(second.verify(&file).is_err());
        net::validate_entry(&load(&file, false).unwrap().entries, &good).unwrap();
        assert!(load(&file, true).is_err());
        fs::write(&file, "[").unwrap();
        assert!(load(&file, false).is_err());
        fs::write(&file, vec![b' '; LIMIT as usize + 1]).unwrap();
        assert!(load(&file, false).is_err());
        fs::remove_file(&file).unwrap();
        assert!(load(&file, false).is_err());
    }

    #[test]
    #[ignore = "release benchmark, run separately"]
    fn benchmark_unchanged_listeners() {
        use std::{hint::black_box, time::Instant};
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.yaml");
        for (count, nodes) in [(150, 0), (4000, 0), (50000, 0), (150, 15000)] {
            let mut data = format!("{GOOD}rules:\n");
            for i in 0..count {
                data.push_str(&format!("  - DOMAIN,site{i}.example,node\n"));
            }
            if nodes > 0 {
                data.push_str("proxies:\n");
                for i in 0..nodes {
                    data.push_str(&format!("  - {{name: n{i}, type: http, server: host{i}.example, port: 443, tls: true, udp: false}}\n"));
                }
            }
            let size = data.len();
            fs::write(&file, data).unwrap();
            let proxies = json!({"node":{"type":"Vless"}});
            let uncached = || {
                let bytes = fs::read(&file).unwrap();
                assert!(bytes.len() <= LIMIT as usize);
                let config: Value = serde_yaml::from_slice(&bytes).unwrap();
                net::validate_entry(&config["listeners"], black_box(&proxies)).unwrap();
            };
            let cached = || {
                let snapshot = load(&file, false).unwrap();
                net::validate_entry(&snapshot.entries, black_box(&proxies)).unwrap();
                snapshot.verify(&file).unwrap();
            };
            fn median_us(f: impl Fn(), n: usize) -> f64 {
                let mut times = Vec::new();
                for _ in 0..7 {
                    let start = Instant::now();
                    for _ in 0..n {
                        f();
                    }
                    times.push(start.elapsed().as_nanos());
                }
                times.sort();
                times[3] as f64 / n as f64 / 1000.0
            }
            cached();
            let baseline = median_us(uncached, if size < 5000 { 50 } else { 2 });
            let optimized = median_us(cached, 1000);
            println!("bytes={size} rules={count} nodes={nodes} baseline_us={baseline:.3} optimized_us={optimized:.3} ratio={:.1}", baseline/optimized);
        }
    }
}
