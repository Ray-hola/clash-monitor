//! Persistent IP hygiene lifecycle ledger, quarantine cooldown guard, and
//! official geo-correction dossier generator (`ip_hygiene`).
//!
//! Security & operational invariants:
//! - Atomic persistence (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW`, fsync, atomic rename)
//!   at `<support_dir>/managed/ip-hygiene.json` with strict parent-directory and symlink checks.
//! - Bounded file size (`MAX_LEDGER_BYTES`) and bounded record/history caps.
//! - Strict fail-closed slot tier admission (`HighRiskClean` refuses `GeoDrifted`,
//!   `Compromised`, `Quarantined`, `RecoveryPending`, and `Unverified` when strict).
//! - Explicit cooldown window (default 14 days) and `RecoveryPending -> Healthy`
//!   graduation requiring `recovery_clean_threshold` (default 2) consecutive clean checks.
//! - Official Geo-Correction Dossier with honest disclaimer: ZERO fake-GPS,
//!   ZERO automated Google form submission, ZERO adversarial scraping.

pub use cm_proto::policy::{IpHealthState, SlotTier};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const IP_HYGIENE_REL_DIR: &str = "managed";
pub const IP_HYGIENE_FILE_NAME: &str = "ip-hygiene.json";
pub const LEDGER_SCHEMA_VERSION: u32 = 1;

pub const MAX_LEDGER_BYTES: usize = 512 * 1024;
pub const MAX_IP_RECORDS: usize = 512;
pub const MAX_HISTORY_PER_IP: usize = 32;
pub const MAX_CORRECTIONS_PER_IP: usize = 32;

pub const MS_PER_DAY: u64 = 86_400_000;
pub const DEFAULT_COOLDOWN_DAYS: u32 = 14;
pub const DEFAULT_COOLDOWN_MS: u64 = (DEFAULT_COOLDOWN_DAYS as u64) * MS_PER_DAY;
pub const DEFAULT_RECOVERY_CLEAN_THRESHOLD: u32 = 2;

pub const URL_GOOGLE_IP_PROBLEM_REPORT: &str =
    "https://support.google.com/websearch/workflow/9308722";
pub const URL_MAXMIND_GEOIP_CORRECTION: &str =
    "https://support.maxmind.com/hc/en-us/requests/new";
pub const URL_IPINFO_CORRECTION: &str = "https://ipinfo.io/corrections";
pub const URL_IP2LOCATION_CORRECTION: &str = "https://www.ip2location.com/data-correction";
pub const URL_RFC8805_GEOFEED: &str = "https://datatracker.ietf.org/doc/html/rfc8805";

pub const HONEST_CORRECTION_DISCLAIMER: &str = concat!(
    "HONEST TECHNICAL BOUNDARY: This dossier is for manual submission to official geolocation ",
    "databases and ISP/ASN operators only. Clash Monitor NEVER performs fake-GPS spoofing, ",
    "automated Google form submission, or adversarial search scraping (which trigger reCAPTCHA ",
    "and reputation penalties). Official geolocation updates propagate over days to weeks ",
    "depending on ISP RFC 8805 WHOIS Geofeed publication and provider refresh cycles. Keep ",
    "affected IPs quarantined off HighRiskClean slots until the cooldown elapses and ",
    "consecutive clean probes pass."
);

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

// Shared Policy Types are re-exported from `cm_proto::policy::{IpHealthState, SlotTier}`.

// ---------------------------------------------------------------------------
// Configuration, Observations & Records
// ---------------------------------------------------------------------------

fn default_cooldown_days() -> u32 {
    DEFAULT_COOLDOWN_DAYS
}

fn default_recovery_clean_threshold() -> u32 {
    DEFAULT_RECOVERY_CLEAN_THRESHOLD
}

fn default_strict_unverified() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneConfig {
    #[serde(default = "default_cooldown_days")]
    pub default_cooldown_days: u32,
    #[serde(default = "default_recovery_clean_threshold")]
    pub recovery_clean_threshold: u32,
    #[serde(default = "default_strict_unverified")]
    pub strict_unverified_on_high_risk: bool,
}

impl Default for HygieneConfig {
    fn default() -> Self {
        Self {
            default_cooldown_days: DEFAULT_COOLDOWN_DAYS,
            recovery_clean_threshold: DEFAULT_RECOVERY_CLEAN_THRESHOLD,
            strict_unverified_on_high_risk: true,
        }
    }
}

/// Observation snapshot fed into [`IpHygieneLedger::record_observation`] and
/// [`generate_correction_dossier`]. Field names match `EgressObservation` plus
/// optional per-provider signals for official correction dossiers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneObservation {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub is_datacenter: Option<bool>,
    #[serde(default)]
    pub dns_resolver_countries: Vec<String>,
    #[serde(default)]
    pub google_observed_country: Option<String>,
    #[serde(default)]
    pub google_domain_redirect: Option<String>,
    #[serde(default)]
    pub cloudflare_country: Option<String>,
    #[serde(default)]
    pub ipinfo_country: Option<String>,
    #[serde(default)]
    pub mullvad_country: Option<String>,
    #[serde(default)]
    pub observed_at_unix_ms: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftEvent {
    pub observed_at_unix_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_observed_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub google_domain_redirect: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrectionSubmission {
    pub provider: String,
    pub reference_note: String,
    pub submitted_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneRecord {
    pub ip: String,
    pub state: IpHealthState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_observed_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_google_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_google_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantined_at_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cooldown_until_unix_ms: Option<u64>,
    #[serde(default)]
    pub consecutive_clean_checks: u32,
    #[serde(default)]
    pub drift_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at_unix_ms: Option<u64>,
    #[serde(default)]
    pub updated_at_unix_ms: u64,
    #[serde(default)]
    pub drift_history: Vec<DriftEvent>,
    #[serde(default)]
    pub correction_submissions: Vec<CorrectionSubmission>,
}

impl IpHygieneRecord {
    fn new(ip: String, now_ms: u64) -> Self {
        Self {
            ip,
            state: IpHealthState::Unverified,
            expected_country: None,
            last_observed_country: None,
            last_google_country: None,
            last_google_domain: None,
            quarantine_reason: None,
            quarantined_at_unix_ms: None,
            cooldown_until_unix_ms: None,
            consecutive_clean_checks: 0,
            drift_count: 0,
            last_checked_at_unix_ms: None,
            updated_at_unix_ms: now_ms,
            drift_history: Vec::new(),
            correction_submissions: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Official Geo-Correction Dossier Types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoCorrectionProviderLink {
    pub provider: String,
    pub url: String,
    pub purpose: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoSourceComparison {
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_detail: Option<String>,
    pub matches_expected: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoCorrectionDossier {
    pub ip: String,
    pub expected_country: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_city: Option<String>,
    pub generated_at_unix_ms: u64,
    pub discrepancy_detected: bool,
    pub comparisons: Vec<GeoSourceComparison>,
    pub official_links: Vec<GeoCorrectionProviderLink>,
    pub rfc8805_geofeed_example: String,
    pub copy_ready_report: String,
    pub honest_disclaimer: String,
}

// ---------------------------------------------------------------------------
// Persistent Ledger & Lifecycle State Machine
// ---------------------------------------------------------------------------

fn default_schema_version() -> u32 {
    LEDGER_SCHEMA_VERSION
}

/// Persistent IP hygiene ledger managing lifecycle states, cooldowns, and
/// official correction submissions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpHygieneLedger {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub config: HygieneConfig,
    #[serde(default)]
    pub records: BTreeMap<String, IpHygieneRecord>,
}

impl Default for IpHygieneLedger {
    fn default() -> Self {
        Self::new(HygieneConfig::default())
    }
}

impl IpHygieneLedger {
    pub fn new(config: HygieneConfig) -> Self {
        Self {
            version: LEDGER_SCHEMA_VERSION,
            config,
            records: BTreeMap::new(),
        }
    }

    /// Canonical ledger location: `<support_dir>/managed/ip-hygiene.json`.
    pub fn ledger_path(support_dir: &Path) -> PathBuf {
        support_dir
            .join(IP_HYGIENE_REL_DIR)
            .join(IP_HYGIENE_FILE_NAME)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != LEDGER_SCHEMA_VERSION {
            return Err(format!("unsupported ip-hygiene schema version {}", self.version));
        }
        if self.config.recovery_clean_threshold == 0 {
            return Err("recovery_clean_threshold must be >= 1".to_string());
        }
        if self.records.len() > MAX_IP_RECORDS {
            return Err(format!(
                "ip-hygiene record count {} exceeds cap {}",
                self.records.len(),
                MAX_IP_RECORDS
            ));
        }
        for (key, rec) in &self.records {
            let canonical = canonical_ip(key)?;
            if canonical != *key || rec.ip != canonical {
                return Err(format!("non-canonical IP key in ip-hygiene ledger: {key}"));
            }
            if rec.drift_history.len() > MAX_HISTORY_PER_IP {
                return Err(format!(
                    "drift_history for {key} exceeds cap {MAX_HISTORY_PER_IP}"
                ));
            }
            if rec.correction_submissions.len() > MAX_CORRECTIONS_PER_IP {
                return Err(format!(
                    "correction_submissions for {key} exceeds cap {MAX_CORRECTIONS_PER_IP}"
                ));
            }
        }
        let encoded =
            serde_json::to_vec(self).map_err(|e| format!("serialize ip-hygiene ledger failed: {e}"))?;
        if encoded.len() > MAX_LEDGER_BYTES {
            return Err(format!(
                "ip-hygiene ledger size {} exceeds {} byte cap",
                encoded.len(),
                MAX_LEDGER_BYTES
            ));
        }
        Ok(())
    }

    /// Load an existing ledger safely (`O_NOFOLLOW`, regular file check, size cap).
    /// Fails closed on symlinks, non-regular files, oversize files, or corrupt JSON.
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("open ip-hygiene ledger failed: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat ip-hygiene ledger failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("ip-hygiene ledger path is not a regular file".to_string());
        }
        if meta.size() > MAX_LEDGER_BYTES as u64 {
            return Err(format!(
                "ip-hygiene ledger file size {} exceeds {} byte cap",
                meta.size(),
                MAX_LEDGER_BYTES
            ));
        }
        let mut buf = String::new();
        file.take((MAX_LEDGER_BYTES as u64) + 1)
            .read_to_string(&mut buf)
            .map_err(|e| format!("read ip-hygiene ledger failed: {e}"))?;
        if buf.len() > MAX_LEDGER_BYTES {
            return Err("ip-hygiene ledger content exceeds byte cap".to_string());
        }
        let ledger: Self = serde_json::from_str(&buf)
            .map_err(|e| format!("parse ip-hygiene ledger failed: {e}"))?;
        ledger.validate()?;
        Ok(ledger)
    }

    /// Load ledger if present, or initialize an empty ledger on `NotFound`.
    /// Symlinks, corrupt files, and oversize files STILL return `Err` (fail-closed).
    pub fn load_or_new(path: &Path) -> Result<Self, String> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err("refusing to open symlinked ip-hygiene ledger".to_string());
                }
                Self::load(path)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("inspect ip-hygiene ledger failed: {e}")),
        }
    }

    /// Atomically persist the ledger (`0o600`, `O_CREAT | O_EXCL | O_NOFOLLOW` temp file,
    /// `fsync`, parent dir symlink check, atomic rename).
    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let data = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("serialize ip-hygiene ledger failed: {e}"))?;
        if data.len() > MAX_LEDGER_BYTES {
            return Err(format!(
                "serialized ip-hygiene ledger {} bytes exceeds {} byte cap",
                data.len(),
                MAX_LEDGER_BYTES
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| "ip-hygiene ledger path has no parent directory".to_string())?;
        ensure_safe_parent_dir(parent)?;

        // Refuse overwriting a symlink at the target path.
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err("refusing to overwrite symlink at ip-hygiene ledger path".to_string());
            }
            if !meta.file_type().is_file() {
                return Err("ip-hygiene ledger destination is not a regular file".to_string());
            }
        }

        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(
            ".{IP_HYGIENE_FILE_NAME}.tmp.{}.{}.{}",
            std::process::id(),
            unix_now_ms(),
            seq
        ));

        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true) // O_CREAT | O_EXCL
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| format!("create temp ip-hygiene ledger failed: {e}"))?;

        let write_res = f
            .write_all(&data)
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::set_permissions(&tmp, Permissions::from_mode(0o600)));
        drop(f);
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(format!("write temp ip-hygiene ledger failed: {e}"));
        }
        if let Err(e) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("atomic rename ip-hygiene ledger failed: {e}"));
        }
        // Best-effort parent directory fsync for rename durability.
        if let Ok(dir) = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub fn get(&self, ip: &str) -> Option<&IpHygieneRecord> {
        let canonical = canonical_ip(ip).ok()?;
        self.records.get(&canonical)
    }

    pub fn state_of(&self, ip: &str) -> Result<IpHealthState, String> {
        let canonical = canonical_ip(ip)?;
        Ok(self
            .records
            .get(&canonical)
            .map(|r| r.state)
            .unwrap_or(IpHealthState::Unverified))
    }

    fn ensure_record_mut(&mut self, canonical: &str, now_ms: u64) -> Result<&mut IpHygieneRecord, String> {
        if !self.records.contains_key(canonical) {
            if self.records.len() >= MAX_IP_RECORDS {
                return Err(format!(
                    "ip-hygiene ledger reached maximum capacity ({MAX_IP_RECORDS} IPs)"
                ));
            }
            self.records.insert(
                canonical.to_string(),
                IpHygieneRecord::new(canonical.to_string(), now_ms),
            );
        }
        Ok(self
            .records
            .get_mut(canonical)
            .expect("record just inserted"))
    }

    /// Place an IP into `Quarantined` state with an explicit cooldown window.
    /// Defaults to `self.config.default_cooldown_days` (14 days = `14 * 86_400_000` ms)
    /// when `cooldown_days` is `None`.
    pub fn quarantine(
        &mut self,
        ip: &str,
        reason: &str,
        cooldown_days: Option<u32>,
        now_ms: u64,
    ) -> Result<&IpHygieneRecord, String> {
        let canonical = canonical_ip(ip)?;
        let clean_reason = sanitize_note(reason, 256)?;
        if clean_reason.is_empty() {
            return Err("quarantine reason must not be empty".to_string());
        }
        let days = cooldown_days.unwrap_or(self.config.default_cooldown_days);
        if days == 0 || days > 365 {
            return Err("cooldown_days must be in 1..=365".to_string());
        }
        let cooldown_ms = (days as u64).saturating_mul(MS_PER_DAY);
        let rec = self.ensure_record_mut(&canonical, now_ms)?;
        rec.state = IpHealthState::Quarantined;
        rec.quarantine_reason = Some(clean_reason);
        rec.quarantined_at_unix_ms = Some(now_ms);
        rec.cooldown_until_unix_ms = Some(now_ms.saturating_add(cooldown_ms));
        rec.consecutive_clean_checks = 0;
        rec.updated_at_unix_ms = now_ms;
        Ok(rec)
    }

    /// Explicitly mark an IP as `Compromised` (refused on HighRiskClean & Standard slots).
    pub fn mark_compromised(
        &mut self,
        ip: &str,
        reason: &str,
        now_ms: u64,
    ) -> Result<&IpHygieneRecord, String> {
        let canonical = canonical_ip(ip)?;
        let clean_reason = sanitize_note(reason, 256)?;
        if clean_reason.is_empty() {
            return Err("compromised reason must not be empty".to_string());
        }
        let rec = self.ensure_record_mut(&canonical, now_ms)?;
        rec.state = IpHealthState::Compromised;
        rec.quarantine_reason = Some(clean_reason);
        rec.consecutive_clean_checks = 0;
        rec.updated_at_unix_ms = now_ms;
        Ok(rec)
    }

    /// Release an IP from `Quarantined` after its cooldown window has elapsed.
    ///
    /// Transitions strictly to [`IpHealthState::RecoveryPending`] — NEVER straight
    /// to [`IpHealthState::Healthy`] — and resets `consecutive_clean_checks` to `0`.
    pub fn release_quarantine(
        &mut self,
        ip: &str,
        now_ms: u64,
    ) -> Result<&IpHygieneRecord, String> {
        let canonical = canonical_ip(ip)?;
        let rec = self
            .records
            .get_mut(&canonical)
            .ok_or_else(|| format!("IP {canonical} has no hygiene record"))?;
        if rec.state != IpHealthState::Quarantined {
            return Err(format!(
                "IP {canonical} is in state {:?}, not Quarantined",
                rec.state
            ));
        }
        if let Some(until) = rec.cooldown_until_unix_ms {
            if now_ms < until {
                let remaining_ms = until - now_ms;
                return Err(format!(
                    "IP {canonical} quarantine cooldown has not elapsed ({remaining_ms} ms remaining)"
                ));
            }
        }
        rec.state = IpHealthState::RecoveryPending;
        rec.consecutive_clean_checks = 0;
        rec.updated_at_unix_ms = now_ms;
        Ok(rec)
    }

    /// Strict fail-closed guard determining whether `ip` may bind to a slot of `tier`.
    ///
    /// - `SlotTier::HighRiskClean`: refuses `GeoDrifted`, `Compromised`, `Quarantined`,
    ///   `RecoveryPending`, and `Unverified` (when `strict_unverified_on_high_risk == true`).
    /// - `SlotTier::Standard`: refuses `GeoDrifted`, `Compromised`, `Quarantined`.
    /// - `SlotTier::Quarantine`: allows any valid IP for isolated verification/recovery probes.
    pub fn can_bind_to_slot_tier(&self, ip: &str, tier: SlotTier) -> Result<(), String> {
        let canonical = canonical_ip(ip)?;
        let state = self
            .records
            .get(&canonical)
            .map(|r| r.state)
            .unwrap_or(IpHealthState::Unverified);

        match tier {
            SlotTier::HighRiskClean => match state {
                IpHealthState::Healthy => Ok(()),
                IpHealthState::Unverified => {
                    if self.config.strict_unverified_on_high_risk {
                        Err(format!(
                            "IP {canonical} is Unverified and refused on HighRiskClean slot (fail-closed)"
                        ))
                    } else {
                        Ok(())
                    }
                }
                IpHealthState::GeoDrifted
                | IpHealthState::Compromised
                | IpHealthState::Quarantined
                | IpHealthState::RecoveryPending => Err(format!(
                    "IP {canonical} is in state {state:?} and forbidden on HighRiskClean slot"
                )),
            },
            SlotTier::Standard => match state {
                IpHealthState::Healthy
                | IpHealthState::Unverified
                | IpHealthState::RecoveryPending => Ok(()),
                IpHealthState::GeoDrifted
                | IpHealthState::Compromised
                | IpHealthState::Quarantined => Err(format!(
                    "IP {canonical} is in state {state:?} and forbidden on Standard slot"
                )),
            },
            SlotTier::Quarantine => Ok(()),
        }
    }

    /// Record a new egress/geo-drift observation for `ip`, updating drift history,
    /// consecutive clean counters, and lifecycle state transitions.
    ///
    /// Auto-graduation `RecoveryPending -> Healthy` happens ONLY after
    /// `config.recovery_clean_threshold` (default 2) consecutive clean checks with
    /// zero drift and verified country + Google signals.
    pub fn record_observation(
        &mut self,
        ip: &str,
        expected_country: Option<&str>,
        observation: &HygieneObservation,
        now_ms: u64,
    ) -> Result<&IpHygieneRecord, String> {
        let canonical = canonical_ip(ip)?;
        let expected_cc = match expected_country {
            Some(raw) if !raw.trim().is_empty() => Some(
                normalize_country(raw)
                    .ok_or_else(|| format!("invalid expected_country: {raw}"))?,
            ),
            _ => None,
        };

        let obs_country = observation.country.as_deref().and_then(normalize_country);
        let google_country = observation
            .google_observed_country
            .as_deref()
            .and_then(normalize_country)
            .or_else(|| {
                observation
                    .google_domain_redirect
                    .as_deref()
                    .and_then(google_domain_to_country)
            });

        let mut drift_reasons: Vec<String> = Vec::new();
        let target_cc = expected_cc
            .clone()
            .or_else(|| self.records.get(&canonical).and_then(|r| r.expected_country.clone()))
            .or_else(|| obs_country.clone());

        if let Some(ref g_cc) = google_country {
            let expected_allows_hk_cn = target_cc.as_deref() == Some(g_cc.as_str());
            if matches!(g_cc.as_str(), "HK" | "CN") && !expected_allows_hk_cn {
                drift_reasons.push(format!("google_geo_drift_hk_cn:{g_cc}"));
            }
            if let Some(ref exp) = target_cc {
                if g_cc != exp {
                    drift_reasons.push(format!("google_mismatch_expected:{g_cc}!={exp}"));
                }
            }
            if let Some(ref obs_cc) = obs_country {
                if g_cc != obs_cc {
                    drift_reasons.push(format!("google_mismatch_egress:{g_cc}!={obs_cc}"));
                }
            }
        }

        if let (Some(ref exp), Some(ref obs_cc)) = (&expected_cc, &obs_country) {
            if obs_cc != exp {
                drift_reasons.push(format!("egress_country_mismatch:{obs_cc}!={exp}"));
            }
        }

        for (label, raw) in [
            ("cloudflare", observation.cloudflare_country.as_deref()),
            ("ipinfo", observation.ipinfo_country.as_deref()),
            ("mullvad", observation.mullvad_country.as_deref()),
        ] {
            if let Some(cc) = raw.and_then(normalize_country) {
                if let Some(ref exp) = target_cc {
                    if &cc != exp {
                        drift_reasons.push(format!("{label}_mismatch:{cc}!={exp}"));
                    }
                }
            }
        }

        for raw_dns in &observation.dns_resolver_countries {
            match normalize_country(raw_dns) {
                Some(dns_cc) => {
                    if let Some(ref exp) = target_cc {
                        if &dns_cc != exp {
                            drift_reasons.push(format!("dns_country_mismatch:{dns_cc}!={exp}"));
                        }
                    }
                }
                None => {
                    drift_reasons.push("dns_country_unknown".to_string());
                }
            }
        }

        let has_drift = !drift_reasons.is_empty();
        // Clean check requires verified egress country AND verified Google region signal
        // (fail-closed: incomplete/unknown probes never count as clean).
        let is_complete_clean = !has_drift
            && obs_country.is_some()
            && google_country.is_some()
            && observation.is_datacenter != Some(true);

        let threshold = self.config.recovery_clean_threshold.max(1);
        let rec = self.ensure_record_mut(&canonical, now_ms)?;
        if let Some(exp) = expected_cc {
            rec.expected_country = Some(exp);
        }
        rec.last_observed_country = obs_country.clone();
        rec.last_google_country = google_country.clone();
        rec.last_google_domain = observation
            .google_domain_redirect
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 253)
            .map(ToString::to_string);
        rec.last_checked_at_unix_ms = Some(now_ms);
        rec.updated_at_unix_ms = now_ms;

        if has_drift {
            rec.consecutive_clean_checks = 0;
            rec.drift_count = rec.drift_count.saturating_add(1);
            if rec.drift_history.len() >= MAX_HISTORY_PER_IP {
                rec.drift_history.remove(0);
            }
            rec.drift_history.push(DriftEvent {
                observed_at_unix_ms: now_ms,
                expected_country: target_cc,
                observed_country: obs_country,
                google_observed_country: google_country,
                google_domain_redirect: rec.last_google_domain.clone(),
                reason: drift_reasons.join("; "),
            });
            match rec.state {
                IpHealthState::Quarantined | IpHealthState::Compromised => {}
                IpHealthState::Unverified
                | IpHealthState::Healthy
                | IpHealthState::GeoDrifted
                | IpHealthState::RecoveryPending => {
                    rec.state = IpHealthState::GeoDrifted;
                }
            }
        } else if is_complete_clean {
            rec.consecutive_clean_checks = rec.consecutive_clean_checks.saturating_add(1);
            match rec.state {
                IpHealthState::Unverified => {
                    rec.state = IpHealthState::Healthy;
                }
                IpHealthState::RecoveryPending => {
                    if rec.consecutive_clean_checks >= threshold {
                        rec.state = IpHealthState::Healthy;
                        rec.quarantine_reason = None;
                        rec.quarantined_at_unix_ms = None;
                        rec.cooldown_until_unix_ms = None;
                    }
                }
                IpHealthState::Healthy
                | IpHealthState::GeoDrifted
                | IpHealthState::Compromised
                | IpHealthState::Quarantined => {}
            }
        }

        Ok(rec)
    }

    /// Track a manual official geolocation correction submission (e.g. Google, MaxMind,
    /// IPinfo, IP2Location, or ISP WHOIS Geofeed).
    pub fn record_correction_submission(
        &mut self,
        ip: &str,
        provider: &str,
        reference_note: &str,
        now_ms: u64,
    ) -> Result<&IpHygieneRecord, String> {
        let canonical = canonical_ip(ip)?;
        let clean_provider = sanitize_note(provider, 64)?;
        if clean_provider.is_empty() {
            return Err("correction provider must not be empty".to_string());
        }
        let clean_note = sanitize_note(reference_note, 256)?;
        let rec = self.ensure_record_mut(&canonical, now_ms)?;
        if rec.correction_submissions.len() >= MAX_CORRECTIONS_PER_IP {
            rec.correction_submissions.remove(0);
        }
        rec.correction_submissions.push(CorrectionSubmission {
            provider: clean_provider,
            reference_note: clean_note,
            submitted_at_unix_ms: now_ms,
        });
        rec.updated_at_unix_ms = now_ms;
        Ok(rec)
    }
}

// ---------------------------------------------------------------------------
// Official Geo-Correction Dossier Generator
// ---------------------------------------------------------------------------

/// Generate an official, copy-ready Geo-Correction Dossier comparing observed
/// discrepancies across Google / IPinfo / Cloudflare / Mullvad / DNS.
///
/// Strictly manual & honest: includes official correction URLs, RFC 8805 WHOIS
/// Geofeed guidance, and an explicit non-adversarial disclaimer.
pub fn generate_correction_dossier(
    ip: &str,
    expected_country: &str,
    expected_city: Option<&str>,
    observation: &HygieneObservation,
) -> Result<GeoCorrectionDossier, String> {
    let canonical = canonical_ip(ip)?;
    let exp_cc = normalize_country(expected_country)
        .ok_or_else(|| format!("invalid expected_country: {expected_country}"))?;
    let exp_city = expected_city
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_note(s, 128))
        .transpose()?;

    let google_cc = observation
        .google_observed_country
        .as_deref()
        .and_then(normalize_country)
        .or_else(|| {
            observation
                .google_domain_redirect
                .as_deref()
                .and_then(google_domain_to_country)
        });
    let ipinfo_cc = observation
        .ipinfo_country
        .as_deref()
        .and_then(normalize_country)
        .or_else(|| {
            if observation.source.eq_ignore_ascii_case("ipinfo") {
                observation.country.as_deref().and_then(normalize_country)
            } else {
                None
            }
        });
    let cf_cc = observation
        .cloudflare_country
        .as_deref()
        .and_then(normalize_country)
        .or_else(|| {
            if observation
                .source
                .to_ascii_lowercase()
                .contains("cloudflare")
            {
                observation.country.as_deref().and_then(normalize_country)
            } else {
                None
            }
        });
    let mullvad_cc = observation
        .mullvad_country
        .as_deref()
        .and_then(normalize_country)
        .or_else(|| {
            if observation.source.to_ascii_lowercase().contains("mullvad") {
                observation.country.as_deref().and_then(normalize_country)
            } else {
                None
            }
        });

    let dns_norm: Vec<String> = observation
        .dns_resolver_countries
        .iter()
        .filter_map(|c| normalize_country(c))
        .collect();
    let dns_country_summary = if dns_norm.is_empty() {
        None
    } else {
        Some(dns_norm.join(","))
    };
    let dns_matches = if dns_norm.is_empty() {
        None
    } else {
        Some(dns_norm.iter().all(|c| c == &exp_cc))
    };

    let comparisons = vec![
        GeoSourceComparison {
            source: "Google".to_string(),
            observed_country: google_cc.clone(),
            observed_detail: observation.google_domain_redirect.clone(),
            matches_expected: google_cc.as_ref().map(|c| c == &exp_cc),
        },
        GeoSourceComparison {
            source: "IPinfo".to_string(),
            observed_country: ipinfo_cc.clone(),
            observed_detail: observation.city.clone(),
            matches_expected: ipinfo_cc.as_ref().map(|c| c == &exp_cc),
        },
        GeoSourceComparison {
            source: "Cloudflare".to_string(),
            observed_country: cf_cc.clone(),
            observed_detail: None,
            matches_expected: cf_cc.as_ref().map(|c| c == &exp_cc),
        },
        GeoSourceComparison {
            source: "Mullvad".to_string(),
            observed_country: mullvad_cc.clone(),
            observed_detail: None,
            matches_expected: mullvad_cc.as_ref().map(|c| c == &exp_cc),
        },
        GeoSourceComparison {
            source: "DNS Resolvers".to_string(),
            observed_country: dns_country_summary,
            observed_detail: None,
            matches_expected: dns_matches,
        },
    ];

    let discrepancy_detected = comparisons
        .iter()
        .any(|c| c.matches_expected == Some(false));

    let official_links = vec![
        GeoCorrectionProviderLink {
            provider: "Google IP Problem Report".to_string(),
            url: URL_GOOGLE_IP_PROBLEM_REPORT.to_string(),
            purpose: "Report incorrect Google Search/domain country attribution for this IP"
                .to_string(),
        },
        GeoCorrectionProviderLink {
            provider: "MaxMind GeoIP Correction".to_string(),
            url: URL_MAXMIND_GEOIP_CORRECTION.to_string(),
            purpose: "Submit official MaxMind GeoIP2 / GeoLite2 country or city correction"
                .to_string(),
        },
        GeoCorrectionProviderLink {
            provider: "IPinfo Correction".to_string(),
            url: URL_IPINFO_CORRECTION.to_string(),
            purpose: "Submit official IPinfo geolocation database correction".to_string(),
        },
        GeoCorrectionProviderLink {
            provider: "IP2Location Correction".to_string(),
            url: URL_IP2LOCATION_CORRECTION.to_string(),
            purpose: "Submit official IP2Location geolocation database correction".to_string(),
        },
        GeoCorrectionProviderLink {
            provider: "RFC 8805 WHOIS Geofeed".to_string(),
            url: URL_RFC8805_GEOFEED.to_string(),
            purpose: "Request ISP/ASN operator to publish a verifiable RFC 8805 Geofeed CSV in WHOIS/RDAP"
                .to_string(),
        },
    ];

    let prefix_len = match canonical.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => 32,
        Ok(IpAddr::V6(_)) => 128,
        Err(_) => 32,
    };
    let city_csv = exp_city.as_deref().unwrap_or("");
    let rfc8805_geofeed_example = format!("{canonical}/{prefix_len},{exp_cc},,{city_csv},");

    let mut report = String::new();
    report.push_str("=== Official IP Geolocation Correction Dossier ===\n");
    report.push_str(&format!("Target IP: {canonical}\n"));
    if let Some(ref asn) = observation.asn {
        if let Ok(clean_asn) = sanitize_note(asn, 32) {
            if !clean_asn.is_empty() {
                report.push_str(&format!("Observed ASN: {clean_asn}\n"));
            }
        }
    }
    report.push_str(&format!("Expected Country: {exp_cc}\n"));
    if let Some(ref city) = exp_city {
        report.push_str(&format!("Expected City: {city}\n"));
    }
    report.push_str(&format!(
        "Discrepancy Detected: {}\n\n",
        if discrepancy_detected { "YES" } else { "NO" }
    ));
    report.push_str("Observed Multi-Source Signals:\n");
    for cmp in &comparisons {
        let obs = cmp.observed_country.as_deref().unwrap_or("unknown");
        let status = match cmp.matches_expected {
            Some(true) => "MATCH",
            Some(false) => "MISMATCH",
            None => "UNKNOWN",
        };
        if let Some(ref detail) = cmp.observed_detail {
            report.push_str(&format!(
                "- {}: {} ({}) [{}]\n",
                cmp.source, obs, detail, status
            ));
        } else {
            report.push_str(&format!("- {}: {} [{}]\n", cmp.source, obs, status));
        }
    }
    report.push_str("\nOfficial Correction Channels:\n");
    for link in &official_links {
        report.push_str(&format!("- {}: {}\n", link.provider, link.url));
    }
    report.push_str(&format!(
        "\nRFC 8805 WHOIS Geofeed Example (for ISP/ASN operator):\n{}\n",
        rfc8805_geofeed_example
    ));
    report.push_str(&format!("\nNotice:\n{HONEST_CORRECTION_DISCLAIMER}\n"));

    let generated_at_unix_ms = if observation.observed_at_unix_ms > 0 {
        observation.observed_at_unix_ms
    } else {
        unix_now_ms()
    };

    Ok(GeoCorrectionDossier {
        ip: canonical,
        expected_country: exp_cc,
        expected_city: exp_city,
        generated_at_unix_ms,
        discrepancy_detected,
        comparisons,
        official_links,
        rfc8805_geofeed_example,
        copy_ready_report: report,
        honest_disclaimer: HONEST_CORRECTION_DISCLAIMER.to_string(),
    })
}

// ---------------------------------------------------------------------------
// Internal Helpers
// ---------------------------------------------------------------------------

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn ensure_safe_parent_dir(parent: &Path) -> Result<(), String> {
    if !parent.exists() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create parent dir for ip-hygiene ledger failed: {e}"))?;
    }
    let meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("inspect parent dir failed: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("refusing to write ip-hygiene ledger into symlinked directory".to_string());
    }
    if !meta.file_type().is_dir() {
        return Err("ip-hygiene ledger parent path is not a directory".to_string());
    }
    // Verify via O_DIRECTORY | O_NOFOLLOW open.
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)
        .map_err(|e| format!("open parent dir with O_DIRECTORY|O_NOFOLLOW failed: {e}"))?;
    Ok(())
}

fn canonical_ip(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'%')
    {
        return Err("invalid IP address".to_string());
    }
    let parsed: IpAddr = trimmed
        .parse()
        .map_err(|_| "invalid IP address".to_string())?;
    let normalized = match parsed {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    };
    Ok(normalized.to_string())
}

fn sanitize_note(raw: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > max_len {
        return Err(format!("field exceeds maximum length of {max_len} bytes"));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("field contains disallowed control characters".to_string());
    }
    Ok(trimmed.to_string())
}

fn normalize_country(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "UNKNOWN" | "N/A" | "NONE" | "NULL" | "--" | "XX" | "ZZ" | "T1"
    ) {
        return None;
    }
    if upper.len() == 2 && upper.bytes().all(|b| b.is_ascii_uppercase()) {
        return Some(if upper == "UK" {
            "GB".to_string()
        } else {
            upper
        });
    }
    let mapped = match trimmed.to_ascii_lowercase().as_str() {
        "united states" | "united states of america" | "usa" => "US",
        "hong kong" | "hong kong sar" | "hong kong sar china" | "hkg" => "HK",
        "china" | "chn" | "people's republic of china" | "mainland china" | "中国" => "CN",
        "macao" | "macau" | "macao sar" | "mac" => "MO",
        "taiwan" | "taiwan, province of china" | "twn" => "TW",
        "japan" | "jpn" => "JP",
        "singapore" | "sgp" => "SG",
        "united kingdom" | "great britain" | "britain" | "england" | "gbr" => "GB",
        "germany" | "deu" => "DE",
        "france" | "fra" => "FR",
        "netherlands" | "the netherlands" | "nld" => "NL",
        "canada" | "can" => "CA",
        "australia" | "aus" => "AU",
        "new zealand" | "nzl" => "NZ",
        "south korea" | "korea" | "republic of korea" | "korea, republic of" | "kor" => "KR",
        "north korea" | "democratic people's republic of korea" | "prk" => "KP",
        "switzerland" | "che" => "CH",
        "sweden" | "swe" => "SE",
        "ireland" | "irl" => "IE",
        "italy" | "ita" => "IT",
        "spain" | "esp" => "ES",
        "poland" | "pol" => "PL",
        "india" | "ind" => "IN",
        "brazil" | "bra" => "BR",
        "mexico" | "mex" => "MX",
        "russia" | "russian federation" | "rus" => "RU",
        "belarus" | "blr" => "BY",
        "iran" | "iran, islamic republic of" | "irn" => "IR",
        "syria" | "syrian arab republic" | "syr" => "SY",
        "cuba" | "cub" => "CU",
        "ukraine" | "ukr" => "UA",
        "indonesia" | "idn" => "ID",
        "thailand" | "tha" => "TH",
        "vietnam" | "viet nam" | "vnm" => "VN",
        "malaysia" | "mys" => "MY",
        "philippines" | "phl" => "PH",
        "turkey" | "turkiye" | "türkiye" | "tur" => "TR",
        "united arab emirates" | "uae" | "are" => "AE",
        "finland" | "fin" => "FI",
        "norway" | "nor" => "NO",
        "denmark" | "dnk" => "DK",
        "belgium" | "bel" => "BE",
        "austria" | "aut" => "AT",
        "czechia" | "czech republic" | "cze" => "CZ",
        "portugal" | "prt" => "PT",
        _ => return None,
    };
    Some(mapped.to_string())
}

fn google_domain_to_country(raw_domain: &str) -> Option<String> {
    let trimmed = raw_domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or("").trim_end_matches('.');
    if host == "g.cn" || host.ends_with(".g.cn") {
        return Some("CN".to_string());
    }
    let labels: Vec<&str> = host.split('.').collect();
    let idx = labels.iter().position(|&l| l == "google")?;
    if idx > 1 || (idx == 1 && !matches!(labels[0], "www" | "m")) {
        return None;
    }
    match &labels[idx + 1..] {
        ["com"] => Some("US".to_string()),
        ["com", cc] | ["co", cc] => normalize_country(cc),
        [cc] if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()) => {
            normalize_country(cc)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn clean_us_obs(ts: u64) -> HygieneObservation {
        HygieneObservation {
            ip: Some("203.0.113.55".to_string()),
            country: Some("US".to_string()),
            city: Some("Los Angeles".to_string()),
            asn: Some("AS7922".to_string()),
            is_datacenter: Some(false),
            dns_resolver_countries: vec!["US".to_string()],
            google_observed_country: Some("US".to_string()),
            google_domain_redirect: Some("www.google.com".to_string()),
            cloudflare_country: Some("US".to_string()),
            ipinfo_country: Some("US".to_string()),
            mullvad_country: Some("United States".to_string()),
            observed_at_unix_ms: ts,
            source: "multi".to_string(),
        }
    }

    #[test]
    fn full_lifecycle_quarantine_cooldown_high_risk_rejection_and_two_clean_graduation() {
        let mut ledger = IpHygieneLedger::default();
        let ip = "203.0.113.55";
        let t0 = 1_735_000_000_000u64;

        // 1. Unverified IP is refused on HighRiskClean (strict default), allowed on Standard/Quarantine.
        assert_eq!(ledger.state_of(ip).unwrap(), IpHealthState::Unverified);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());
        assert!(ledger.can_bind_to_slot_tier(ip, SlotTier::Standard).is_ok());

        // 2. First clean observation transitions Unverified -> Healthy.
        let rec = ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t0), t0)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::Healthy);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_ok());

        // 3. Google .hk drift transitions Healthy -> GeoDrifted and blocks HighRiskClean immediately.
        let mut drifted_obs = clean_us_obs(t0 + 10_000);
        drifted_obs.google_observed_country = Some("HK".to_string());
        drifted_obs.google_domain_redirect = Some("www.google.com.hk".to_string());
        let rec = ledger
            .record_observation(ip, Some("US"), &drifted_obs, t0 + 10_000)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::GeoDrifted);
        assert_eq!(rec.drift_count, 1);
        assert_eq!(rec.consecutive_clean_checks, 0);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());
        assert!(ledger.can_bind_to_slot_tier(ip, SlotTier::Standard).is_err());
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::Quarantine)
            .is_ok());

        // 4. Quarantine with default 14-day cooldown.
        let t_q = t0 + 20_000;
        let rec = ledger
            .quarantine(ip, "Google redirected to google.com.hk", None, t_q)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::Quarantined);
        assert_eq!(rec.cooldown_until_unix_ms, Some(t_q + DEFAULT_COOLDOWN_MS));
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());

        // Record official correction submission during quarantine.
        let rec = ledger
            .record_correction_submission(
                ip,
                "Google IP Problem Report",
                "Submitted case via workflow/9308722",
                t_q + 5_000,
            )
            .unwrap();
        assert_eq!(rec.correction_submissions.len(), 1);

        // 5. Releasing before cooldown elapses fails closed.
        assert!(ledger
            .release_quarantine(ip, t_q + DEFAULT_COOLDOWN_MS - 1)
            .is_err());

        // 6. Releasing at/after cooldown transitions to RecoveryPending (NOT Healthy!).
        let t_rel = t_q + DEFAULT_COOLDOWN_MS;
        let rec = ledger.release_quarantine(ip, t_rel).unwrap();
        assert_eq!(rec.state, IpHealthState::RecoveryPending);
        assert_eq!(rec.consecutive_clean_checks, 0);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());

        // 7. Incomplete observation (missing Google signal) does NOT count toward clean graduation.
        let mut incomplete = clean_us_obs(t_rel + 1_000);
        incomplete.google_observed_country = None;
        incomplete.google_domain_redirect = None;
        let rec = ledger
            .record_observation(ip, Some("US"), &incomplete, t_rel + 1_000)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::RecoveryPending);
        assert_eq!(rec.consecutive_clean_checks, 0);

        // 8. Clean check #1 keeps RecoveryPending (still blocked on HighRiskClean).
        let rec = ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t_rel + 2_000), t_rel + 2_000)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::RecoveryPending);
        assert_eq!(rec.consecutive_clean_checks, 1);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());

        // 9. Clean check #2 graduates RecoveryPending -> Healthy!
        let rec = ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t_rel + 3_000), t_rel + 3_000)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::Healthy);
        assert_eq!(rec.consecutive_clean_checks, 2);
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_ok());

        // 10. Compromised state blocks HighRiskClean & Standard.
        ledger
            .mark_compromised(ip, "Detected unexpected ASN/datacenter shift", t_rel + 4_000)
            .unwrap();
        assert!(ledger
            .can_bind_to_slot_tier(ip, SlotTier::HighRiskClean)
            .is_err());
        assert!(ledger.can_bind_to_slot_tier(ip, SlotTier::Standard).is_err());
    }

    #[test]
    fn atomic_persistence_enforces_0600_and_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let path = IpHygieneLedger::ledger_path(dir.path());

        let mut ledger = IpHygieneLedger::default();
        ledger
            .quarantine("::ffff:203.0.113.88", "HK drift", Some(14), 1_735_000_000_000)
            .unwrap();
        ledger.save_atomic(&path).unwrap();

        // Check exact 0o600 permissions.
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Round-trip load succeeds and normalizes IPv4-mapped IPv6 key.
        let loaded = IpHygieneLedger::load(&path).unwrap();
        assert_eq!(loaded, ledger);
        assert!(loaded.get("203.0.113.88").is_some());

        // Symlink at ledger path is refused on both load and save.
        let decoy = dir.path().join("decoy.json");
        fs::write(&decoy, "{}").unwrap();
        let sym_path = dir.path().join("managed").join("sym-ledger.json");
        symlink(&decoy, &sym_path).unwrap();
        assert!(IpHygieneLedger::load(&sym_path).is_err());
        assert!(IpHygieneLedger::load_or_new(&sym_path).is_err());
        assert!(ledger.save_atomic(&sym_path).is_err());

        // Symlinked parent directory is also refused on save.
        let real_dir = dir.path().join("real_dir");
        fs::create_dir(&real_dir).unwrap();
        let sym_dir = dir.path().join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();
        let under_sym_dir = sym_dir.join("ip-hygiene.json");
        assert!(ledger.save_atomic(&under_sym_dir).is_err());
    }

    #[test]
    fn correction_dossier_contains_discrepancies_official_urls_and_honest_disclaimer() {
        let mut obs = clean_us_obs(1_735_000_000_000);
        obs.google_observed_country = Some("HK".to_string());
        obs.google_domain_redirect = Some("www.google.com.hk".to_string());

        let dossier =
            generate_correction_dossier("203.0.113.55", "US", Some("Los Angeles"), &obs).unwrap();
        assert!(dossier.discrepancy_detected);
        assert_eq!(dossier.ip, "203.0.113.55");
        assert_eq!(dossier.expected_country, "US");
        assert_eq!(dossier.expected_city.as_deref(), Some("Los Angeles"));
        assert_eq!(
            dossier.rfc8805_geofeed_example,
            "203.0.113.55/32,US,,Los Angeles,"
        );

        let urls: Vec<&str> = dossier
            .official_links
            .iter()
            .map(|l| l.url.as_str())
            .collect();
        assert!(urls.contains(&URL_GOOGLE_IP_PROBLEM_REPORT));
        assert!(urls.contains(&URL_MAXMIND_GEOIP_CORRECTION));
        assert!(urls.contains(&URL_IPINFO_CORRECTION));
        assert!(urls.contains(&URL_IP2LOCATION_CORRECTION));
        assert!(urls.contains(&URL_RFC8805_GEOFEED));

        assert!(dossier.copy_ready_report.contains("Google: HK (www.google.com.hk) [MISMATCH]"));
        assert!(dossier.copy_ready_report.contains("IPinfo: US"));
        assert!(dossier.copy_ready_report.contains("Cloudflare: US [MATCH]"));
        assert!(dossier.copy_ready_report.contains("Mullvad: US [MATCH]"));
        assert!(dossier.copy_ready_report.contains("NEVER performs fake-GPS"));
        assert!(dossier.honest_disclaimer.contains("RFC 8805"));
    }

    #[test]
    fn recovery_drift_resets_counter_geodrifted_requires_quarantine_and_bounds_enforced() {
        let mut ledger = IpHygieneLedger::default();
        let ip = "198.51.100.20";
        let t0 = 1_735_000_000_000u64;

        // Drift from Unverified -> GeoDrifted; clean checks alone MUST NOT jump straight to Healthy.
        let mut bad = clean_us_obs(t0);
        bad.google_observed_country = Some("HK".to_string());
        ledger.record_observation(ip, Some("US"), &bad, t0).unwrap();
        assert_eq!(ledger.state_of(ip).unwrap(), IpHealthState::GeoDrifted);
        ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t0 + 1000), t0 + 1000)
            .unwrap();
        ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t0 + 2000), t0 + 2000)
            .unwrap();
        assert_eq!(ledger.state_of(ip).unwrap(), IpHealthState::GeoDrifted);

        // Quarantine -> cooldown -> RecoveryPending -> 1 clean -> drift resets to GeoDrifted.
        ledger.quarantine(ip, "HK drift", Some(14), t0 + 3000).unwrap();
        let t_rel = t0 + 3000 + DEFAULT_COOLDOWN_MS;
        ledger.release_quarantine(ip, t_rel).unwrap();
        assert_eq!(ledger.state_of(ip).unwrap(), IpHealthState::RecoveryPending);
        let rec = ledger
            .record_observation(ip, Some("US"), &clean_us_obs(t_rel + 1000), t_rel + 1000)
            .unwrap();
        assert_eq!(rec.consecutive_clean_checks, 1);

        let mut mid_drift = clean_us_obs(t_rel + 2000);
        mid_drift.google_observed_country = Some("CN".to_string());
        let rec = ledger
            .record_observation(ip, Some("US"), &mid_drift, t_rel + 2000)
            .unwrap();
        assert_eq!(rec.state, IpHealthState::GeoDrifted);
        assert_eq!(rec.consecutive_clean_checks, 0);

        // History & correction submission caps never exceed MAX_HISTORY_PER_IP / MAX_CORRECTIONS_PER_IP.
        for i in 0..(MAX_HISTORY_PER_IP + 5) {
            let ts = t_rel + 10_000 + (i as u64) * 1000;
            ledger.record_observation(ip, Some("US"), &mid_drift, ts).unwrap();
            ledger
                .record_correction_submission(ip, "Google", &format!("ticket-{i}"), ts)
                .unwrap();
        }
        let rec = ledger.get(ip).unwrap();
        assert_eq!(rec.drift_history.len(), MAX_HISTORY_PER_IP);
        assert_eq!(rec.correction_submissions.len(), MAX_CORRECTIONS_PER_IP);

        // Non-strict config permits Unverified on HighRiskClean, still refuses GeoDrifted.
        let mut non_strict = IpHygieneLedger::new(HygieneConfig {
            strict_unverified_on_high_risk: false,
            ..Default::default()
        });
        assert!(non_strict
            .can_bind_to_slot_tier("198.51.100.99", SlotTier::HighRiskClean)
            .is_ok());
        non_strict
            .record_observation("198.51.100.99", Some("US"), &bad, t0)
            .unwrap();
        assert!(non_strict
            .can_bind_to_slot_tier("198.51.100.99", SlotTier::HighRiskClean)
            .is_err());

        // Oversized ledger file is rejected on load (fail-closed).
        let dir = tempfile::tempdir().unwrap();
        let big_path = dir.path().join("oversize.json");
        fs::write(&big_path, vec![b' '; MAX_LEDGER_BYTES + 1]).unwrap();
        assert!(IpHygieneLedger::load(&big_path).is_err());
    }
}
