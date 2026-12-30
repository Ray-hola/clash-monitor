//! Zero-MITM Location Telemetry & Anti-GLS Shield (`anti_location`).
//!
//! Defends static residential egress IPs against Google Location Services (GLS)
//! / Apple / Mozilla / Microsoft / China geo-SDK device location clustering
//! ("送中" / `.hk` geo-drift) and WebRTC STUN/TURN real-IP leaks WITHOUT
//! performing TLS interception, installing any self-signed CA, or spoofing GPS.
//!
//! Honest technical boundary disclosure:
//! - On desktop browsers (Chromium / isolated profiles), this host/port shield
//!   combined with recommended browser policies (`DefaultGeolocationSetting: 2`,
//!   `WebRtcIPHandlingPolicy: "disable_non_proxied_udp"`) blocks known dedicated
//!   location telemetry endpoints and STUN/TURN channels before upstream dial
//!   (0 bytes egress).
//! - Shared HTTPS endpoints such as `www.googleapis.com` (which multiplexes
//!   `/geolocation/v1/geolocate` alongside unrelated Google APIs) CANNOT be
//!   path-filtered without TLS MITM. On mobile iOS/Android devices carrying
//!   unrestricted GMS/system services, strict slot separation (Tier-1 clean
//!   slot vs Tier-2/quarantine slot) is the only 100% zero-MITM isolation.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Error code emitted whenever Stage 2.5 blocks a location telemetry or leak flow.
pub const E_LOCATION_TELEMETRY_BLOCKED: &str = "E_LOCATION_TELEMETRY_BLOCKED";

/// Honest technical boundary notice surfaced in status snapshots and UI.
pub const MOBILE_GMS_SHARED_DOMAIN_DISCLOSURE: &str =
    "Shared HTTPS domains (e.g. www.googleapis.com/geolocation) cannot be path-filtered without \
     TLS MITM. This shield blocks dedicated location/GLS/STUN/TURN hosts and ports with zero MITM \
     and zero self-signed CA. On mobile iOS/Android devices with full GMS/system location access, \
     isolate high-risk accounts in a separate Tier-1 clean slot (or dedicated device) rather than \
     relying on domain filtering alone.";

/// Well-known WebRTC STUN / TURN UDP & TCP ports blocked when the shield is enabled.
pub const STUN_TURN_PORTS: &[u16] = &[3478, 5349, 19302, 19305];

/// Enforcement strictness for the zero-MITM anti-location-poisoning shield.
///
/// Serde representation (`"off"`, `"standard"`, `"paranoid"`) matches
/// `cm_proto::policy::AntiLocationLevel` and `intercept::AntiLocationLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiLocationLevel {
    /// Disable Stage 2.5 location telemetry blocking (Stage 1 SSRF remains unconditional).
    Off,
    /// Block dedicated Google GLS, Apple/Mozilla/Microsoft location, China geo SDKs,
    /// and WebRTC STUN/TURN leak hosts & ports without breaking business/API traffic.
    #[default]
    Standard,
    /// Everything in `Standard`, plus aggressive map/positioning endpoints
    /// (`maps.googleapis.com`, `places-pa.googleapis.com`, broader China map SDKs,
    /// and third-party Wi-Fi/cell geolocation providers).
    Paranoid,
}

impl AntiLocationLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::Paranoid => "paranoid",
        }
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Logical category of a blocked location telemetry or IP-leak endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryCategory {
    GoogleGls,
    AppleLocation,
    MozillaMls,
    MicrosoftLocation,
    ChinaGeoSdk,
    WebRtcStunTurn,
    CarrierGeo,
}

impl TelemetryCategory {
    pub const ALL: [Self; 7] = [
        Self::GoogleGls,
        Self::AppleLocation,
        Self::MozillaMls,
        Self::MicrosoftLocation,
        Self::ChinaGeoSdk,
        Self::WebRtcStunTurn,
        Self::CarrierGeo,
    ];

    const fn index(self) -> usize {
        match self {
            Self::GoogleGls => 0,
            Self::AppleLocation => 1,
            Self::MozillaMls => 2,
            Self::MicrosoftLocation => 3,
            Self::ChinaGeoSdk => 4,
            Self::WebRtcStunTurn => 5,
            Self::CarrierGeo => 6,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoogleGls => "google_gls",
            Self::AppleLocation => "apple_location",
            Self::MozillaMls => "mozilla_mls",
            Self::MicrosoftLocation => "microsoft_location",
            Self::ChinaGeoSdk => "china_geo_sdk",
            Self::WebRtcStunTurn => "webrtc_stun_turn",
            Self::CarrierGeo => "carrier_geo",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::GoogleGls => "Google GLS / Location",
            Self::AppleLocation => "Apple Location",
            Self::MozillaMls => "Mozilla MLS",
            Self::MicrosoftLocation => "Microsoft Location",
            Self::ChinaGeoSdk => "China Geo SDK",
            Self::WebRtcStunTurn => "WebRTC STUN/TURN",
            Self::CarrierGeo => "Carrier / Wi-Fi Geo",
        }
    }
}

/// Structured block decision emitted when a flow hits a curated rule or STUN/TURN port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiLocationBlock {
    pub code: String,
    pub category: TelemetryCategory,
    pub level: AntiLocationLevel,
    pub matched_rule: String,
    pub host: String,
    pub port: u16,
    pub reason: String,
}

/// Zero-secret status snapshot returned to console RPC / SwiftUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AntiLocationStatus {
    pub level: AntiLocationLevel,
    pub blocked_total: u64,
    pub blocked_by_category: BTreeMap<String, u64>,
    pub rule_count_standard: usize,
    pub rule_count_paranoid: usize,
    pub stun_turn_ports: Vec<u16>,
    pub mobile_gms_shared_domain_disclosure: String,
    pub zero_mitm_verified: bool,
}

#[derive(Debug, Clone, Copy)]
struct DomainRule {
    category: TelemetryCategory,
    pattern: &'static str,
    paranoid_only: bool,
}

/// Curated zero-MITM location telemetry & anti-GLS domain blocklist.
///
/// Safety guarantees:
/// - Never blocks `api.anthropic.com`, `claude.ai`, `generativelanguage.googleapis.com`,
///   `www.googleapis.com`, `api.openai.com`, `chatgpt.com`, `www.amazon.com`,
///   `sellercentral.amazon.com`, `seller.tiktok.com`, `myshopify.com`, or `api.github.com`.
const DOMAIN_RULES: &[DomainRule] = &[
    // --- Google GLS / Location Reporting (never touches generativelanguage.googleapis.com) ---
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "locationreporting-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "locationsharing-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "locationhistory-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "geomobileservices-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "location.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "*.location.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "footprints-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "userlocation.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "*.userlocation.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "geo-pa.googleapis.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "semanticlocation-pa.googleapis.com",
        paranoid_only: false,
    },
    // Paranoid-only Google Maps / Places surfaces
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "maps.googleapis.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "maps.gstatic.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::GoogleGls,
        pattern: "places-pa.googleapis.com",
        paranoid_only: true,
    },
    // --- Apple CoreLocation / Wi-Fi positioning ---
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "gs-loc.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "gs-loc-cn.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "ls.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "*.ls.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "gsp-ssl.ls-apple.com.akadns.net",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "cl1.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "cl2.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "cl3.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "cl4.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "cl5.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "iphone-ld.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "locationd.apple.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::AppleLocation,
        pattern: "wloc.apple.com",
        paranoid_only: true,
    },
    // --- Mozilla Location Service ---
    DomainRule {
        category: TelemetryCategory::MozillaMls,
        pattern: "location.services.mozilla.com",
        paranoid_only: false,
    },
    // --- Microsoft Location Service ---
    DomainRule {
        category: TelemetryCategory::MicrosoftLocation,
        pattern: "inference.location.live.net",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::MicrosoftLocation,
        pattern: "*.location.live.net",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::MicrosoftLocation,
        pattern: "locator.svc.cloud.microsoft",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::MicrosoftLocation,
        pattern: "*.location.microsoft.com",
        paranoid_only: false,
    },
    // --- China Geo SDKs (Baidu / Amap / Tencent) ---
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "loc.map.baidu.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "api.map.baidu.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "*.loc.map.baidu.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "restapi.amap.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "apilocate.amap.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "lbs.amap.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "apis.map.qq.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "lbs.map.qq.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "loc.map.qq.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "*.amap.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "map.qq.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::ChinaGeoSdk,
        pattern: "lbs.gtimg.com",
        paranoid_only: true,
    },
    // --- WebRTC STUN/TURN leak hosts ---
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.l.google.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun1.l.google.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun2.l.google.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun3.l.google.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun4.l.google.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.services.mozilla.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "global.stun.twilio.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "global.turn.twilio.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.cloudflare.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "turn.cloudflare.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.stunprotocol.org",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.ekiga.net",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.ideasip.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.voip.blackberry.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.voipbuster.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.voipstunt.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.gmx.net",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::WebRtcStunTurn,
        pattern: "stun.counterpath.net",
        paranoid_only: false,
    },
    // --- Third-party Wi-Fi / cell / carrier positioning providers ---
    DomainRule {
        category: TelemetryCategory::CarrierGeo,
        pattern: "*.skyhookwireless.com",
        paranoid_only: false,
    },
    DomainRule {
        category: TelemetryCategory::CarrierGeo,
        pattern: "*.combain.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::CarrierGeo,
        pattern: "*.unwiredlabs.com",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::CarrierGeo,
        pattern: "*.opencellid.org",
        paranoid_only: true,
    },
    DomainRule {
        category: TelemetryCategory::CarrierGeo,
        pattern: "api.mylnikov.org",
        paranoid_only: true,
    },
];

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches_pattern(host_norm: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if suffix.is_empty() || suffix.starts_with('.') {
            return false;
        }
        if host_norm == suffix {
            return true;
        }
        return host_norm.len() > suffix.len()
            && host_norm.ends_with(suffix)
            && host_norm.as_bytes()[host_norm.len() - suffix.len() - 1] == b'.';
    }
    host_norm == pattern
}

/// Match `stun.<domain>`, `turn.<domain>`, `stun1.<domain>`, `turn2.<domain>`,
/// `global.stun.<domain>`, etc., WITHOUT false-matching `stunning.example.com`
/// or `turnip.example.com`.
fn is_stun_turn_hostname(host_norm: &str) -> bool {
    if !host_norm.contains('.') {
        return false;
    }
    let is_stun_or_turn_label = |label: &str| -> bool {
        if let Some(rest) = label.strip_prefix("stun") {
            return rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit());
        }
        if let Some(rest) = label.strip_prefix("turn") {
            return rest.is_empty() || rest.bytes().all(|b| b.is_ascii_digit());
        }
        false
    };
    let mut labels = host_norm.split('.');
    let Some(first) = labels.next() else {
        return false;
    };
    if is_stun_or_turn_label(first) {
        return true;
    }
    // Also catch `global.stun.provider.tld` / `global.turn.provider.tld`.
    if first == "global" {
        if let Some(second) = labels.next() {
            if is_stun_or_turn_label(second) && labels.next().is_some() {
                return true;
            }
        }
    }
    false
}

/// Pure stateless rule evaluation helper (no counter mutation).
pub fn match_anti_location_target(
    level: AntiLocationLevel,
    host: &str,
    port: u16,
) -> Option<AntiLocationBlock> {
    if !level.is_enabled() {
        return None;
    }
    let host_norm = normalize_host(host);

    // 1. Dedicated WebRTC STUN/TURN ports (UDP/TCP).
    if STUN_TURN_PORTS.contains(&port) {
        return Some(AntiLocationBlock {
            code: E_LOCATION_TELEMETRY_BLOCKED.to_string(),
            category: TelemetryCategory::WebRtcStunTurn,
            level,
            matched_rule: format!("port:{port}"),
            host: host_norm,
            port,
            reason: format!("阻断 WebRTC STUN/TURN 端口 ({port}) 防止真实 IP 泄露"),
        });
    }

    if host_norm.is_empty() {
        return None;
    }

    // 2. Curated exact / suffix domain blocklist.
    for rule in DOMAIN_RULES {
        if rule.paranoid_only && level != AntiLocationLevel::Paranoid {
            continue;
        }
        if host_matches_pattern(&host_norm, rule.pattern) {
            return Some(AntiLocationBlock {
                code: E_LOCATION_TELEMETRY_BLOCKED.to_string(),
                category: rule.category,
                level,
                matched_rule: rule.pattern.to_string(),
                host: host_norm,
                port,
                reason: format!(
                    "阻断位置遥测域名 ({}, {})",
                    rule.category.display_name(),
                    rule.pattern
                ),
            });
        }
    }

    // 3. Label-exact STUN/TURN hostname prefix check (`stun.*`, `turn.*`).
    if is_stun_turn_hostname(&host_norm) {
        return Some(AntiLocationBlock {
            code: E_LOCATION_TELEMETRY_BLOCKED.to_string(),
            category: TelemetryCategory::WebRtcStunTurn,
            level,
            matched_rule: "label:stun|turn.*".to_string(),
            host: host_norm,
            port,
            reason: "阻断 WebRTC STUN/TURN 域名防止真实 IP 泄露".to_string(),
        });
    }

    None
}

/// Thread-safe zero-MITM Stage 2.5 anti-location shield with atomic per-category counters.
pub struct AntiLocationShield {
    level: RwLock<AntiLocationLevel>,
    total_blocked: AtomicU64,
    category_blocked: [AtomicU64; 7],
}

impl Default for AntiLocationShield {
    fn default() -> Self {
        Self::new(AntiLocationLevel::default())
    }
}

impl std::fmt::Debug for AntiLocationShield {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AntiLocationShield")
            .field("level", &self.level())
            .field("blocked_total", &self.blocked_total())
            .finish()
    }
}

impl AntiLocationShield {
    pub fn new(level: AntiLocationLevel) -> Self {
        Self {
            level: RwLock::new(level),
            total_blocked: AtomicU64::new(0),
            category_blocked: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
        }
    }

    pub fn level(&self) -> AntiLocationLevel {
        *self.level.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_level(&self, level: AntiLocationLevel) {
        let mut guard = self.level.write().unwrap_or_else(|e| e.into_inner());
        *guard = level;
    }

    pub fn blocked_total(&self) -> u64 {
        self.total_blocked.load(Ordering::Relaxed)
    }

    pub fn blocked_for_category(&self, category: TelemetryCategory) -> u64 {
        self.category_blocked[category.index()].load(Ordering::Relaxed)
    }

    /// Evaluate `(host, port)` against the active [`AntiLocationLevel`].
    /// Records atomic counters when blocked.
    pub fn evaluate_target(&self, host: &str, port: u16) -> Option<AntiLocationBlock> {
        let level = self.level();
        let blk = match_anti_location_target(level, host, port)?;
        self.total_blocked.fetch_add(1, Ordering::Relaxed);
        self.category_blocked[blk.category.index()].fetch_add(1, Ordering::Relaxed);
        Some(blk)
    }

    /// Produce a deterministic, zero-secret status snapshot.
    pub fn status_snapshot(&self) -> AntiLocationStatus {
        let mut blocked_by_category = BTreeMap::new();
        for cat in TelemetryCategory::ALL {
            blocked_by_category.insert(
                cat.as_str().to_string(),
                self.category_blocked[cat.index()].load(Ordering::Relaxed),
            );
        }
        let rule_count_standard = DOMAIN_RULES.iter().filter(|r| !r.paranoid_only).count();
        let rule_count_paranoid = DOMAIN_RULES.len();
        AntiLocationStatus {
            level: self.level(),
            blocked_total: self.blocked_total(),
            blocked_by_category,
            rule_count_standard,
            rule_count_paranoid,
            stun_turn_ports: STUN_TURN_PORTS.to_vec(),
            mobile_gms_shared_domain_disclosure: MOBILE_GMS_SHARED_DOMAIN_DISCLOSURE.to_string(),
            zero_mitm_verified: true,
        }
    }

    /// Recommended Chromium managed-policy JSON for the active level.
    pub fn chromium_anti_location_policy(&self) -> Value {
        chromium_anti_location_policy_for(self.level())
    }

    /// Recommended Chromium launch flags for the active level (zero hardcoded `$HOME`).
    pub fn chromium_launch_flags(&self) -> Vec<String> {
        chromium_launch_flags_for(self.level())
    }
}

/// Generate a Chromium/Chrome enterprise policy JSON object hardening geolocation,
/// WebRTC UDP leaks, network prediction, and DNS prefetching.
pub fn chromium_anti_location_policy_for(level: AntiLocationLevel) -> Value {
    match level {
        AntiLocationLevel::Off => json!({
            "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
        }),
        AntiLocationLevel::Standard => json!({
            "DefaultGeolocationSetting": 2,
            "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
            "NetworkPredictionOptions": 2,
            "DnsOverHttpsMode": "off",
            "SafeBrowsingProtectionLevel": 0,
            "MetricsReportingEnabled": false,
            "AlternateErrorPagesEnabled": false,
        }),
        AntiLocationLevel::Paranoid => json!({
            "DefaultGeolocationSetting": 2,
            "WebRtcIPHandlingPolicy": "disable_non_proxied_udp",
            "WebRtcUdpPortRange": "0-0",
            "NetworkPredictionOptions": 2,
            "DnsOverHttpsMode": "off",
            "SafeBrowsingProtectionLevel": 0,
            "MetricsReportingEnabled": false,
            "AlternateErrorPagesEnabled": false,
            "SearchSuggestEnabled": false,
            "SpellcheckEnabled": false,
            "BackgroundModeEnabled": false,
            "AutofillAddressEnabled": false,
            "CloudReportingEnabled": false,
        }),
    }
}

/// Generate Chromium command-line launch flags complementary to managed policy.
/// Contains zero hardcoded `$HOME` or user-specific paths.
pub fn chromium_launch_flags_for(level: AntiLocationLevel) -> Vec<String> {
    if !level.is_enabled() {
        return Vec::new();
    }
    let mut flags = vec![
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string(),
        "--enforce-webrtc-ip-permission-check".to_string(),
        "--disable-background-networking".to_string(),
        "--disable-component-update".to_string(),
        "--disable-domain-reliability".to_string(),
        "--no-pings".to_string(),
    ];
    if level == AntiLocationLevel::Paranoid {
        flags.push("--disable-features=WebRtcHideLocalIpsWithMdns,NetworkLocationProvider,GoogleLocationServices".to_string());
        flags.push("--disable-sync".to_string());
        flags.push("--disable-client-side-phishing-detection".to_string());
        flags.push("--disable-breakpad".to_string());
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_known_location_telemetry_and_stun_in_standard_mode() {
        let shield = AntiLocationShield::new(AntiLocationLevel::Standard);

        let google = shield
            .evaluate_target("locationreporting-pa.googleapis.com", 443)
            .expect("google gls must be blocked");
        assert_eq!(google.code, E_LOCATION_TELEMETRY_BLOCKED);
        assert_eq!(google.category, TelemetryCategory::GoogleGls);

        let google_sub = shield
            .evaluate_target("eu.location.googleapis.com.", 443)
            .expect("google location subdomain must be blocked");
        assert_eq!(google_sub.category, TelemetryCategory::GoogleGls);

        let apple = shield
            .evaluate_target("gs-loc.apple.com", 443)
            .expect("apple gs-loc must be blocked");
        assert_eq!(apple.category, TelemetryCategory::AppleLocation);

        let apple_ls = shield
            .evaluate_target("gsp-ssl.ls.apple.com", 443)
            .expect("apple gsp-ssl.ls must be blocked");
        assert_eq!(apple_ls.category, TelemetryCategory::AppleLocation);

        let apple_cn = shield
            .evaluate_target("gs-loc-cn.apple.com", 443)
            .expect("apple cn loc must be blocked");
        assert_eq!(apple_cn.category, TelemetryCategory::AppleLocation);

        let mozilla = shield
            .evaluate_target("location.services.mozilla.com", 443)
            .expect("mozilla mls must be blocked");
        assert_eq!(mozilla.category, TelemetryCategory::MozillaMls);

        let ms = shield
            .evaluate_target("inference.location.live.net", 443)
            .expect("microsoft location must be blocked");
        assert_eq!(ms.category, TelemetryCategory::MicrosoftLocation);

        let baidu = shield
            .evaluate_target("loc.map.baidu.com", 443)
            .expect("baidu loc sdk must be blocked");
        assert_eq!(baidu.category, TelemetryCategory::ChinaGeoSdk);

        let amap = shield
            .evaluate_target("restapi.amap.com", 443)
            .expect("amap restapi must be blocked");
        assert_eq!(amap.category, TelemetryCategory::ChinaGeoSdk);

        let qq = shield
            .evaluate_target("lbs.map.qq.com", 443)
            .expect("tencent lbs must be blocked");
        assert_eq!(qq.category, TelemetryCategory::ChinaGeoSdk);

        let stun_host = shield
            .evaluate_target("stun.l.google.com", 443)
            .expect("stun.l.google.com must be blocked");
        assert_eq!(stun_host.category, TelemetryCategory::WebRtcStunTurn);

        let stun_port = shield
            .evaluate_target("relay.example.net", 3478)
            .expect("STUN port 3478 must be blocked");
        assert_eq!(stun_port.category, TelemetryCategory::WebRtcStunTurn);

        let stun_global = shield
            .evaluate_target("global.stun.twilio.com", 443)
            .expect("global.stun.twilio.com must be blocked");
        assert_eq!(stun_global.category, TelemetryCategory::WebRtcStunTurn);

        let stun_prefix = shield
            .evaluate_target("stun2.custom-webrtc.example", 443)
            .expect("stun2.* must be blocked");
        assert_eq!(stun_prefix.category, TelemetryCategory::WebRtcStunTurn);

        let skyhook = shield
            .evaluate_target("api.skyhookwireless.com", 443)
            .expect("skyhook must be blocked");
        assert_eq!(skyhook.category, TelemetryCategory::CarrierGeo);

        assert_eq!(shield.blocked_total(), 15);
        let status = shield.status_snapshot();
        assert_eq!(status.blocked_total, 15);
        assert!(status.zero_mitm_verified);
        assert!(status
            .mobile_gms_shared_domain_disclosure
            .contains("www.googleapis.com"));
        assert_eq!(status.blocked_by_category["google_gls"], 2);
        assert_eq!(status.blocked_by_category["apple_location"], 3);
        assert_eq!(status.blocked_by_category["china_geo_sdk"], 3);
        assert_eq!(status.blocked_by_category["webrtc_stun_turn"], 4);
    }

    #[test]
    fn never_breaks_core_business_ai_or_ecommerce_domains() {
        for level in [AntiLocationLevel::Standard, AntiLocationLevel::Paranoid] {
            let shield = AntiLocationShield::new(level);
            for safe_host in [
                "api.anthropic.com",
                "claude.ai",
                "console.anthropic.com",
                "generativelanguage.googleapis.com",
                "www.googleapis.com",
                "api.openai.com",
                "chatgpt.com",
                "www.amazon.com",
                "sellercentral.amazon.com",
                "www.amazon.co.jp",
                "seller.tiktok.com",
                "shop.tiktokglobalshop.com",
                "myshopify.com",
                "www.etsy.com",
                "www.paypal.com",
                "api.stripe.com",
                "api.github.com",
                "apple.com",
                "developer.apple.com",
                // Must NOT false-positive on words starting with "stun" / "turn"
                "stunning.example.com",
                "turnip.example.com",
            ] {
                assert!(
                    shield.evaluate_target(safe_host, 443).is_none(),
                    "{safe_host} must NEVER be blocked at level {level:?}"
                );
            }
        }
    }

    #[test]
    fn paranoid_blocks_maps_and_extra_geo_providers_while_off_disables_all() {
        let standard = AntiLocationShield::new(AntiLocationLevel::Standard);
        assert!(standard.evaluate_target("maps.googleapis.com", 443).is_none());
        assert!(standard.evaluate_target("api.combain.com", 443).is_none());

        let paranoid = AntiLocationShield::new(AntiLocationLevel::Paranoid);
        assert!(paranoid.evaluate_target("maps.googleapis.com", 443).is_some());
        assert!(paranoid.evaluate_target("api.combain.com", 443).is_some());
        assert!(paranoid.evaluate_target("wloc.apple.com", 443).is_some());
        assert!(paranoid.evaluate_target("restapi.amap.com", 443).is_some());

        let off = AntiLocationShield::new(AntiLocationLevel::Off);
        assert!(off
            .evaluate_target("locationreporting-pa.googleapis.com", 443)
            .is_none());
        assert!(off.evaluate_target("stun.l.google.com", 3478).is_none());
        assert_eq!(off.blocked_total(), 0);
    }

    #[test]
    fn chromium_policy_and_launch_flags_are_valid_and_home_free() {
        let shield = AntiLocationShield::new(AntiLocationLevel::Paranoid);
        let policy = shield.chromium_anti_location_policy();
        assert_eq!(policy["DefaultGeolocationSetting"], 2);
        assert_eq!(policy["WebRtcIPHandlingPolicy"], "disable_non_proxied_udp");
        assert_eq!(policy["NetworkPredictionOptions"], 2);

        let flags = shield.chromium_launch_flags();
        assert!(flags
            .iter()
            .any(|f| f == "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"));
        assert!(flags.iter().all(|f| !f.contains("/Users/") && !f.contains("$HOME")));

        let off_flags = chromium_launch_flags_for(AntiLocationLevel::Off);
        assert!(off_flags.is_empty());
    }

    #[test]
    fn serde_roundtrip_uses_snake_case() {
        let j = serde_json::to_string(&AntiLocationLevel::Paranoid).unwrap();
        assert_eq!(j, "\"paranoid\"");
        let parsed: AntiLocationLevel = serde_json::from_str("\"standard\"").unwrap();
        assert_eq!(parsed, AntiLocationLevel::Standard);
    }
}
