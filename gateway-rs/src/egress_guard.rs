//! Fail-closed egress pinning and geo-consistency evaluator (`egress_guard`).
//!
//! Pure-Rust implementation (zero new crates) supporting:
//! - IPv4 and IPv6 CIDR parsing/matching with `::ffff:x.x.x.x` IPv4-mapped-IPv6 normalization.
//! - Exact IP pinning, CIDR allowlists, ASN normalization (`AS13335` == `13335`),
//!   country allow/block lists, city allowlists, datacenter exclusion, DNS resolver
//!   geo-consistency, and Google region/ccTLD geo-drift detection.
//! - Fail-closed evaluation (`E_EGRESS_DATA_MISSING`) whenever a pinned attribute is
//!   missing/unparseable and `policy.fail_closed == true`.
//! - Zero raw HTTP response bodies or credentials in verdicts or violation messages.

pub use cm_proto::policy::EgressPinPolicy;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

// ---------------------------------------------------------------------------
// Pure-Rust IP & CIDR Normalization / Matching
// ---------------------------------------------------------------------------

/// Normalize an `IpAddr`: IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are
/// canonicalized to `IpAddr::V4(a.b.c.d)`.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Strictly parse an IPv4 or IPv6 address (rejecting leading/trailing whitespace,
/// control characters, or zone IDs) and normalize IPv4-mapped IPv6 to IPv4.
pub fn parse_normalized_ip(raw: &str) -> Result<IpAddr, String> {
    if raw.is_empty()
        || raw.len() > 64
        || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'%')
    {
        return Err("invalid IP address syntax".to_string());
    }
    let parsed: IpAddr = raw
        .parse()
        .map_err(|_| "invalid IP address syntax".to_string())?;
    Ok(normalize_ip(parsed))
}

/// Pure-Rust IPv4 / IPv6 CIDR prefix.
///
/// IPv4-mapped IPv6 prefixes (`::ffff:a.b.c.d/p` with `96 <= p <= 128`) are
/// normalized to IPv4 prefixes `a.b.c.d/(p - 96)` so they match both IPv4 and
/// `::ffff:` representations consistently.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrPrefix {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl CidrPrefix {
    /// Parse a strict `<ip>/<prefix_len>` CIDR string.
    ///
    /// Rejects bare IPs without `/prefix`, whitespace, control chars, `+`/`-`
    /// signs, leading zeros on multi-digit prefix lengths, and out-of-range
    /// prefix lengths (`> 32` for IPv4, `> 128` for IPv6).
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.is_empty()
            || raw.len() > 72
            || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'%')
        {
            return Err("invalid CIDR syntax".to_string());
        }
        let mut parts = raw.split('/');
        let ip_part = parts.next().ok_or_else(|| "invalid CIDR syntax".to_string())?;
        let len_part = parts
            .next()
            .ok_or_else(|| "CIDR missing '/prefix_len'".to_string())?;
        if parts.next().is_some() {
            return Err("CIDR contains multiple '/' separators".to_string());
        }
        if len_part.is_empty()
            || !len_part.bytes().all(|b| b.is_ascii_digit())
            || (len_part.len() > 1 && len_part.starts_with('0'))
        {
            return Err("invalid CIDR prefix length".to_string());
        }
        let prefix_len: u8 = len_part
            .parse()
            .map_err(|_| "CIDR prefix length out of range".to_string())?;

        let parsed_ip: IpAddr = ip_part
            .parse()
            .map_err(|_| "invalid IP in CIDR".to_string())?;

        match parsed_ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err("IPv4 CIDR prefix length exceeds 32".to_string());
                }
                let mask = ipv4_mask(prefix_len);
                let network = u32::from(v4) & mask;
                Ok(Self::V4 {
                    network,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err("IPv6 CIDR prefix length exceeds 128".to_string());
                }
                if prefix_len >= 96 {
                    if let Some(v4) = v6.to_ipv4_mapped() {
                        let v4_len = prefix_len - 96;
                        let mask = ipv4_mask(v4_len);
                        let network = u32::from(v4) & mask;
                        return Ok(Self::V4 {
                            network,
                            prefix_len: v4_len,
                        });
                    }
                }
                let mask = ipv6_mask(prefix_len);
                let network = u128::from(v6) & mask;
                Ok(Self::V6 {
                    network,
                    prefix_len,
                })
            }
        }
    }

    /// Check whether `ip` (after IPv4-mapped-IPv6 normalization) falls inside this CIDR.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        match (*self, norm) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            _ => false,
        }
    }

    pub fn prefix_len(&self) -> u8 {
        match *self {
            Self::V4 { prefix_len, .. } | Self::V6 { prefix_len, .. } => prefix_len,
        }
    }
}

impl fmt::Display for CidrPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(network)),
            Self::V6 {
                network,
                prefix_len,
            } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(network)),
        }
    }
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

// ---------------------------------------------------------------------------
// Normalization Helpers (ASN / Country / City / Google Domain)
// ---------------------------------------------------------------------------

/// Normalize an ASN string (`"AS13335"`, `"as13335"`, `"13335"`) into a non-zero `u32`.
pub fn normalize_asn(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return None;
    }
    let digits = if let Some(rest) = trimmed.strip_prefix("AS").or_else(|| trimmed.strip_prefix("as")) {
        rest
    } else if trimmed.len() >= 2 && trimmed[..2].eq_ignore_ascii_case("AS") {
        &trimmed[2..]
    } else {
        trimmed
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val: u32 = digits.parse().ok()?;
    if val == 0 {
        return None;
    }
    Some(val)
}

/// Normalize a country code or common country name to an uppercase ISO-3166-1 alpha-2 code.
pub fn normalize_country(raw: &str) -> Option<String> {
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
        "israel" | "isr" => "IL",
        "saudi arabia" | "sau" => "SA",
        "south africa" | "zaf" => "ZA",
        "argentina" | "arg" => "AR",
        "chile" | "chl" => "CL",
        "colombia" | "col" => "CO",
        "peru" | "per" => "PE",
        _ => return None,
    };
    Some(mapped.to_string())
}

/// Normalize a city name for case-insensitive comparison.
pub fn normalize_city(raw: &str) -> Option<String> {
    let collapsed = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if collapsed.is_empty()
        || collapsed.len() > 128
        || matches!(collapsed.as_str(), "unknown" | "n/a" | "none" | "null" | "--")
    {
        return None;
    }
    Some(collapsed)
}

/// Infer an ISO-3166-1 alpha-2 country from a sanitized Google domain host
/// (e.g. `www.google.com.hk` -> `HK`, `www.google.cn` -> `CN`, `www.google.co.jp` -> `JP`).
pub fn google_domain_to_country(raw_domain: &str) -> Option<String> {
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
// Observation, Violations & Verdict
// ---------------------------------------------------------------------------

/// Structured egress metadata observed through active exit / DNS / Google probes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressObservation {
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
    pub observed_at_unix_ms: u64,
    #[serde(default)]
    pub source: String,
}

/// Stable violation codes emitted by [`EgressGuard::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EgressViolationCode {
    #[serde(rename = "E_IP_NOT_PINNED")]
    IpNotPinned,
    #[serde(rename = "E_CIDR_MISMATCH")]
    CidrMismatch,
    #[serde(rename = "E_ASN_MISMATCH")]
    AsnMismatch,
    #[serde(rename = "E_COUNTRY_BLOCKED")]
    CountryBlocked,
    #[serde(rename = "E_COUNTRY_NOT_ALLOWED")]
    CountryNotAllowed,
    #[serde(rename = "E_CITY_NOT_ALLOWED")]
    CityNotAllowed,
    #[serde(rename = "E_DATACENTER_IP_FORBIDDEN")]
    DatacenterIpForbidden,
    #[serde(rename = "E_GOOGLE_GEO_DRIFT")]
    GoogleGeoDrift,
    #[serde(rename = "E_DNS_GEO_MISMATCH")]
    DnsGeoMismatch,
    #[serde(rename = "E_EGRESS_DATA_MISSING")]
    EgressDataMissing,
}

impl EgressViolationCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::IpNotPinned => "E_IP_NOT_PINNED",
            Self::CidrMismatch => "E_CIDR_MISMATCH",
            Self::AsnMismatch => "E_ASN_MISMATCH",
            Self::CountryBlocked => "E_COUNTRY_BLOCKED",
            Self::CountryNotAllowed => "E_COUNTRY_NOT_ALLOWED",
            Self::CityNotAllowed => "E_CITY_NOT_ALLOWED",
            Self::DatacenterIpForbidden => "E_DATACENTER_IP_FORBIDDEN",
            Self::GoogleGeoDrift => "E_GOOGLE_GEO_DRIFT",
            Self::DnsGeoMismatch => "E_DNS_GEO_MISMATCH",
            Self::EgressDataMissing => "E_EGRESS_DATA_MISSING",
        }
    }
}

impl fmt::Display for EgressViolationCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured violation entry (never includes raw response bodies or credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressViolation {
    pub code: EgressViolationCode,
    pub field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed: Option<String>,
    pub message: String,
}

impl EgressViolation {
    fn new(
        code: EgressViolationCode,
        field: impl Into<String>,
        expected: Option<String>,
        observed: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            field: field.into(),
            expected,
            observed,
            message: message.into(),
        }
    }
}

/// Result of evaluating an [`EgressObservation`] against an [`EgressPinPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum EgressVerdict {
    Allowed,
    Blocked { violations: Vec<EgressViolation> },
}

impl EgressVerdict {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    pub fn violations(&self) -> &[EgressViolation] {
        match self {
            Self::Allowed => &[],
            Self::Blocked { violations } => violations,
        }
    }

    pub fn has_code(&self, code: EgressViolationCode) -> bool {
        self.violations().iter().any(|v| v.code == code)
    }
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

/// Stateless fail-closed egress pinning evaluator.
pub struct EgressGuard;

impl EgressGuard {
    /// Evaluate `observation` against `policy`, returning [`EgressVerdict::Allowed`]
    /// only when every configured pin and consistency constraint succeeds.
    pub fn evaluate(policy: &EgressPinPolicy, observation: &EgressObservation) -> EgressVerdict {
        let mut violations: Vec<EgressViolation> = Vec::new();
        let mut missing_fields: BTreeSet<&'static str> = BTreeSet::new();

        let record_missing = |field: &'static str,
                              msg: &str,
                              missing_fields: &mut BTreeSet<&'static str>,
                              violations: &mut Vec<EgressViolation>| {
            if missing_fields.insert(field) {
                violations.push(EgressViolation::new(
                    EgressViolationCode::EgressDataMissing,
                    field,
                    None,
                    None,
                    msg,
                ));
            }
        };

        // Parse observed IP (if present).
        let observed_ip_raw = observation.ip.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let observed_ip: Option<IpAddr> = observed_ip_raw.and_then(|s| parse_normalized_ip(s).ok());
        let observed_ip_malformed = observed_ip_raw.is_some() && observed_ip.is_none();

        // 1. Exact IP pinning.
        if !policy.exact_ips.is_empty() {
            let mut pinned_ips: BTreeSet<IpAddr> = BTreeSet::new();
            let mut invalid_pin = false;
            for raw in &policy.exact_ips {
                match parse_normalized_ip(raw) {
                    Ok(ip) => {
                        pinned_ips.insert(ip);
                    }
                    Err(_) => {
                        invalid_pin = true;
                    }
                }
            }
            if invalid_pin {
                violations.push(EgressViolation::new(
                    EgressViolationCode::IpNotPinned,
                    "exact_ips",
                    None,
                    observed_ip.map(|ip| ip.to_string()),
                    "policy contains malformed exact_ips entry (fail-closed)",
                ));
            } else if observed_ip_malformed {
                violations.push(EgressViolation::new(
                    EgressViolationCode::IpNotPinned,
                    "ip",
                    Some(join_ips(&pinned_ips)),
                    Some("<invalid>".to_string()),
                    "observed egress IP is malformed",
                ));
            } else if let Some(ip) = observed_ip {
                if !pinned_ips.contains(&ip) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::IpNotPinned,
                        "ip",
                        Some(join_ips(&pinned_ips)),
                        Some(ip.to_string()),
                        format!("observed egress IP {ip} is not in pinned exact_ips allowlist"),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "ip",
                    "egress IP missing while exact_ips pinning is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // 2. CIDR allowlist.
        if !policy.allowed_cidrs.is_empty() {
            let mut cidrs: Vec<CidrPrefix> = Vec::with_capacity(policy.allowed_cidrs.len());
            let mut invalid_cidr = false;
            for raw in &policy.allowed_cidrs {
                match CidrPrefix::parse(raw) {
                    Ok(prefix) => cidrs.push(prefix),
                    Err(_) => invalid_cidr = true,
                }
            }
            if invalid_cidr {
                violations.push(EgressViolation::new(
                    EgressViolationCode::CidrMismatch,
                    "allowed_cidrs",
                    None,
                    observed_ip.map(|ip| ip.to_string()),
                    "policy contains malformed CIDR entry (fail-closed)",
                ));
            } else if observed_ip_malformed {
                violations.push(EgressViolation::new(
                    EgressViolationCode::CidrMismatch,
                    "ip",
                    Some(join_cidrs(&cidrs)),
                    Some("<invalid>".to_string()),
                    "observed egress IP is malformed for CIDR matching",
                ));
            } else if let Some(ip) = observed_ip {
                if !cidrs.iter().any(|c| c.contains(ip)) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::CidrMismatch,
                        "ip",
                        Some(join_cidrs(&cidrs)),
                        Some(ip.to_string()),
                        format!("observed egress IP {ip} does not match any allowed CIDR"),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "ip",
                    "egress IP missing while allowed_cidrs is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // 3. ASN allowlist.
        if !policy.allowed_asns.is_empty() {
            let mut allowed_asns: BTreeSet<u32> = BTreeSet::new();
            let mut invalid_policy_asn = false;
            for raw in &policy.allowed_asns {
                match normalize_asn(raw) {
                    Some(asn) => {
                        allowed_asns.insert(asn);
                    }
                    None => invalid_policy_asn = true,
                }
            }
            let obs_asn_raw = observation
                .asn
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let obs_asn = obs_asn_raw.and_then(normalize_asn);

            if invalid_policy_asn {
                violations.push(EgressViolation::new(
                    EgressViolationCode::AsnMismatch,
                    "allowed_asns",
                    None,
                    obs_asn.map(|a| format!("AS{a}")),
                    "policy contains malformed ASN entry (fail-closed)",
                ));
            } else if let Some(asn) = obs_asn {
                if !allowed_asns.contains(&asn) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::AsnMismatch,
                        "asn",
                        Some(join_asns(&allowed_asns)),
                        Some(format!("AS{asn}")),
                        format!("observed ASN AS{asn} is not in allowed_asns"),
                    ));
                }
            } else if obs_asn_raw.is_some() {
                violations.push(EgressViolation::new(
                    EgressViolationCode::AsnMismatch,
                    "asn",
                    Some(join_asns(&allowed_asns)),
                    Some("<invalid>".to_string()),
                    "observed ASN is malformed",
                ));
            } else if policy.fail_closed {
                record_missing(
                    "asn",
                    "egress ASN missing while allowed_asns is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // Normalize country sets once (fail-closed on ANY unrecognized policy entry).
        let mut blocked_countries: BTreeSet<String> = BTreeSet::new();
        let mut invalid_blocked_country = false;
        for raw in &policy.blocked_countries {
            match normalize_country(raw) {
                Some(c) => {
                    blocked_countries.insert(c);
                }
                None => invalid_blocked_country = true,
            }
        }
        let mut allowed_countries: BTreeSet<String> = BTreeSet::new();
        let mut invalid_allowed_country = false;
        for raw in &policy.allowed_countries {
            match normalize_country(raw) {
                Some(c) => {
                    allowed_countries.insert(c);
                }
                None => invalid_allowed_country = true,
            }
        }
        let observed_country = observation
            .country
            .as_deref()
            .and_then(normalize_country);

        // 4. Blocked countries.
        if !policy.blocked_countries.is_empty() {
            if invalid_blocked_country {
                violations.push(EgressViolation::new(
                    EgressViolationCode::CountryBlocked,
                    "blocked_countries",
                    None,
                    observed_country.clone(),
                    "policy contains invalid blocked_countries entry (fail-closed)",
                ));
            } else if let Some(ref cc) = observed_country {
                if blocked_countries.contains(cc) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::CountryBlocked,
                        "country",
                        Some(format!("not in [{}]", join_strings(&blocked_countries))),
                        Some(cc.clone()),
                        format!("observed egress country {cc} is explicitly blocked"),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "country",
                    "egress country missing while blocked_countries is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // 5. Allowed countries.
        if !policy.allowed_countries.is_empty() {
            if invalid_allowed_country {
                violations.push(EgressViolation::new(
                    EgressViolationCode::CountryNotAllowed,
                    "allowed_countries",
                    None,
                    observed_country.clone(),
                    "policy contains invalid allowed_countries entry (fail-closed)",
                ));
            } else if let Some(ref cc) = observed_country {
                if !allowed_countries.contains(cc) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::CountryNotAllowed,
                        "country",
                        Some(join_strings(&allowed_countries)),
                        Some(cc.clone()),
                        format!("observed egress country {cc} is not in allowed_countries"),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "country",
                    "egress country missing while allowed_countries is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // 6. Allowed cities.
        if !policy.allowed_cities.is_empty() {
            let mut allowed_cities: BTreeSet<String> = BTreeSet::new();
            let mut invalid_city = false;
            for raw in &policy.allowed_cities {
                match normalize_city(raw) {
                    Some(c) => {
                        allowed_cities.insert(c);
                    }
                    None => invalid_city = true,
                }
            }
            let observed_city = observation.city.as_deref().and_then(normalize_city);
            if invalid_city {
                violations.push(EgressViolation::new(
                    EgressViolationCode::CityNotAllowed,
                    "allowed_cities",
                    None,
                    observed_city,
                    "policy contains invalid allowed_cities entry (fail-closed)",
                ));
            } else if let Some(ref city) = observed_city {
                if !allowed_cities.contains(city) {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::CityNotAllowed,
                        "city",
                        Some(join_strings(&allowed_cities)),
                        Some(city.clone()),
                        format!("observed egress city '{city}' is not in allowed_cities"),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "city",
                    "egress city missing while allowed_cities is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        }

        // 7. Datacenter IP exclusion.
        if policy.forbid_datacenter {
            match observation.is_datacenter {
                Some(true) => {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::DatacenterIpForbidden,
                        "is_datacenter",
                        Some("false".to_string()),
                        Some("true".to_string()),
                        "datacenter/hosting IP is forbidden by policy",
                    ));
                }
                Some(false) => {}
                None if policy.fail_closed => {
                    record_missing(
                        "is_datacenter",
                        "datacenter classification missing while forbid_datacenter is active",
                        &mut missing_fields,
                        &mut violations,
                    );
                }
                None => {}
            }
        }

        // 8. DNS resolver country consistency.
        if policy.require_dns_country_match {
            if observation.dns_resolver_countries.is_empty() {
                if policy.fail_closed {
                    record_missing(
                        "dns_resolver_countries",
                        "DNS resolver countries missing while require_dns_country_match is active",
                        &mut missing_fields,
                        &mut violations,
                    );
                }
            } else {
                let mut dns_norm: BTreeSet<String> = BTreeSet::new();
                let mut invalid_dns_entry = false;
                for raw in &observation.dns_resolver_countries {
                    match normalize_country(raw) {
                        Some(c) => {
                            dns_norm.insert(c);
                        }
                        None => invalid_dns_entry = true,
                    }
                }
                if invalid_dns_entry {
                    violations.push(EgressViolation::new(
                        EgressViolationCode::DnsGeoMismatch,
                        "dns_resolver_countries",
                        observed_country.clone(),
                        Some("<unknown>".to_string()),
                        "DNS resolver country sample contains unknown or invalid region",
                    ));
                } else {
                    let expected_dns_set: Option<BTreeSet<String>> = if !allowed_countries.is_empty()
                    {
                        Some(allowed_countries.clone())
                    } else {
                        observed_country.clone().map(|c| {
                            let mut set = BTreeSet::new();
                            set.insert(c);
                            set
                        })
                    };

                    if let Some(ref expected_set) = expected_dns_set {
                        let mismatched: Vec<String> = dns_norm
                            .iter()
                            .filter(|c| {
                                !expected_set.contains(*c) || blocked_countries.contains(*c)
                            })
                            .cloned()
                            .collect();
                        if !mismatched.is_empty() {
                            violations.push(EgressViolation::new(
                                EgressViolationCode::DnsGeoMismatch,
                                "dns_resolver_countries",
                                Some(join_strings(expected_set)),
                                Some(mismatched.join(",")),
                                format!(
                                    "DNS resolver countries [{}] do not match expected egress country [{}]",
                                    mismatched.join(","),
                                    join_strings(expected_set)
                                ),
                            ));
                        }
                    } else if policy.fail_closed {
                        record_missing(
                            "country",
                            "egress country missing to compare against DNS resolver countries",
                            &mut missing_fields,
                            &mut violations,
                        );
                    }
                }
            }
        }

        // 9. Google geo-drift check (`.hk` / `.cn` drift or mismatch vs expected country).
        let google_from_field = observation
            .google_observed_country
            .as_deref()
            .and_then(normalize_country);
        let google_from_redirect = observation
            .google_domain_redirect
            .as_deref()
            .and_then(google_domain_to_country);
        let effective_google_country = google_from_field.clone().or(google_from_redirect.clone());

        let mut expected_google: BTreeSet<String> = BTreeSet::new();
        let mut invalid_expected_google = false;
        for raw in &policy.expected_google_countries {
            match normalize_country(raw) {
                Some(c) => {
                    expected_google.insert(c);
                }
                None => invalid_expected_google = true,
            }
        }
        if expected_google.is_empty() {
            if !allowed_countries.is_empty() {
                expected_google = allowed_countries.clone();
            } else if let Some(ref cc) = observed_country {
                expected_google.insert(cc.clone());
            }
        }

        let google_check_enabled =
            policy.require_google_geo_match || !policy.expected_google_countries.is_empty();
        if google_check_enabled {
            if invalid_expected_google {
                violations.push(EgressViolation::new(
                    EgressViolationCode::GoogleGeoDrift,
                    "expected_google_countries",
                    None,
                    effective_google_country.clone(),
                    "policy contains invalid expected_google_countries entry (fail-closed)",
                ));
            } else if let Some(ref g_cc) = effective_google_country {
                let redirect_conflict = google_from_field.is_some()
                    && google_from_redirect.is_some()
                    && google_from_field != google_from_redirect;
                let hk_or_cn_drift =
                    matches!(g_cc.as_str(), "HK" | "CN") && !expected_google.contains(g_cc);
                let blocked_hit = blocked_countries.contains(g_cc);
                let expected_mismatch =
                    !expected_google.is_empty() && !expected_google.contains(g_cc);

                if redirect_conflict || hk_or_cn_drift || blocked_hit || expected_mismatch {
                    let redirect_suffix = observation
                        .google_domain_redirect
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .map(|d| format!(" (redirect={})", d.trim()))
                        .unwrap_or_default();
                    violations.push(EgressViolation::new(
                        EgressViolationCode::GoogleGeoDrift,
                        "google_observed_country",
                        if expected_google.is_empty() {
                            None
                        } else {
                            Some(join_strings(&expected_google))
                        },
                        Some(g_cc.clone()),
                        format!(
                            "Google observed country {g_cc}{redirect_suffix} indicates geo-drift from expected [{}]",
                            join_strings(&expected_google)
                        ),
                    ));
                }
            } else if policy.fail_closed {
                record_missing(
                    "google_observed_country",
                    "Google observed country signal missing while Google geo-match is active",
                    &mut missing_fields,
                    &mut violations,
                );
            }
        } else if let Some(ref g_cc) = effective_google_country {
            // Defense-in-depth: even when `require_google_geo_match` is false, if a Google
            // signal was explicitly supplied and hits `blocked_countries`, flag drift.
            if blocked_countries.contains(g_cc) {
                violations.push(EgressViolation::new(
                    EgressViolationCode::GoogleGeoDrift,
                    "google_observed_country",
                    Some(format!("not in [{}]", join_strings(&blocked_countries))),
                    Some(g_cc.clone()),
                    format!("Google observed country {g_cc} is in blocked_countries"),
                ));
            }
        }

        if violations.is_empty() {
            EgressVerdict::Allowed
        } else {
            EgressVerdict::Blocked { violations }
        }
    }
}

fn join_ips(set: &BTreeSet<IpAddr>) -> String {
    set.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn join_cidrs(cidrs: &[CidrPrefix]) -> String {
    cidrs
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn join_asns(set: &BTreeSet<u32>) -> String {
    set.iter()
        .map(|a| format!("AS{a}"))
        .collect::<Vec<_>>()
        .join(",")
}

fn join_strings(set: &BTreeSet<String>) -> String {
    set.iter().cloned().collect::<Vec<_>>().join(",")
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_us_observation() -> EgressObservation {
        EgressObservation {
            ip: Some("203.0.113.42".to_string()),
            country: Some("US".to_string()),
            city: Some("Los Angeles".to_string()),
            asn: Some("AS13335".to_string()),
            is_datacenter: Some(false),
            dns_resolver_countries: vec!["US".to_string()],
            google_observed_country: Some("US".to_string()),
            google_domain_redirect: Some("www.google.com".to_string()),
            observed_at_unix_ms: 1_735_000_000_000,
            source: "multi-probe".to_string(),
        }
    }

    #[test]
    fn cidr_ipv4_ipv6_edges_and_mapped_ipv6_normalization() {
        // IPv4 /0, /24, /32 edges
        let v4_all = CidrPrefix::parse("0.0.0.0/0").unwrap();
        assert!(v4_all.contains("203.0.113.42".parse().unwrap()));
        assert!(!v4_all.contains("2001:db8::1".parse().unwrap()));

        let v4_24 = CidrPrefix::parse("203.0.113.99/24").unwrap();
        assert_eq!(v4_24.to_string(), "203.0.113.0/24");
        assert!(v4_24.contains("203.0.113.0".parse().unwrap()));
        assert!(v4_24.contains("203.0.113.255".parse().unwrap()));
        assert!(!v4_24.contains("203.0.114.0".parse().unwrap()));
        // IPv4-mapped IPv6 matches IPv4 CIDR
        assert!(v4_24.contains("::ffff:203.0.113.42".parse().unwrap()));

        let v4_32 = CidrPrefix::parse("203.0.113.42/32").unwrap();
        assert!(v4_32.contains("203.0.113.42".parse().unwrap()));
        assert!(v4_32.contains("::ffff:203.0.113.42".parse().unwrap()));
        assert!(!v4_32.contains("203.0.113.43".parse().unwrap()));

        // IPv4-mapped IPv6 CIDR normalized to IPv4 CIDR
        let mapped_cidr = CidrPrefix::parse("::ffff:203.0.113.0/120").unwrap();
        assert_eq!(mapped_cidr.to_string(), "203.0.113.0/24");
        assert!(mapped_cidr.contains("203.0.113.7".parse().unwrap()));
        assert!(mapped_cidr.contains("::ffff:203.0.113.7".parse().unwrap()));
        assert!(!mapped_cidr.contains("203.0.114.7".parse().unwrap()));

        // Pure IPv6 /0, /32, /128 edges
        let v6_all = CidrPrefix::parse("::/0").unwrap();
        assert!(v6_all.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6_all.contains("203.0.113.42".parse().unwrap()));

        let v6_32 = CidrPrefix::parse("2001:db8:abcd::1/32").unwrap();
        assert_eq!(v6_32.to_string(), "2001:db8::/32");
        assert!(v6_32.contains("2001:db8:ffff::9".parse().unwrap()));
        assert!(!v6_32.contains("2001:db9::1".parse().unwrap()));

        let v6_128 = CidrPrefix::parse("2001:db8::1/128").unwrap();
        assert!(v6_128.contains("2001:db8::1".parse().unwrap()));
        assert!(!v6_128.contains("2001:db8::2".parse().unwrap()));

        // Malformed / invalid prefix lengths fail closed
        for bad in [
            "",
            "203.0.113.1",
            "203.0.113.1/",
            "203.0.113.1/33",
            "203.0.113.1/-1",
            "203.0.113.1/+24",
            "203.0.113.1/024",
            "203.0.113.1/24/1",
            " 203.0.113.1/24",
            "2001:db8::1/129",
            "not-an-ip/24",
            "fe80::1%en0/64",
        ] {
            assert!(CidrPrefix::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn exact_ip_pinning_handles_ipv4_mapped_ipv6_and_blocks_mismatch() {
        let policy = EgressPinPolicy {
            exact_ips: vec!["203.0.113.42".to_string()],
            fail_closed: true,
            ..Default::default()
        };

        let mut obs = clean_us_observation();
        obs.ip = Some("::ffff:203.0.113.42".to_string());
        assert_eq!(EgressGuard::evaluate(&policy, &obs), EgressVerdict::Allowed);

        obs.ip = Some("198.51.100.9".to_string());
        let verdict = EgressGuard::evaluate(&policy, &obs);
        assert!(verdict.is_blocked());
        assert!(verdict.has_code(EgressViolationCode::IpNotPinned));
    }

    #[test]
    fn asn_normalization_matches_as_prefix_and_bare_number() {
        assert_eq!(normalize_asn("AS13335"), Some(13335));
        assert_eq!(normalize_asn("as13335"), Some(13335));
        assert_eq!(normalize_asn("13335"), Some(13335));
        assert_eq!(normalize_asn("AS0"), None);
        assert_eq!(normalize_asn("ASabc"), None);
        assert_eq!(normalize_asn(""), None);

        let policy = EgressPinPolicy {
            allowed_asns: vec!["13335".to_string()],
            fail_closed: true,
            ..Default::default()
        };
        let obs = clean_us_observation(); // asn = "AS13335"
        assert_eq!(EgressGuard::evaluate(&policy, &obs), EgressVerdict::Allowed);

        let mut wrong_asn = obs.clone();
        wrong_asn.asn = Some("AS7922".to_string());
        let verdict = EgressGuard::evaluate(&policy, &wrong_asn);
        assert!(verdict.has_code(EgressViolationCode::AsnMismatch));
    }

    #[test]
    fn google_hk_cn_drift_and_dns_country_mismatch_are_blocked() {
        let policy = EgressPinPolicy {
            allowed_countries: vec!["US".to_string()],
            blocked_countries: vec!["CN".to_string(), "HK".to_string()],
            require_dns_country_match: true,
            require_google_geo_match: true,
            expected_google_countries: vec!["US".to_string()],
            fail_closed: true,
            ..Default::default()
        };

        // Google redirects to .hk even though egress IP is US
        let mut hk_drift = clean_us_observation();
        hk_drift.google_observed_country = Some("HK".to_string());
        hk_drift.google_domain_redirect = Some("www.google.com.hk".to_string());
        let verdict = EgressGuard::evaluate(&policy, &hk_drift);
        assert!(verdict.has_code(EgressViolationCode::GoogleGeoDrift));

        // Google domain redirect alone (`.cn`) without explicit country field also triggers drift
        let mut cn_redirect = clean_us_observation();
        cn_redirect.google_observed_country = None;
        cn_redirect.google_domain_redirect = Some("www.google.cn".to_string());
        let verdict_cn = EgressGuard::evaluate(&policy, &cn_redirect);
        assert!(verdict_cn.has_code(EgressViolationCode::GoogleGeoDrift));

        // DNS resolver leak to CN/HK
        let mut dns_leak = clean_us_observation();
        dns_leak.dns_resolver_countries = vec!["US".to_string(), "CN".to_string()];
        let verdict_dns = EgressGuard::evaluate(&policy, &dns_leak);
        assert!(verdict_dns.has_code(EgressViolationCode::DnsGeoMismatch));
    }

    #[test]
    fn missing_fields_fail_closed_and_full_clean_policy_passes() {
        let strict_policy = EgressPinPolicy {
            exact_ips: vec!["203.0.113.42".to_string()],
            allowed_cidrs: vec!["203.0.113.0/24".to_string()],
            allowed_asns: vec!["AS13335".to_string()],
            allowed_countries: vec!["US".to_string()],
            blocked_countries: vec!["CN".to_string(), "HK".to_string()],
            allowed_cities: vec!["Los Angeles".to_string()],
            forbid_datacenter: true,
            require_dns_country_match: true,
            require_google_geo_match: true,
            expected_google_countries: vec!["US".to_string()],
            fail_closed: true,
        };

        // Clean pass
        let clean = clean_us_observation();
        assert_eq!(
            EgressGuard::evaluate(&strict_policy, &clean),
            EgressVerdict::Allowed
        );

        // Empty observation -> fail closed with E_EGRESS_DATA_MISSING across pinned fields
        let empty = EgressObservation::default();
        let verdict = EgressGuard::evaluate(&strict_policy, &empty);
        assert!(verdict.is_blocked());
        assert!(verdict.has_code(EgressViolationCode::EgressDataMissing));
        let fields: BTreeSet<&str> = verdict
            .violations()
            .iter()
            .map(|v| v.field.as_str())
            .collect();
        for required in [
            "ip",
            "asn",
            "country",
            "city",
            "is_datacenter",
            "dns_resolver_countries",
            "google_observed_country",
        ] {
            assert!(fields.contains(required), "missing violation for {required}");
        }

        // Datacenter / city / country violations serialize exact E_* wire codes
        let mut dc_bad = clean.clone();
        dc_bad.is_datacenter = Some(true);
        dc_bad.city = Some("New York".to_string());
        dc_bad.country = Some("CN".to_string());
        let dc_verdict = EgressGuard::evaluate(&strict_policy, &dc_bad);
        assert!(dc_verdict.has_code(EgressViolationCode::DatacenterIpForbidden));
        assert!(dc_verdict.has_code(EgressViolationCode::CityNotAllowed));
        assert!(dc_verdict.has_code(EgressViolationCode::CountryBlocked));
        assert!(dc_verdict.has_code(EgressViolationCode::CountryNotAllowed));
        let json_str = serde_json::to_string(&dc_verdict).unwrap();
        assert!(json_str.contains("\"E_DATACENTER_IP_FORBIDDEN\""));
        assert!(json_str.contains("\"E_CITY_NOT_ALLOWED\""));
        assert!(json_str.contains("\"E_COUNTRY_BLOCKED\""));
        assert!(json_str.contains("\"E_COUNTRY_NOT_ALLOWED\""));
    }

    #[test]
    fn ipv6_cidr_fail_open_missing_contradictory_google_and_malformed_policy() {
        // Pure IPv6 CIDR evaluation
        let v6_policy = EgressPinPolicy {
            allowed_cidrs: vec!["2001:db8::/32".to_string()],
            fail_closed: true,
            ..Default::default()
        };
        let mut obs = clean_us_observation();
        obs.ip = Some("2001:db8:abcd::42".to_string());
        assert_eq!(EgressGuard::evaluate(&v6_policy, &obs), EgressVerdict::Allowed);

        obs.ip = Some("2001:db9::1".to_string());
        let v6_mismatch = EgressGuard::evaluate(&v6_policy, &obs);
        assert!(v6_mismatch.has_code(EgressViolationCode::CidrMismatch));

        // Contradictory Google country ("US") vs redirect ("www.google.com.hk") blocks as drift
        let g_policy = EgressPinPolicy {
            require_google_geo_match: true,
            expected_google_countries: vec!["US".to_string()],
            fail_closed: true,
            ..Default::default()
        };
        let mut conflict = clean_us_observation();
        conflict.google_observed_country = Some("US".to_string());
        conflict.google_domain_redirect = Some("www.google.com.hk".to_string());
        assert!(EgressGuard::evaluate(&g_policy, &conflict)
            .has_code(EgressViolationCode::GoogleGeoDrift));

        // Malformed policy CIDR fails closed even with valid IP
        let bad_policy = EgressPinPolicy {
            allowed_cidrs: vec!["203.0.113.0/99".to_string()],
            fail_closed: true,
            ..Default::default()
        };
        assert!(EgressGuard::evaluate(&bad_policy, &clean_us_observation())
            .has_code(EgressViolationCode::CidrMismatch));

        // fail_closed: false skips E_EGRESS_DATA_MISSING on missing fields but still blocks explicit mismatch
        let relaxed = EgressPinPolicy {
            allowed_countries: vec!["US".to_string()],
            fail_closed: false,
            ..Default::default()
        };
        assert_eq!(
            EgressGuard::evaluate(&relaxed, &EgressObservation::default()),
            EgressVerdict::Allowed
        );
        let mut wrong_cc = EgressObservation::default();
        wrong_cc.country = Some("JP".to_string());
        assert!(EgressGuard::evaluate(&relaxed, &wrong_cc)
            .has_code(EgressViolationCode::CountryNotAllowed));
    }

    #[test]
    fn blocked_countries_supports_alpha3_and_fails_closed_on_invalid_entry() {
        // Alpha-3 codes accepted by `cm_proto::policy::EgressPinPolicy::validate()`
        // normalize accurately and block matching egress countries.
        let alpha3_policy = EgressPinPolicy {
            blocked_countries: vec![
                "HKG".to_string(),
                "RUS".to_string(),
                "IRN".to_string(),
                "PRK".to_string(),
                "MAC".to_string(),
                "TWN".to_string(),
                "BLR".to_string(),
                "SYR".to_string(),
                "CUB".to_string(),
            ],
            fail_closed: true,
            ..Default::default()
        };
        alpha3_policy.validate().unwrap();

        let mut hk_obs = clean_us_observation();
        hk_obs.country = Some("HK".to_string());
        assert!(EgressGuard::evaluate(&alpha3_policy, &hk_obs)
            .has_code(EgressViolationCode::CountryBlocked));

        let mut ru_obs = clean_us_observation();
        ru_obs.country = Some("RU".to_string());
        assert!(EgressGuard::evaluate(&alpha3_policy, &ru_obs)
            .has_code(EgressViolationCode::CountryBlocked));

        assert_eq!(
            EgressGuard::evaluate(&alpha3_policy, &clean_us_observation()),
            EgressVerdict::Allowed
        );

        // Unrecognized blocked_countries entry MUST fail closed (never silently drop to {}).
        let bad_blocked = EgressPinPolicy {
            blocked_countries: vec!["ZZZ".to_string()],
            fail_closed: true,
            ..Default::default()
        };
        let verdict = EgressGuard::evaluate(&bad_blocked, &clean_us_observation());
        assert!(verdict.is_blocked());
        assert!(verdict.has_code(EgressViolationCode::CountryBlocked));
    }
}
