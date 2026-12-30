//! Shared egress pinning, multi-slot tiering, anti-location-poisoning level,
//! and IP hygiene lifecycle types shared across `cm-proto`, `gateway-rs`, and `checks-rs`.

use crate::ssrf::CidrPrefix;
use crate::ProtoError;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

fn default_true() -> bool {
    true
}

/// Risk / isolation tier for an outbound proxy slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotTier {
    HighRiskClean,
    #[default]
    Standard,
    Quarantine,
}

impl SlotTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HighRiskClean => "high_risk_clean",
            Self::Standard => "standard",
            Self::Quarantine => "quarantine",
        }
    }
}

/// Zero-MITM anti-location-poisoning / location telemetry shield level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AntiLocationLevel {
    Off,
    #[default]
    Standard,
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
}

/// Lifecycle hygiene state tracked per egress IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpHealthState {
    #[default]
    Unverified,
    Healthy,
    GeoDrifted,
    Compromised,
    Quarantined,
    RecoveryPending,
}

impl IpHealthState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unverified => "unverified",
            Self::Healthy => "healthy",
            Self::GeoDrifted => "geo_drifted",
            Self::Compromised => "compromised",
            Self::Quarantined => "quarantined",
            Self::RecoveryPending => "recovery_pending",
        }
    }

    /// Strict fail-closed tier eligibility check:
    /// - `HighRiskClean` requires `Healthy` exclusively.
    /// - `Standard` permits `Healthy`, `Unverified`, or `RecoveryPending`
    ///   (refuses `GeoDrifted`, `Compromised`, `Quarantined`).
    /// - `Quarantine` permits any IP state for isolated diagnostic/recovery slots.
    pub const fn is_eligible_for_tier(self, tier: SlotTier) -> bool {
        match tier {
            SlotTier::HighRiskClean => matches!(self, Self::Healthy),
            SlotTier::Standard => matches!(
                self,
                Self::Healthy | Self::Unverified | Self::RecoveryPending
            ),
            SlotTier::Quarantine => true,
        }
    }
}

/// Strict fail-closed egress IP / CIDR / ASN / geo / Google-region pinning policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPinPolicy {
    #[serde(default)]
    pub exact_ips: Vec<String>,
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub allowed_asns: Vec<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub allowed_cities: Vec<String>,
    #[serde(default)]
    pub forbid_datacenter: bool,
    #[serde(default)]
    pub require_dns_country_match: bool,
    #[serde(default)]
    pub require_google_geo_match: bool,
    #[serde(default)]
    pub expected_google_countries: Vec<String>,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
}

impl Default for EgressPinPolicy {
    fn default() -> Self {
        Self {
            exact_ips: Vec::new(),
            allowed_cidrs: Vec::new(),
            allowed_asns: Vec::new(),
            allowed_countries: Vec::new(),
            blocked_countries: Vec::new(),
            allowed_cities: Vec::new(),
            forbid_datacenter: false,
            require_dns_country_match: false,
            require_google_geo_match: false,
            expected_google_countries: Vec::new(),
            fail_closed: true,
        }
    }
}

fn validate_country_code(raw: &str, field: &str) -> Result<(), ProtoError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(ProtoError::InvalidInput(format!(
            "control character in {field}: {raw:?}"
        )));
    }
    let trimmed = raw.trim();
    if trimmed.len() < 2
        || trimmed.len() > 3
        || !trimmed.bytes().all(|b| b.is_ascii_alphabetic())
    {
        return Err(ProtoError::InvalidInput(format!(
            "invalid country code in {field}: {raw:?}"
        )));
    }
    Ok(())
}

fn validate_asn(raw: &str) -> Result<(), ProtoError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(ProtoError::InvalidInput(format!(
            "control character in ASN: {raw:?}"
        )));
    }
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .or_else(|| trimmed.strip_prefix("As"))
        .or_else(|| trimmed.strip_prefix("aS"))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidInput(format!("invalid ASN: {raw:?}")));
    }
    let val: u32 = digits
        .parse()
        .map_err(|_| ProtoError::InvalidInput(format!("ASN out of u32 range: {raw:?}")))?;
    if val == 0 {
        return Err(ProtoError::InvalidInput("ASN must be > 0".into()));
    }
    Ok(())
}

impl EgressPinPolicy {
    /// Validate syntax of all configured pinning fields fail-closed.
    pub fn validate(&self) -> Result<(), ProtoError> {
        for raw_ip in &self.exact_ips {
            if raw_ip.bytes().any(|b| b <= 0x20 || b >= 0x7f) || raw_ip.parse::<IpAddr>().is_err() {
                return Err(ProtoError::InvalidInput(format!(
                    "invalid exact_ips entry: {raw_ip:?}"
                )));
            }
        }
        for cidr in &self.allowed_cidrs {
            CidrPrefix::parse(cidr)?;
        }
        for asn in &self.allowed_asns {
            validate_asn(asn)?;
        }
        for cc in &self.allowed_countries {
            validate_country_code(cc, "allowed_countries")?;
        }
        for cc in &self.blocked_countries {
            validate_country_code(cc, "blocked_countries")?;
        }
        for cc in &self.expected_google_countries {
            validate_country_code(cc, "expected_google_countries")?;
        }
        for city in &self.allowed_cities {
            let trimmed = city.trim();
            if city.chars().any(|c| c.is_control()) || trimmed.is_empty() || trimmed.len() > 64 {
                return Err(ProtoError::InvalidInput(format!(
                    "invalid allowed_cities entry: {city:?}"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_enums_serde_snake_case_and_tier_eligibility() {
        assert_eq!(
            serde_json::to_string(&SlotTier::HighRiskClean).unwrap(),
            "\"high_risk_clean\""
        );
        assert_eq!(
            serde_json::to_string(&AntiLocationLevel::Paranoid).unwrap(),
            "\"paranoid\""
        );
        assert_eq!(
            serde_json::to_string(&IpHealthState::RecoveryPending).unwrap(),
            "\"recovery_pending\""
        );
        assert_eq!(
            serde_json::from_str::<IpHealthState>("\"geo_drifted\"").unwrap(),
            IpHealthState::GeoDrifted
        );

        // HighRiskClean accepts ONLY Healthy.
        assert!(IpHealthState::Healthy.is_eligible_for_tier(SlotTier::HighRiskClean));
        for blocked in [
            IpHealthState::Unverified,
            IpHealthState::GeoDrifted,
            IpHealthState::Compromised,
            IpHealthState::Quarantined,
            IpHealthState::RecoveryPending,
        ] {
            assert!(!blocked.is_eligible_for_tier(SlotTier::HighRiskClean));
        }

        // Standard rejects GeoDrifted / Compromised / Quarantined.
        assert!(IpHealthState::Healthy.is_eligible_for_tier(SlotTier::Standard));
        assert!(IpHealthState::Unverified.is_eligible_for_tier(SlotTier::Standard));
        assert!(IpHealthState::RecoveryPending.is_eligible_for_tier(SlotTier::Standard));
        assert!(!IpHealthState::GeoDrifted.is_eligible_for_tier(SlotTier::Standard));
        assert!(!IpHealthState::Compromised.is_eligible_for_tier(SlotTier::Standard));
        assert!(!IpHealthState::Quarantined.is_eligible_for_tier(SlotTier::Standard));

        // Quarantine permits any state.
        assert!(IpHealthState::Quarantined.is_eligible_for_tier(SlotTier::Quarantine));
    }

    #[test]
    fn egress_pin_policy_defaults_and_validation() {
        let def: EgressPinPolicy = serde_json::from_str("{}").unwrap();
        assert!(def.fail_closed);
        assert!(def.exact_ips.is_empty());
        def.validate().unwrap();

        let good = EgressPinPolicy {
            exact_ips: vec!["198.51.100.10".into()],
            allowed_cidrs: vec!["198.51.100.0/24".into(), "2606:4700:4700::/48".into()],
            allowed_asns: vec!["AS13335".into(), "64512".into()],
            allowed_countries: vec!["US".into(), "JP".into()],
            blocked_countries: vec!["CN".into(), "HK".into()],
            allowed_cities: vec!["Los Angeles".into()],
            forbid_datacenter: true,
            require_dns_country_match: true,
            require_google_geo_match: true,
            expected_google_countries: vec!["US".into()],
            fail_closed: true,
        };
        good.validate().unwrap();
        let rt: EgressPinPolicy =
            serde_json::from_str(&serde_json::to_string(&good).unwrap()).unwrap();
        assert_eq!(rt, good);

        // Reject invalid exact IP, CIDR, ASN, country code, city with CTL.
        let mut bad = good.clone();
        bad.exact_ips = vec!["not-an-ip".into()];
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.allowed_cidrs = vec!["198.51.100.0/33".into()];
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.allowed_asns = vec!["AS0".into()];
        assert!(bad.validate().is_err());

        let mut bad = good.clone();
        bad.allowed_countries = vec!["USA1".into()];
        assert!(bad.validate().is_err());

        let mut bad = good;
        bad.allowed_cities = vec!["Tokyo\r\n".into()];
        assert!(bad.validate().is_err());
    }
}
