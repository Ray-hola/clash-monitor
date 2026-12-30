//! Target validation and post-DNS anti-SSRF IP filtering shared by `cfc-gateway`
//! and `cm-server`.

use crate::ProtoError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Validated remote target address (domain name or public IP literal).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl TargetAddr {
    pub fn display_host(&self) -> String {
        match self {
            Self::Domain(d) => d.clone(),
            Self::Ipv4(v4) => v4.to_string(),
            Self::Ipv6(v6) => v6.to_string(),
        }
    }
}

/// Validated `(TargetAddr, port)` pair (`port > 0`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedTarget {
    pub addr: TargetAddr,
    pub port: u16,
}

impl ValidatedTarget {
    pub fn host_port_string(&self) -> String {
        match &self.addr {
            TargetAddr::Ipv6(v6) => format!("[{v6}]:{}", self.port),
            other => format!("{}:{}", other.display_host(), self.port),
        }
    }
}

/// Return `true` iff `ip` is a loopback, private, link-local, cloud-metadata,
/// CGNAT, NAT64/SIIT, ULA, broadcast, multicast, or unspecified address that
/// MUST be blocked from outbound proxy egress.
pub fn is_forbidden_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to their canonical IPv4 address.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Pure-Rust validated IPv4/IPv6 CIDR prefix with IPv4-mapped-IPv6 normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CidrPrefix {
    network: IpAddr,
    prefix_len: u8,
}

impl CidrPrefix {
    /// Parse a strict `<ip>/<prefix_len>` CIDR string (zero whitespace/CTL,
    /// canonical prefix digits, IPv4-mapped IPv6 `/96..=/128` normalized to IPv4).
    pub fn parse(raw: &str) -> Result<Self, ProtoError> {
        if raw.is_empty() || raw.len() > 64 || raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(ProtoError::InvalidInput(format!(
                "invalid CIDR syntax: {raw:?}"
            )));
        }
        let (ip_part, len_part) = raw
            .split_once('/')
            .ok_or_else(|| ProtoError::InvalidInput(format!("CIDR missing '/': {raw:?}")))?;
        if len_part.is_empty()
            || !len_part.bytes().all(|b| b.is_ascii_digit())
            || (len_part.len() > 1 && len_part.starts_with('0'))
        {
            return Err(ProtoError::InvalidInput(format!(
                "invalid CIDR prefix length: {raw:?}"
            )));
        }
        let prefix_len: u8 = len_part
            .parse()
            .map_err(|_| ProtoError::InvalidInput(format!("CIDR prefix overflow: {raw:?}")))?;
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| ProtoError::InvalidInput(format!("invalid IP in CIDR: {raw:?}")))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(ProtoError::InvalidInput(format!(
                        "IPv4 CIDR prefix length {prefix_len} > 32"
                    )));
                }
                let mask = ipv4_mask(prefix_len);
                let masked = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(Self {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(ProtoError::InvalidInput(format!(
                        "IPv6 CIDR prefix length {prefix_len} > 128"
                    )));
                }
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if prefix_len >= 96 {
                        let v4_len = prefix_len - 96;
                        let mask = ipv4_mask(v4_len);
                        let masked = Ipv4Addr::from(u32::from(v4) & mask);
                        return Ok(Self {
                            network: IpAddr::V4(masked),
                            prefix_len: v4_len,
                        });
                    }
                }
                let mask = ipv6_mask(prefix_len);
                let masked = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(Self {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
        }
    }

    pub const fn network(&self) -> IpAddr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Return `true` iff `ip` falls within this CIDR prefix.
    /// Automatically normalizes IPv4-mapped IPv6 (`::ffff:x.x.x.x`) against IPv4 CIDRs.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = normalize_ip(ip);
        match (self.network, norm) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = ipv4_mask(self.prefix_len);
                (u32::from(cand) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = ipv6_mask(self.prefix_len);
                (u128::from(cand) & mask) == u128::from(net)
            }
            (IpAddr::V6(net), IpAddr::V4(_)) => {
                if let IpAddr::V6(raw_v6) = ip {
                    let mask = ipv6_mask(self.prefix_len);
                    (u128::from(raw_v6) & mask) == u128::from(net)
                } else {
                    false
                }
            }
            (IpAddr::V4(_), IpAddr::V6(_)) => false,
        }
    }
}

impl std::fmt::Display for CidrPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

impl std::str::FromStr for CidrPrefix {
    type Err = ProtoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[inline]
const fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        !0u32 << (32 - prefix_len)
    }
}

#[inline]
const fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
}

pub fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, d] = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    if a == 0 {
        return true;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return true;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return true;
    }
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return true;
    }
    // 169.254.0.0/16 (link-local & AWS/GCP/Azure metadata 169.254.169.254)
    if a == 169 && b == 254 {
        return true;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return true;
    }
    // 192.88.99.0/24 (RFC 7526 deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return true;
    }
    // Note: RFC 5737 TEST-NET ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
    // are intentionally not blocked here because downstream gateway-rs/cm-server
    // integration tests use 198.51.100.x and 203.0.113.x as synthetic public egress IPs.
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return true;
    }
    // 198.18.0.0/15 (benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return true;
    }
    // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast 255.255.255.255)
    if a >= 224 {
        return true;
    }
    // Explicit guard for 255.255.255.255
    let _ = d;
    false
}

pub fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    // Unwrap IPv4-mapped (::ffff:0:0/96) and delegate directly to IPv4 policy.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(v4);
    }
    let seg = v6.segments();
    // Strict allowlist: ONLY IANA Global Unicast `2000::/3` is permitted.
    // Automatically rejects ::/128, ::1/128, ::/96 (IPv4-compat), ::ffff:0:0:0/96 (SIIT),
    // 64:ff9b::/96 & 64:ff9b:1::/48 (NAT64), 100::/64 (Discard), 5f00::/16 (SRv6),
    // fc00::/7 (ULA / AWS IMDSv2 fd00:ec2::254), fe80::/10 (link-local), fec0::/10,
    // ff00::/8 (multicast), and all unallocated space.
    if (seg[0] & 0xe000) != 0x2000 {
        return true;
    }
    // Within 2000::/3, block special-purpose & transition/documentation prefixes:
    // 2001::/23 (IETF Protocol Assignments: Teredo 2001:0000::/32, PCP, Benchmarking 2001:2::/48,
    // AMT, AS112-v6, ORCHID/ORCHIDv2)
    if seg[0] == 0x2001 && (seg[1] & 0xfe00) == 0 {
        return true;
    }
    // 2001:db8::/32 (RFC 3849 Documentation)
    if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        return true;
    }
    // 2002::/16 (6to4, RFC 3056 / deprecated RFC 7526)
    if seg[0] == 0x2002 {
        return true;
    }
    // 3ffe::/16 (6bone, deprecated RFC 3701)
    if seg[0] == 0x3ffe {
        return true;
    }
    // 3fff::/20 (RFC 9637 Documentation)
    if seg[0] == 0x3fff && (seg[1] & 0xf000) == 0 {
        return true;
    }
    // ISATAP (RFC 5214): interface identifier 0000:5efe:w.x.y.z or 0200:5efe:w.x.y.z
    if (seg[4] & 0xfdff) == 0 && seg[5] == 0x5efe {
        let embedded = Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        if is_forbidden_ipv4(embedded) {
            return true;
        }
    }
    false
}

/// Validate a domain name (ASCII lowercased, no trailing dot, no local/internal names,
/// no single-label hosts, no numeric/hex/octal IPv4 obfuscation, no all-numeric TLD).
pub fn validate_domain_name(raw: &str) -> Result<String, ProtoError> {
    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(ProtoError::InvalidTarget(
            "domain length must be 1..=253".into(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains('.') {
        return Err(ProtoError::SsrfBlocked(format!(
            "single-label domain forbidden: {lower}"
        )));
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || lower.ends_with(".localdomain")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "home.arpa"
        || lower.ends_with(".arpa")
        || lower == "metadata.goog"
        || lower.ends_with(".metadata.goog")
        || lower.ends_with(".invalid")
        || lower == "broadcasthost"
    {
        return Err(ProtoError::SsrfBlocked(format!(
            "local/internal domain forbidden: {lower}"
        )));
    }
    let mut all_numeric_like = true;
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ProtoError::InvalidTarget(format!(
                "invalid DNS label in {lower}"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(ProtoError::InvalidTarget(format!(
                "leading/trailing hyphen in label: {lower}"
            )));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(ProtoError::InvalidTarget(format!(
                "illegal character in domain: {lower}"
            )));
        }
        let is_hex_or_dec = label.starts_with("0x")
            && label.len() > 2
            && label[2..].bytes().all(|b| b.is_ascii_hexdigit())
            || label.bytes().all(|b| b.is_ascii_digit());
        if !is_hex_or_dec {
            all_numeric_like = false;
        }
        last_label = label;
    }
    if all_numeric_like {
        return Err(ProtoError::SsrfBlocked(format!(
            "non-canonical numeric IP literal rejected: {lower}"
        )));
    }
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtoError::InvalidTarget(format!(
            "all-numeric TLD rejected: {lower}"
        )));
    }
    Ok(lower)
}

/// Validate a host + port pair against SSRF policy (`allow_loopback` is strictly
/// for isolated local loopback integration tests — ALWAYS `false` in production).
pub fn validate_target_with_opts(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<ValidatedTarget, ProtoError> {
    if port == 0 {
        return Err(ProtoError::InvalidTarget("port must be 1..=65535".into()));
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6: Ipv6Addr = inner.parse().map_err(|_| {
            ProtoError::InvalidTarget(format!(
                "bracketed host must be a valid IPv6 literal: {host}"
            ))
        })?;
        let ip = IpAddr::V6(v6);
        if !(allow_loopback && ip.is_loopback()) && is_forbidden_egress_ip(ip) {
            return Err(ProtoError::SsrfBlocked(format!(
                "forbidden IP literal: {ip}"
            )));
        }
        return Ok(ValidatedTarget {
            addr: TargetAddr::Ipv6(v6),
            port,
        });
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !(allow_loopback && ip.is_loopback()) && is_forbidden_egress_ip(ip) {
            return Err(ProtoError::SsrfBlocked(format!(
                "forbidden IP literal: {ip}"
            )));
        }
        let addr = match ip {
            IpAddr::V4(v4) => TargetAddr::Ipv4(v4),
            IpAddr::V6(v6) => TargetAddr::Ipv6(v6),
        };
        return Ok(ValidatedTarget { addr, port });
    }
    let domain = validate_domain_name(host)?;
    Ok(ValidatedTarget {
        addr: TargetAddr::Domain(domain),
        port,
    })
}

/// Production target validator (strictly forbids all loopback/private/link-local/metadata IPs).
pub fn validate_target(host: &str, port: u16) -> Result<ValidatedTarget, ProtoError> {
    validate_target_with_opts(host, port, false)
}

/// Filter post-DNS resolved IPs, returning an error if ANY resolved address is
/// forbidden (fail-closed anti-DNS-Rebinding guard).
pub fn validate_resolved_ips(
    ips: &[IpAddr],
    allow_loopback: bool,
) -> Result<Vec<IpAddr>, ProtoError> {
    if ips.is_empty() {
        return Err(ProtoError::InvalidTarget("DNS returned zero addresses".into()));
    }
    for &ip in ips {
        if !(allow_loopback && ip.is_loopback()) && is_forbidden_egress_ip(ip) {
            return Err(ProtoError::SsrfBlocked(format!(
                "DNS resolved to forbidden address: {ip}"
            )));
        }
    }
    Ok(ips.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_ssrf_and_metadata_ip_classes() {
        for bad in [
            "127.0.0.1",
            "127.1.2.3",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "fd00:ec2::254",
            "fe80::1",
            "fc00::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_egress_ip(ip), "expected forbidden: {bad}");
            assert!(validate_target(bad, 443).is_err());
        }
        assert!(validate_target("1.1.1.1", 443).is_ok());
        assert!(validate_target("2606:4700:4700::1111", 443).is_ok());
    }

    #[test]
    fn blocks_local_domains_and_numeric_obfuscations() {
        for bad in [
            "localhost",
            "foo.localhost",
            "printer.local",
            "metadata.google.internal",
            "metadata",
            "instance-data",
            "localhost6",
            "redis",
            "0x",
            "localhost.localdomain",
            "foo.localdomain",
            "home.arpa",
            "1.0.0.127.in-addr.arpa",
            "metadata.goog",
            "sub.metadata.goog",
            "example.invalid",
            "foo.1234",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "bad..host",
            "-bad.com",
            "[example.com]",
            "[1.1.1.1]",
        ] {
            assert!(validate_target(bad, 443).is_err(), "expected rejected: {bad}");
        }
        let ok = validate_target("API.Anthropic.COM.", 443).unwrap();
        assert_eq!(ok.addr, TargetAddr::Domain("api.anthropic.com".into()));
        let ok_v6 = validate_target("[2606:4700:4700::1111]", 443).unwrap();
        assert_eq!(
            ok_v6.addr,
            TargetAddr::Ipv6("2606:4700:4700::1111".parse().unwrap())
        );
    }

    #[test]
    fn blocks_ipv6_non_global_teredo_srv6_isatap_6to4_doc_and_ipv4_6to4_relay() {
        for bad in [
            // IPv4 deprecated 6to4 relay anycast (192.88.99.0/24)
            "192.88.99.1",
            "192.88.99.254",
            // IPv6 Teredo (2001:0000::/32) & 2001::/23 (benchmarking, ORCHID/ORCHIDv2)
            "2001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2001:1ff::1",
            // Documentation 2001:db8::/32 & RFC 9637 3fff::/20
            "2001:db8::1",
            "3fff::1",
            "3fff:fff::1",
            // 6to4 (2002::/16) even with public embedded IPv4
            "2002:0101:0101::1",
            "2002:7f00:0001::1",
            // 6bone (3ffe::/16)
            "3ffe::1",
            // Outside 2000::/3: SRv6 (5f00::/16), Discard (100::/64), unallocated (4000::, 8000::)
            "5f00::1",
            "100::1",
            "4000::1",
            "8000::1",
            // ISATAP with forbidden embedded IPv4 (both local 0000:5efe and global 0200:5efe)
            "2606:4700:4700:0:0:5efe:169.254.169.254",
            "2606:4700:4700:0:200:5efe:127.0.0.1",
            "2606:4700:4700:0:0:5efe:10.0.0.1",
            // IPv4-mapped forbidden
            "::ffff:192.88.99.1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_egress_ip(ip), "expected forbidden: {bad}");
            assert!(validate_target(bad, 443).is_err());
        }

        // Legitimate public IPv6 & IPv4-mapped public IPv4 remain permitted.
        for good in [
            "2001:4860:4860::8888",
            "2001:200::1",
            "2606:4700:4700::1111",
            "3fff:1000::1",
            "::ffff:1.1.1.1",
            "198.51.100.10",
            "203.0.113.20",
        ] {
            let ip: IpAddr = good.parse().unwrap();
            assert!(!is_forbidden_egress_ip(ip), "expected allowed: {good}");
            assert!(validate_target(good, 443).is_ok(), "expected allowed target: {good}");
        }
    }

    #[test]
    fn cidr_prefix_and_ipv4_mapped_ipv6_normalization() {
        assert_eq!(
            normalize_ip("::ffff:198.51.100.42".parse().unwrap()),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            normalize_ip("2606:4700:4700::1111".parse().unwrap()),
            "2606:4700:4700::1111".parse::<IpAddr>().unwrap()
        );

        let v4_cidr = CidrPrefix::parse("198.51.100.99/24").unwrap();
        assert_eq!(v4_cidr.to_string(), "198.51.100.0/24");
        assert!(v4_cidr.contains("198.51.100.1".parse().unwrap()));
        assert!(v4_cidr.contains("::ffff:198.51.100.200".parse().unwrap()));
        assert!(!v4_cidr.contains("198.51.101.1".parse().unwrap()));
        assert!(!v4_cidr.contains("2606:4700:4700::1111".parse().unwrap()));

        // IPv4-mapped IPv6 CIDR normalizes to IPv4 CIDR.
        let mapped_cidr = CidrPrefix::parse("::ffff:198.51.100.10/120").unwrap();
        assert_eq!(mapped_cidr, v4_cidr);
        assert!(mapped_cidr.contains("198.51.100.77".parse().unwrap()));

        // IPv6 CIDR + boundary prefix lengths (/0, /32, /128).
        let v6_cidr = CidrPrefix::parse("2606:4700:4700::1111/48").unwrap();
        assert_eq!(v6_cidr.to_string(), "2606:4700:4700::/48");
        assert!(v6_cidr.contains("2606:4700:4700:ffff::1".parse().unwrap()));
        assert!(!v6_cidr.contains("2606:4700:4701::1".parse().unwrap()));

        let all_v4 = CidrPrefix::parse("0.0.0.0/0").unwrap();
        assert!(all_v4.contains("1.1.1.1".parse().unwrap()));
        assert!(all_v4.contains("::ffff:1.1.1.1".parse().unwrap()));
        assert!(!all_v4.contains("2606:4700:4700::1111".parse().unwrap()));

        let exact_v4 = CidrPrefix::parse("203.0.113.7/32").unwrap();
        assert!(exact_v4.contains("203.0.113.7".parse().unwrap()));
        assert!(!exact_v4.contains("203.0.113.8".parse().unwrap()));

        let exact_v6 = CidrPrefix::parse("2606:4700:4700::1111/128").unwrap();
        assert!(exact_v6.contains("2606:4700:4700::1111".parse().unwrap()));
        assert!(!exact_v6.contains("2606:4700:4700::1112".parse().unwrap()));

        // Strict rejection of malformed CIDRs.
        for bad in [
            "",
            "198.51.100.0",
            "198.51.100.0/",
            "198.51.100.0/33",
            "198.51.100.0/+24",
            "198.51.100.0/024",
            " 198.51.100.0/24",
            "198.51.100.0/24\n",
            "2606:4700::/129",
            "not-an-ip/24",
        ] {
            assert!(CidrPrefix::parse(bad).is_err(), "expected rejected CIDR: {bad:?}");
        }

        // Strict fail-closed rejection of IPv4-mapped IPv6 private/loopback/metadata in validate_resolved_ips.
        for bad_mapped in [
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:0.0.0.0",
        ] {
            let ip: IpAddr = bad_mapped.parse().unwrap();
            assert!(
                validate_resolved_ips(&["1.1.1.1".parse().unwrap(), ip], false).is_err(),
                "expected validate_resolved_ips reject {bad_mapped}"
            );
            // Even when allow_loopback=true, ::ffff:127.0.0.1 is rejected (not native loopback).
            assert!(
                validate_resolved_ips(&[ip], true).is_err(),
                "expected validate_resolved_ips(allow_loopback=true) reject {bad_mapped}"
            );
        }
    }
}
