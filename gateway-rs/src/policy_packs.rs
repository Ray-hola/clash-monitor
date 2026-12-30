//! Symmetric, pluggable Policy Pack templates (`policy_packs`).
//!
//! Decouples application domain policies, anti-location shield levels, and
//! recommended egress-pinning defaults from any single vendor: Claude AI is
//! simply one built-in template alongside cross-border e-commerce, multi-provider
//! AI, privacy audit, and user-defined custom packs.

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;

pub const PACK_CLAUDE_AI_STRICT: &str = "claude_ai_strict";
pub const PACK_CROSS_BORDER_ECOMMERCE: &str = "cross_border_ecommerce";
pub const PACK_AI_MULTI_PROVIDER: &str = "ai_multi_provider";
pub const PACK_PRIVACY_AUDIT: &str = "privacy_audit";
pub const PACK_CUSTOM: &str = "custom";

/// Maximum rules allowed inside a policy pack (matches `intercept::MAX_TRAFFIC_RULES`).
pub const MAX_POLICY_PACK_RULES: usize = 256;

/// Maximum byte length for a rule note (matches `intercept::MAX_RULE_NOTE_BYTES`).
pub const MAX_POLICY_PACK_NOTE_BYTES: usize = 256;

/// Traffic policy mode mirror (exact `snake_case` wire schema of `intercept::TrafficPolicyMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyPackTrafficMode {
    #[default]
    Observe,
    DenyList,
    AllowList,
}

/// Rule action mirror (exact `snake_case` wire schema of `intercept::RuleAction`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyPackRuleAction {
    Allow,
    Deny,
}

/// Anti-location shield level mirror (exact `snake_case` wire schema of
/// `anti_location::AntiLocationLevel` and `cm_proto::policy::AntiLocationLevel`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyPackAntiLocationLevel {
    Off,
    #[default]
    Standard,
    Paranoid,
}

/// Single rule inside a policy pack (JSON-identical to `intercept::TrafficRule`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPackRule {
    pub id: String,
    pub pattern: String,
    pub action: PolicyPackRuleAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_scope: Option<String>,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl PolicyPackRule {
    fn allow(id: &'static str, pattern: &'static str, note: &'static str) -> Self {
        Self {
            id: id.to_string(),
            pattern: pattern.to_string(),
            action: PolicyPackRuleAction::Allow,
            app_scope: None,
            builtin: true,
            note: Some(note.to_string()),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err("rule id must be 1..=64 chars".into());
        }
        if let Some(ref note) = self.note {
            if note.len() > MAX_POLICY_PACK_NOTE_BYTES {
                return Err(format!(
                    "rule note must be <= {MAX_POLICY_PACK_NOTE_BYTES} bytes"
                ));
            }
        }
        let pat = self.pattern.trim().to_ascii_lowercase();
        if pat.is_empty() || pat.len() > 253 {
            return Err("rule pattern must be 1..=253 chars".into());
        }
        if pat != "*" {
            let (is_wildcard, check_dom) = match pat.strip_prefix("*.") {
                Some(rest) => (true, rest),
                None => (false, pat.as_str()),
            };
            if check_dom.is_empty() || check_dom.contains('*') {
                return Err(format!("invalid domain pattern: {}", self.pattern));
            }
            let ip_candidate = check_dom
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(check_dom);
            if !is_wildcard && ip_candidate.parse::<std::net::IpAddr>().is_ok() {
                return Ok(());
            }
            let dom = check_dom.strip_suffix('.').unwrap_or(check_dom);
            if dom.is_empty() || dom.starts_with('.') || dom.ends_with('.') || dom.contains("..") {
                return Err(format!("invalid domain pattern: {}", self.pattern));
            }
            for label in dom.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return Err(format!("invalid domain pattern: {}", self.pattern));
                }
            }
        }
        Ok(())
    }
}

/// Recommended egress-pinning & IP hygiene defaults bundled with a policy pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPackIpPinDefaults {
    pub require_exact_ip: bool,
    pub forbid_datacenter: bool,
    pub require_dns_country_match: bool,
    pub require_google_geo_match: bool,
    pub fail_closed: bool,
    pub recommended_cooldown_days: u32,
}

/// Operational defaults recommended when applying a policy pack to a slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPackDefaults {
    pub traffic_mode: PolicyPackTrafficMode,
    pub require_sni_match: bool,
    pub strict_protected_inbound: bool,
    pub anti_location_level: PolicyPackAntiLocationLevel,
    /// Matches `cm_proto::policy::SlotTier` snake_case values (`high_risk_clean`, `standard`, `quarantine`).
    pub recommended_slot_tier: String,
    pub ip_pin: PolicyPackIpPinDefaults,
}

/// Complete descriptor of a built-in or custom policy pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPackDescriptor {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub category: String,
    pub builtin: bool,
    pub defaults: PolicyPackDefaults,
    pub rules: Vec<PolicyPackRule>,
}

impl PolicyPackDescriptor {
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() || self.id.len() > 64 {
            return Err("policy pack id must be 1..=64 chars".into());
        }
        if self.display_name.trim().is_empty() {
            return Err("policy pack display_name must not be empty".into());
        }
        if self.rules.len() > MAX_POLICY_PACK_RULES {
            return Err(format!(
                "policy pack rules {} exceed max {MAX_POLICY_PACK_RULES}",
                self.rules.len()
            ));
        }
        let mut seen = HashSet::with_capacity(self.rules.len());
        for rule in &self.rules {
            rule.validate()?;
            if !seen.insert(rule.id.as_str()) {
                return Err(format!(
                    "duplicate rule id '{}' in pack '{}'",
                    rule.id, self.id
                ));
            }
        }
        Ok(())
    }

    /// Serialize this pack's enforcement fields directly into the JSON schema
    /// consumed by `intercept::TrafficPolicyConfig` / `TrafficMonitor::apply_policy_pack_json`.
    pub fn to_traffic_policy_json(&self) -> Value {
        json!({
            "mode": self.defaults.traffic_mode,
            "require_sni_match": self.defaults.require_sni_match,
            "strict_protected_inbound": self.defaults.strict_protected_inbound,
            "anti_location_level": self.defaults.anti_location_level,
            "rules": self.rules,
        })
    }
}

fn build_pack_rules(entries: &[(&'static str, &'static str, &'static str)]) -> Vec<PolicyPackRule> {
    entries
        .iter()
        .map(|(id, pat, note)| PolicyPackRule::allow(id, pat, note))
        .collect()
}

fn build_claude_ai_strict() -> PolicyPackDescriptor {
    PolicyPackDescriptor {
        id: PACK_CLAUDE_AI_STRICT.to_string(),
        display_name: "Claude AI Strict".to_string(),
        description: "严格白名单策略：仅放行 Anthropic / Claude Desktop / Claude Code 及必要开发源，启用标准防定位遥测屏蔽与静态住宅 IP 钉扎建议。".to_string(),
        category: "ai".to_string(),
        builtin: true,
        defaults: PolicyPackDefaults {
            traffic_mode: PolicyPackTrafficMode::AllowList,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: PolicyPackAntiLocationLevel::Standard,
            recommended_slot_tier: "high_risk_clean".to_string(),
            ip_pin: PolicyPackIpPinDefaults {
                require_exact_ip: false,
                forbid_datacenter: true,
                require_dns_country_match: true,
                require_google_geo_match: true,
                fail_closed: true,
                recommended_cooldown_days: 14,
            },
        },
        rules: build_pack_rules(&[
            ("claude-anthropic", "*.anthropic.com", "Anthropic API & 认证"),
            ("claude-ai", "*.claude.ai", "Claude Web / Desktop"),
            ("claude-com", "*.claude.com", "Claude 服务"),
            ("claude-mcp", "*.claudemcpclient.com", "Claude MCP 连接"),
            ("claude-github-api", "api.github.com", "GitHub API"),
            ("claude-github-raw", "*.githubusercontent.com", "GitHub 静态资源"),
            ("claude-npm", "registry.npmjs.org", "npm 包源（Claude Code）"),
            ("claude-crates", "*.crates.io", "Rust Crates 源"),
            ("claude-pypi", "pypi.org", "PyPI 包源"),
        ]),
    }
}

fn build_cross_border_ecommerce() -> PolicyPackDescriptor {
    PolicyPackDescriptor {
        id: PACK_CROSS_BORDER_ECOMMERCE.to_string(),
        display_name: "Cross-Border E-Commerce".to_string(),
        description: "跨境电商多店铺防关联策略：覆盖 Amazon / TikTok Shop / Shopify / Etsy / PayPal / Stripe，默认开启 Paranoid 防定位屏蔽与严格精确 IP 钉扎建议。".to_string(),
        category: "ecommerce".to_string(),
        builtin: true,
        defaults: PolicyPackDefaults {
            traffic_mode: PolicyPackTrafficMode::AllowList,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: PolicyPackAntiLocationLevel::Paranoid,
            recommended_slot_tier: "high_risk_clean".to_string(),
            ip_pin: PolicyPackIpPinDefaults {
                require_exact_ip: true,
                forbid_datacenter: true,
                require_dns_country_match: true,
                require_google_geo_match: true,
                fail_closed: true,
                recommended_cooldown_days: 14,
            },
        },
        rules: build_pack_rules(&[
            ("ec-amazon-com", "*.amazon.com", "Amazon US"),
            ("ec-amazon-uk", "*.amazon.co.uk", "Amazon UK"),
            ("ec-amazon-de", "*.amazon.de", "Amazon DE"),
            ("ec-amazon-jp", "*.amazon.co.jp", "Amazon JP"),
            ("ec-amazon-ca", "*.amazon.ca", "Amazon CA"),
            ("ec-amazon-seller", "sellercentral.amazon.com", "Amazon Seller Central"),
            ("ec-amazon-seller-uk", "sellercentral.amazon.co.uk", "Amazon Seller Central UK"),
            ("ec-amazon-seller-de", "sellercentral.amazon.de", "Amazon Seller Central DE"),
            ("ec-amazon-seller-jp", "sellercentral.amazon.co.jp", "Amazon Seller Central JP"),
            ("ec-amazon-seller-ca", "sellercentral.amazon.ca", "Amazon Seller Central CA"),
            ("ec-amazon-ssl-img", "*.ssl-images-amazon.com", "Amazon 静态图片"),
            ("ec-amazon-media", "*.media-amazon.com", "Amazon 媒体资源"),
            ("ec-tiktok-seller", "seller.tiktok.com", "TikTok Shop 卖家中心"),
            ("ec-tiktok-globalshop", "*.tiktokglobalshop.com", "TikTok Global Shop"),
            ("ec-tiktok-shop", "*.tiktokshop.com", "TikTok Shop"),
            ("ec-tiktok-cdn", "*.tiktokcdn.com", "TikTok Shop 静态资源"),
            ("ec-shopify", "*.shopify.com", "Shopify 管理后台"),
            ("ec-myshopify", "*.myshopify.com", "Shopify 店铺域名"),
            ("ec-shopify-cdn", "*.shopifycdn.com", "Shopify CDN"),
            ("ec-etsy", "*.etsy.com", "Etsy 店铺"),
            ("ec-etsy-static", "*.etsystatic.com", "Etsy 静态资源"),
            ("ec-paypal", "*.paypal.com", "PayPal 结算"),
            ("ec-paypal-static", "*.paypalobjects.com", "PayPal 静态资源"),
            ("ec-stripe", "*.stripe.com", "Stripe 支付"),
            ("ec-stripe-cdn", "*.stripecdn.com", "Stripe CDN"),
        ]),
    }
}

fn build_ai_multi_provider() -> PolicyPackDescriptor {
    PolicyPackDescriptor {
        id: PACK_AI_MULTI_PROVIDER.to_string(),
        display_name: "AI Multi-Provider".to_string(),
        description: "多 AI 研发平台联合白名单：覆盖 Claude / Anthropic、OpenAI / ChatGPT、Google Gemini / AI Studio、Cursor 与 GitHub，启用标准防定位屏蔽。".to_string(),
        category: "ai".to_string(),
        builtin: true,
        defaults: PolicyPackDefaults {
            traffic_mode: PolicyPackTrafficMode::AllowList,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: PolicyPackAntiLocationLevel::Standard,
            recommended_slot_tier: "high_risk_clean".to_string(),
            ip_pin: PolicyPackIpPinDefaults {
                require_exact_ip: false,
                forbid_datacenter: true,
                require_dns_country_match: true,
                require_google_geo_match: true,
                fail_closed: true,
                recommended_cooldown_days: 14,
            },
        },
        rules: build_pack_rules(&[
            ("mp-anthropic", "*.anthropic.com", "Anthropic API"),
            ("mp-claude-ai", "*.claude.ai", "Claude Web / Desktop"),
            ("mp-claude-com", "*.claude.com", "Claude 服务"),
            ("mp-claude-mcp", "*.claudemcpclient.com", "Claude MCP"),
            ("mp-openai", "*.openai.com", "OpenAI API / 认证"),
            ("mp-chatgpt", "*.chatgpt.com", "ChatGPT"),
            ("mp-oaistatic", "*.oaistatic.com", "OpenAI 静态资源"),
            ("mp-oaiusercontent", "*.oaiusercontent.com", "OpenAI 用户内容"),
            ("mp-gemini-api", "generativelanguage.googleapis.com", "Google Gemini API"),
            ("mp-aistudio", "aistudio.google.com", "Google AI Studio"),
            ("mp-gemini-web", "gemini.google.com", "Google Gemini Web"),
            ("mp-cursor-sh", "*.cursor.sh", "Cursor"),
            ("mp-cursor-com", "*.cursor.com", "Cursor 服务"),
            ("mp-cursor-api", "*.cursorapi.com", "Cursor API"),
            ("mp-github", "github.com", "GitHub"),
            ("mp-github-api", "api.github.com", "GitHub API"),
            ("mp-github-raw", "*.githubusercontent.com", "GitHub 静态资源"),
            ("mp-github-assets", "*.githubassets.com", "GitHub 资源"),
        ]),
    }
}

fn build_privacy_audit() -> PolicyPackDescriptor {
    PolicyPackDescriptor {
        id: PACK_PRIVACY_AUDIT.to_string(),
        display_name: "Privacy Audit (Observe)".to_string(),
        description: "观察审计模式：无硬性域名白名单限制，仅强制执行 Stage 1 SSRF 防护、Stage 2.5 位置遥测屏蔽与 Stage 4 SNI 一致性校验。".to_string(),
        category: "audit".to_string(),
        builtin: true,
        defaults: PolicyPackDefaults {
            traffic_mode: PolicyPackTrafficMode::Observe,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: PolicyPackAntiLocationLevel::Standard,
            recommended_slot_tier: "standard".to_string(),
            ip_pin: PolicyPackIpPinDefaults {
                require_exact_ip: false,
                forbid_datacenter: false,
                require_dns_country_match: false,
                require_google_geo_match: false,
                fail_closed: true,
                recommended_cooldown_days: 7,
            },
        },
        rules: Vec::new(),
    }
}

fn build_custom_placeholder() -> PolicyPackDescriptor {
    PolicyPackDescriptor {
        id: PACK_CUSTOM.to_string(),
        display_name: "Custom".to_string(),
        description: "用户自定义策略包占位模板：可在此基础上自由编辑域名规则、防定位等级与出口 IP 钉扎参数。".to_string(),
        category: "custom".to_string(),
        builtin: false,
        defaults: PolicyPackDefaults {
            traffic_mode: PolicyPackTrafficMode::Observe,
            require_sni_match: true,
            strict_protected_inbound: false,
            anti_location_level: PolicyPackAntiLocationLevel::Standard,
            recommended_slot_tier: "standard".to_string(),
            ip_pin: PolicyPackIpPinDefaults {
                require_exact_ip: false,
                forbid_datacenter: false,
                require_dns_country_match: false,
                require_google_geo_match: false,
                fail_closed: true,
                recommended_cooldown_days: 14,
            },
        },
        rules: Vec::new(),
    }
}

/// Return all registered policy pack templates in canonical display order.
pub fn list_policy_packs() -> Vec<PolicyPackDescriptor> {
    vec![
        build_claude_ai_strict(),
        build_cross_border_ecommerce(),
        build_ai_multi_provider(),
        build_privacy_audit(),
        build_custom_placeholder(),
    ]
}

/// Look up a policy pack template by its canonical identifier.
pub fn get_policy_pack(id: &str) -> Option<PolicyPackDescriptor> {
    let key = id.trim().to_ascii_lowercase();
    list_policy_packs().into_iter().find(|p| p.id == key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_packs_validate_and_have_unique_ids() {
        let packs = list_policy_packs();
        assert_eq!(packs.len(), 5);
        let mut ids = HashSet::new();
        for pack in &packs {
            assert!(ids.insert(pack.id.as_str()), "duplicate pack id: {}", pack.id);
            assert!(pack.validate().is_ok(), "pack '{}' failed validation", pack.id);
            let policy_json = pack.to_traffic_policy_json();
            assert!(policy_json.get("mode").is_some());
            assert!(policy_json.get("anti_location_level").is_some());
            assert!(policy_json.get("rules").is_some());
        }
    }

    #[test]
    fn ecommerce_pack_defaults_to_paranoid_and_exact_ip_pin() {
        let pack = get_policy_pack(PACK_CROSS_BORDER_ECOMMERCE).unwrap();
        assert_eq!(pack.defaults.traffic_mode, PolicyPackTrafficMode::AllowList);
        assert_eq!(
            pack.defaults.anti_location_level,
            PolicyPackAntiLocationLevel::Paranoid
        );
        assert!(pack.defaults.ip_pin.require_exact_ip);
        assert!(pack.defaults.ip_pin.forbid_datacenter);
        assert!(pack.defaults.ip_pin.fail_closed);
        assert_eq!(pack.defaults.ip_pin.recommended_cooldown_days, 14);
        assert!(pack.rules.iter().any(|r| r.pattern == "*.amazon.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.amazon.co.uk"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.amazon.de"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.amazon.co.jp"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.amazon.ca"));
        assert!(pack.rules.iter().any(|r| r.pattern == "seller.tiktok.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.tiktokglobalshop.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.tiktokshop.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.shopify.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.etsy.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.paypal.com"));
        assert!(pack.rules.iter().any(|r| r.pattern == "*.stripe.com"));
    }

    #[test]
    fn ai_multi_provider_privacy_audit_claude_and_custom_lookup() {
        let claude = get_policy_pack(PACK_CLAUDE_AI_STRICT).unwrap();
        assert_eq!(claude.defaults.anti_location_level, PolicyPackAntiLocationLevel::Standard);
        assert!(claude.rules.iter().any(|r| r.pattern == "*.anthropic.com"));

        let mp = get_policy_pack(PACK_AI_MULTI_PROVIDER).unwrap();
        assert!(mp.rules.iter().any(|r| r.pattern == "*.openai.com"));
        assert!(mp.rules.iter().any(|r| r.pattern == "generativelanguage.googleapis.com"));
        assert!(mp.rules.iter().any(|r| r.pattern == "*.cursor.sh"));
        assert!(mp.rules.iter().any(|r| r.pattern == "api.github.com"));

        let audit = get_policy_pack(PACK_PRIVACY_AUDIT).unwrap();
        assert_eq!(audit.defaults.traffic_mode, PolicyPackTrafficMode::Observe);
        assert_eq!(audit.defaults.anti_location_level, PolicyPackAntiLocationLevel::Standard);
        assert!(audit.rules.is_empty());

        let custom = get_policy_pack(PACK_CUSTOM).unwrap();
        assert!(!custom.builtin);
        assert!(custom.rules.is_empty());

        assert!(get_policy_pack("nonexistent").is_none());
    }

    #[test]
    fn validation_rejects_duplicate_ids_and_bad_patterns() {
        let mut bad = get_policy_pack(PACK_CUSTOM).unwrap();
        bad.rules.push(PolicyPackRule {
            id: "r1".into(),
            pattern: "*..evil.com".into(),
            action: PolicyPackRuleAction::Deny,
            app_scope: None,
            builtin: false,
            note: None,
        });
        assert!(bad.validate().is_err());

        bad.rules[0].pattern = "example.com".into();
        bad.rules.push(PolicyPackRule {
            id: "r1".into(),
            pattern: "other.com".into(),
            action: PolicyPackRuleAction::Allow,
            app_scope: None,
            builtin: false,
            note: None,
        });
        assert!(bad.validate().is_err());
    }
}
