//! Cross-platform OS isolation capability descriptors and backend trait for
//! Clash Monitor (`cm-core` v2).
//!
//! Security & honesty invariants:
//! - Never invokes `sudo`, `pfctl`, `osascript`, or kernel firewall writes
//!   directly from this module; privileged OS configuration remains strictly
//!   mediated by the out-of-process protection helper where implemented.
//! - Reports honest, explicit boundary disclosures for every backend — never
//!   claims unimplemented kernel backends (`WindowsWfpBackend`,
//!   `LinuxNftablesCgroupBackend`) are active or hides macOS system-daemon
//!   (`mDNSResponder`/`trustd`/ICMP) or loopback-only boundaries.
//! - Fails closed when validating bindings against unimplemented backends or
//!   invalid ports/GIDs/slot IDs.

use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Minimum non-privileged TCP port allowed for explicit per-slot loopback
/// listeners (`0` is also accepted to request an ephemeral OS-assigned port).
pub const MIN_EXPLICIT_SLOT_PORT: u16 = 1024;

/// Minimum protected GID accepted by [`MacOsPfSantaBackend`] to ensure root
/// (`gid 0`) and core BSD/macOS system groups (`gid < 1000`) can never be
/// bound to a slot's PF egress rule.
pub const MIN_PROTECTED_GID: u32 = 1000;

/// Validate a slot identifier slug (`[a-z0-9_-]{1,32}`).
pub fn validate_slot_id_slug(slot_id: &str) -> Result<(), String> {
    if slot_id.is_empty() || slot_id.len() > 32 {
        return Err(format!(
            "invalid slot_id length {} (must be 1..=32 ASCII chars)",
            slot_id.len()
        ));
    }
    if !slot_id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "invalid slot_id '{slot_id}': only lowercase [a-z0-9_-] characters are allowed"
        ));
    }
    Ok(())
}

/// Validate a slot loopback listen port (`0` for ephemeral, or `1024..=65535`).
pub fn validate_slot_listen_port(listen_port: u16) -> Result<(), String> {
    if listen_port != 0 && listen_port < MIN_EXPLICIT_SLOT_PORT {
        return Err(format!(
            "privileged listen_port {listen_port} is forbidden (use 0 for ephemeral or {MIN_EXPLICIT_SLOT_PORT}..=65535)"
        ));
    }
    Ok(())
}

/// Cross-platform capability descriptor exposed to UI, RPC status snapshots,
/// and diagnostics so callers can inspect exact isolation guarantees without
/// guesswork or overstated claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsIsolationCapabilities {
    /// Target operating system identifier (`"macos"`, `"linux"`, `"windows"`, etc.).
    pub os: String,
    /// Stable machine-readable backend identifier.
    pub backend_name: String,
    /// Whether the backend actively enforces kernel-level direct-egress lockdown.
    pub kernel_egress_lockdown: bool,
    /// Whether the backend provides OS-kernel process attribution for inbound loopback flows.
    pub process_attribution: bool,
    /// Whether the backend provides binary execution allow/deny enforcement (e.g. Santa).
    pub binary_execution_control: bool,
    /// Whether multiple slots can be isolated at the OS group/cgroup kernel level.
    pub multi_slot_group_isolation: bool,
    /// Whether administrator/root privilege is required to install OS firewall rules.
    pub root_required: bool,
    /// Honest human-readable engineering notes and caveats.
    pub notes: String,
    /// `true` only when the backend is genuinely implemented and usable today.
    pub implemented: bool,
}

/// Cross-platform OS isolation backend abstraction.
///
/// Implementations describe OS isolation capabilities, validate per-slot
/// loopback/group bindings fail-closed, and provide honest boundary
/// disclosures. No implementation executes `sudo` or mutates kernel firewall
/// tables directly.
pub trait OsIsolationBackend: Send + Sync + 'static {
    /// Return the static/runtime capability matrix for this backend.
    fn capabilities(&self) -> OsIsolationCapabilities;

    /// Fail-closed validation of a slot's requested loopback binding and
    /// optional OS protected GID before starting the slot listener.
    fn validate_slot_binding(
        &self,
        slot_id: &str,
        listen_port: u16,
        protected_gid: Option<u32>,
    ) -> Result<(), String>;

    /// Concise stable label identifying the isolation mode (for UI/logs/snapshots).
    fn isolation_mode_label(&self) -> &'static str;

    /// Honest security boundary disclosure describing what this backend does
    /// and does NOT isolate.
    fn describe_boundary(&self) -> String;
}

/// macOS PF gid-group + Santa enforcement descriptor backend.
///
/// Wraps and validates the existing Clash Monitor macOS architecture (PF anchor
/// egress lockdown by protected GID + Santa binary execution control +
/// `CMStatus.dylib` kernel process attribution) without invoking `sudo` or
/// `pfctl` directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacOsPfSantaBackend {
    /// Whether Santa binary execution control is enabled alongside PF rules.
    pub santa_enforced: bool,
    /// PF anchor name managed out-of-process by the privileged helper.
    pub pf_anchor_name: String,
}

impl Default for MacOsPfSantaBackend {
    fn default() -> Self {
        Self {
            santa_enforced: true,
            pf_anchor_name: "com.clashforclaude.guard".to_string(),
        }
    }
}

impl MacOsPfSantaBackend {
    /// Construct a descriptor with explicit Santa enforcement state.
    pub fn new(santa_enforced: bool) -> Self {
        Self {
            santa_enforced,
            ..Self::default()
        }
    }
}

impl OsIsolationBackend for MacOsPfSantaBackend {
    fn capabilities(&self) -> OsIsolationCapabilities {
        OsIsolationCapabilities {
            os: "macos".to_string(),
            backend_name: "macos_pf_santa".to_string(),
            kernel_egress_lockdown: true,
            process_attribution: true,
            binary_execution_control: self.santa_enforced,
            multi_slot_group_isolation: true,
            root_required: true,
            notes: format!(
                "macOS PF gid-group egress lockdown (anchor '{}') + {} + kernel libproc/csops attribution. \
                 Privileged PF/Santa installation is mediated out-of-process by the protection helper; \
                 this backend never executes sudo or pfctl directly.",
                self.pf_anchor_name,
                if self.santa_enforced {
                    "Santa binary execution control"
                } else {
                    "Santa disabled (PF-only mode)"
                }
            ),
            implemented: true,
        }
    }

    fn validate_slot_binding(
        &self,
        slot_id: &str,
        listen_port: u16,
        protected_gid: Option<u32>,
    ) -> Result<(), String> {
        validate_slot_id_slug(slot_id)?;
        validate_slot_listen_port(listen_port)?;
        if let Some(gid) = protected_gid {
            if gid < MIN_PROTECTED_GID {
                return Err(format!(
                    "macOS PF protected_gid {gid} is below minimum {MIN_PROTECTED_GID}; refusing to target root/system GID"
                ));
            }
        }
        Ok(())
    }

    fn isolation_mode_label(&self) -> &'static str {
        if self.santa_enforced {
            "macos-pf-santa"
        } else {
            "macos-pf-only"
        }
    }

    fn describe_boundary(&self) -> String {
        format!(
            "macOS PF gid-group ({}) enforces fail-closed TCP/UDP egress lockdown for processes \
             running under the slot's protected GID, forcing traffic to 127.0.0.1:<slot_port>. \
             Honest OS boundaries: root-owned macOS system daemons (mDNSResponder, trustd, configd, \
             nsurlsessiond) execute outside the protected GID and are not captured by per-GID PF rules; \
             ICMP/raw kernel probes are outside TCP/UDP proxy scope; TLS payloads are never decrypted \
             (zero MITM, SNI-only verification).",
            self.pf_anchor_name
        )
    }
}

/// Zero-root cross-platform loopback isolation backend.
///
/// Runs independent per-slot authenticated loopback proxy listeners
/// (`127.0.0.1:<port>` with constant-time HTTP Basic / SOCKS5 RFC 1929 auth).
/// Works identically on macOS, Linux, and Windows without administrator rights
/// and is ideal for fingerprint browsers (AdsPower, HubStudio, BitBrowser,
/// Camoufox) and isolated Chromium profiles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PortableLoopbackBackend;

impl PortableLoopbackBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl OsIsolationBackend for PortableLoopbackBackend {
    fn capabilities(&self) -> OsIsolationCapabilities {
        OsIsolationCapabilities {
            os: std::env::consts::OS.to_string(),
            backend_name: "portable_loopback".to_string(),
            kernel_egress_lockdown: false,
            process_attribution: false,
            binary_execution_control: false,
            multi_slot_group_isolation: false,
            root_required: false,
            notes: "Cross-platform unprivileged per-slot authenticated loopback listeners \
                    (127.0.0.1:<port>, HTTP CONNECT + SOCKS5 RFC 1929). Designed for fingerprint \
                    browsers (AdsPower, HubStudio, BitBrowser, Camoufox) and isolated profiles \
                    without root/admin privileges."
                .to_string(),
            implemented: true,
        }
    }

    fn validate_slot_binding(
        &self,
        slot_id: &str,
        listen_port: u16,
        protected_gid: Option<u32>,
    ) -> Result<(), String> {
        validate_slot_id_slug(slot_id)?;
        validate_slot_listen_port(listen_port)?;
        if let Some(gid) = protected_gid {
            return Err(format!(
                "portable_loopback cannot enforce kernel protected_gid {gid}; failing closed rather than silently downgrading OS group isolation"
            ));
        }
        Ok(())
    }

    fn isolation_mode_label(&self) -> &'static str {
        "portable-loopback"
    }

    fn describe_boundary(&self) -> String {
        "Portable Loopback mode isolates slots strictly by dedicated 127.0.0.1:<slot_port> \
         listeners and per-slot constant-time proxy credentials (zero root required). \
         Honest boundary: there is NO kernel egress firewall lockdown, NO OS process attribution, \
         and NO binary execution control. Applications that ignore proxy settings or emit direct \
         UDP/WebRTC/mDNS traffic can bypass the proxy unless constrained by browser policies \
         (e.g. WebRtcIPHandlingPolicy=disable_non_proxied_udp, DefaultGeolocationSetting=2) or an \
         OS firewall backend."
            .to_string()
    }
}

/// Architectural capability descriptor and fail-closed stub for future Windows
/// Filtering Platform (WFP) integration (`FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`).
///
/// Strictly reports `implemented: false` and refuses slot bindings fail-closed
/// so callers can never mistake this roadmap descriptor for active kernel enforcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WindowsWfpBackend;

impl WindowsWfpBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl OsIsolationBackend for WindowsWfpBackend {
    fn capabilities(&self) -> OsIsolationCapabilities {
        OsIsolationCapabilities {
            os: "windows".to_string(),
            backend_name: "windows_wfp".to_string(),
            kernel_egress_lockdown: false,
            process_attribution: false,
            binary_execution_control: false,
            multi_slot_group_isolation: false,
            root_required: true,
            notes: "Roadmap architectural stub (NOT implemented in kernel yet). Planned design: \
                    Windows Filtering Platform (ALE_AUTH_CONNECT_V4/V6) per-app/AppContainer SID \
                    egress lockdown + Windows service helper. Use portable_loopback on Windows today."
                .to_string(),
            implemented: false,
        }
    }

    fn validate_slot_binding(
        &self,
        slot_id: &str,
        listen_port: u16,
        _protected_gid: Option<u32>,
    ) -> Result<(), String> {
        validate_slot_id_slug(slot_id)?;
        validate_slot_listen_port(listen_port)?;
        Err(
            "windows_wfp backend is an unimplemented architectural stub (implemented=false); \
             failing closed — use portable_loopback until WFP kernel enforcement lands"
                .to_string(),
        )
    }

    fn isolation_mode_label(&self) -> &'static str {
        "windows-wfp-stub"
    }

    fn describe_boundary(&self) -> String {
        "Windows WFP backend is a roadmap architectural descriptor ONLY (implemented=false). \
         No Windows Filtering Platform filters or callout drivers are installed or active. \
         Any slot binding against this backend fails closed; use portable_loopback on Windows \
         for per-slot authenticated loopback proxy isolation today."
            .to_string()
    }
}

/// Architectural capability descriptor and fail-closed stub for future Linux
/// `nftables` (`socket cgroupv2`) + `cgroup v2` per-slot isolation.
///
/// Strictly reports `implemented: false` and refuses slot bindings fail-closed
/// so callers can never mistake this roadmap descriptor for active kernel enforcement.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LinuxNftablesCgroupBackend;

impl LinuxNftablesCgroupBackend {
    pub const fn new() -> Self {
        Self
    }
}

impl OsIsolationBackend for LinuxNftablesCgroupBackend {
    fn capabilities(&self) -> OsIsolationCapabilities {
        OsIsolationCapabilities {
            os: "linux".to_string(),
            backend_name: "linux_nftables_cgroup2".to_string(),
            kernel_egress_lockdown: false,
            process_attribution: false,
            binary_execution_control: false,
            multi_slot_group_isolation: false,
            root_required: true,
            notes: "Roadmap architectural stub (NOT implemented in kernel yet). Planned design: \
                    Linux nftables inet output hook matching socket cgroupv2 per-slot slices + \
                    netlink/SO_PEERCRED attribution. Use portable_loopback on Linux today."
                .to_string(),
            implemented: false,
        }
    }

    fn validate_slot_binding(
        &self,
        slot_id: &str,
        listen_port: u16,
        _protected_gid: Option<u32>,
    ) -> Result<(), String> {
        validate_slot_id_slug(slot_id)?;
        validate_slot_listen_port(listen_port)?;
        Err(
            "linux_nftables_cgroup2 backend is an unimplemented architectural stub \
             (implemented=false); failing closed — use portable_loopback until nftables/cgroup2 \
             kernel enforcement lands"
                .to_string(),
        )
    }

    fn isolation_mode_label(&self) -> &'static str {
        "linux-nftables-cgroup2-stub"
    }

    fn describe_boundary(&self) -> String {
        "Linux nftables/cgroup2 backend is a roadmap architectural descriptor ONLY \
         (implemented=false). No nftables tables or cgroup v2 egress filters are installed or \
         active. Any slot binding against this backend fails closed; use portable_loopback on \
         Linux for per-slot authenticated loopback proxy isolation today."
            .to_string()
    }
}

/// Select the default usable OS isolation backend for the current host OS.
///
/// - On macOS: returns [`MacOsPfSantaBackend::default()`] (describing the
///   implemented PF gid-group + Santa architecture).
/// - On all other platforms (Linux/Windows/etc.): returns
///   [`PortableLoopbackBackend::new()`], since [`WindowsWfpBackend`] and
///   [`LinuxNftablesCgroupBackend`] are strictly honest roadmap stubs
///   (`implemented: false`).
pub fn default_os_isolation_backend() -> Arc<dyn OsIsolationBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsPfSantaBackend::default())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(PortableLoopbackBackend::new())
    }
}

/// Enumerate capabilities of all known backends (implemented and roadmap stubs)
/// for status RPCs and cross-platform diagnostics.
pub fn all_os_isolation_capabilities() -> Vec<OsIsolationCapabilities> {
    vec![
        MacOsPfSantaBackend::default().capabilities(),
        PortableLoopbackBackend::new().capabilities(),
        WindowsWfpBackend::new().capabilities(),
        LinuxNftablesCgroupBackend::new().capabilities(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_backend_capabilities_and_validation() {
        let backend = MacOsPfSantaBackend::default();
        let caps = backend.capabilities();
        assert_eq!(caps.os, "macos");
        assert_eq!(caps.backend_name, "macos_pf_santa");
        assert!(caps.implemented);
        assert!(caps.kernel_egress_lockdown);
        assert!(caps.process_attribution);
        assert!(caps.binary_execution_control);
        assert!(caps.multi_slot_group_isolation);
        assert!(caps.root_required);
        assert_eq!(backend.isolation_mode_label(), "macos-pf-santa");

        let boundary = backend.describe_boundary();
        assert!(boundary.contains("mDNSResponder"));
        assert!(boundary.contains("trustd"));
        assert!(boundary.contains("ICMP"));
        assert!(boundary.contains("zero MITM"));

        // Valid bindings (ephemeral 0 and unprivileged port + safe gid).
        assert!(backend
            .validate_slot_binding("us-amazon-1", 0, Some(60501))
            .is_ok());
        assert!(backend
            .validate_slot_binding("claude_dev", 18080, None)
            .is_ok());

        // Reject privileged port (< 1024).
        assert!(backend
            .validate_slot_binding("us-amazon-1", 443, Some(60501))
            .is_err());

        // Reject root/system protected GID (< 1000).
        assert!(backend
            .validate_slot_binding("us-amazon-1", 18080, Some(0))
            .is_err());
        assert!(backend
            .validate_slot_binding("us-amazon-1", 18080, Some(20))
            .is_err());

        // Reject invalid slug.
        assert!(backend
            .validate_slot_binding("Bad Upper", 18080, None)
            .is_err());
        assert!(backend.validate_slot_binding("", 18080, None).is_err());
    }

    #[test]
    fn portable_backend_is_unprivileged_and_refuses_gid_downgrade() {
        let backend = PortableLoopbackBackend::new();
        let caps = backend.capabilities();
        assert_eq!(caps.backend_name, "portable_loopback");
        assert!(caps.implemented);
        assert!(!caps.root_required);
        assert!(!caps.kernel_egress_lockdown);
        assert!(!caps.process_attribution);
        assert!(!caps.binary_execution_control);
        assert!(!caps.multi_slot_group_isolation);
        assert_eq!(backend.isolation_mode_label(), "portable-loopback");

        let boundary = backend.describe_boundary();
        assert!(boundary.contains("NO kernel egress firewall lockdown"));
        assert!(boundary.contains("WebRtcIPHandlingPolicy"));

        assert!(backend
            .validate_slot_binding("browser-slot-1", 0, None)
            .is_ok());
        assert!(backend
            .validate_slot_binding("browser-slot-1", 18081, None)
            .is_ok());
        assert!(backend
            .validate_slot_binding("browser-slot-1", 80, None)
            .is_err());

        // Fail-closed if caller explicitly requests kernel protected_gid on portable backend.
        let err = backend
            .validate_slot_binding("browser-slot-1", 18081, Some(60501))
            .unwrap_err();
        assert!(err.contains("failing closed"));
    }

    #[test]
    fn windows_and_linux_stubs_are_honest_and_fail_closed() {
        let win = WindowsWfpBackend::new();
        let wcaps = win.capabilities();
        assert_eq!(wcaps.os, "windows");
        assert_eq!(wcaps.backend_name, "windows_wfp");
        assert!(!wcaps.implemented);
        assert!(!wcaps.kernel_egress_lockdown);
        assert!(!wcaps.process_attribution);
        assert!(wcaps.root_required);
        assert!(win.describe_boundary().contains("implemented=false"));
        assert!(win.validate_slot_binding("slot-a", 18080, None).is_err());

        let linux = LinuxNftablesCgroupBackend::new();
        let lcaps = linux.capabilities();
        assert_eq!(lcaps.os, "linux");
        assert_eq!(lcaps.backend_name, "linux_nftables_cgroup2");
        assert!(!lcaps.implemented);
        assert!(!lcaps.kernel_egress_lockdown);
        assert!(!lcaps.process_attribution);
        assert!(lcaps.root_required);
        assert!(linux.describe_boundary().contains("implemented=false"));
        assert!(linux.validate_slot_binding("slot-a", 18080, None).is_err());
    }

    #[test]
    fn default_selector_and_catalog_json_roundtrip() {
        let def = default_os_isolation_backend();
        assert!(def.capabilities().implemented);

        let all = all_os_isolation_capabilities();
        assert_eq!(all.len(), 4);
        let json = serde_json::to_string(&all).expect("serialize capabilities");
        let parsed: Vec<OsIsolationCapabilities> =
            serde_json::from_str(&json).expect("deserialize capabilities");
        assert_eq!(parsed, all);
    }
}
