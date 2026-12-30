//! Standalone fail-closed gateway core (`cfc-gateway`) for Claude Monitor 0.7.
//!
//! Exports the shared protocol/policy types ([`types`]), sleep-advancing monotonic
//! clock abstraction ([`clock`]), pure virtual-clock admission policy state machine
//! ([`policy`]), Config Digest V2 and built-in Mihomo sanitizer ([`digest`]),
//! bounded Protection Helper IPC / access-control layer ([`ipc`]), Layer-2
//! upstream mode and HTTP `CONNECT` / authenticated SOCKS5 bridge ([`layer2`]),
//! linearizable revocation fence and cancellation-safe forwarder ([`gate`]),
//! scoped internal proxy listener ([`internal_proxy`]), hardened YAML/URI offline
//! importer and preview store ([`yaml_import`]), built-in Mihomo lifecycle /
//! isolated pin store / delay probe client ([`mihomo`]), authenticated
//! `console-v2.sock` / `proxy-panel.sock` control servers ([`console`]),
//! zero-Python release/Santa verification & atomic handoff ([`updates`]),
//! zero-Python/zero-Ruby setup diagnostics & binding verifier ([`setup`]), and
//! full resident daemon orchestration ([`service`]).

pub mod types;
pub mod clock;
pub mod policy;
pub mod digest;
pub mod ipc;
pub mod anti_location;
pub mod egress_guard;
pub mod ip_hygiene;
pub mod os_isolation;
pub mod policy_packs;
pub mod intercept;
pub mod grpc_gun;
pub(crate) mod mlkem768;
pub mod reality;
pub mod hysteria2;
pub mod tuic;
pub mod shadowsocks;
pub mod vmess;
pub mod vless;
pub mod outbound;
pub mod mihomo_compat;
pub mod layer2;
pub mod gate;
pub mod slots;
pub mod internal_proxy;
pub mod yaml_import;
pub mod mihomo;
pub mod console;
pub mod updates;
pub mod setup;
pub mod privileged;
pub mod service;
