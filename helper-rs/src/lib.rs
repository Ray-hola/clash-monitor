//! Root Protection Helper (`cm-helper`) for Claude Monitor 0.7.0.
//!
//! Statically links `Sources/status.c` into `libcmstatus.a` via `build.rs` and
//! strictly avoids any YAML parsing crates in its dependency tree (Zero-YAML
//! Root TCB, per `docs/M-1-ARCHITECTURE-DECISIONS.md` §3.1 & §4.3).

pub mod audit;
pub mod config;
pub mod ffi;
pub mod mihomo_runner;
pub mod pf;
pub mod santa;
