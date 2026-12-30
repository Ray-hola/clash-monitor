//! Build script for `cm-helper`.
//!
//! Statically compiles `../Sources/status.c` into `libcmstatus.a` with
//! `-O3 -Wall -Wextra -Werror` so the root protection helper never dynamically
//! loads `CMStatus.dylib` from a user-writable application bundle
//! (`docs/M-1-ARCHITECTURE-DECISIONS.md` §3.1, §4.3).

fn main() {
    println!("cargo:rerun-if-changed=../Sources/status.c");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SDKROOT");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");

    // Default to macOS 13.0 (M-1 §4.3 contract) when `MACOSX_DEPLOYMENT_TARGET`
    // is unset so `cc` never falls back to `xcrun --show-sdk-version` (which
    // ignores `SDKROOT` and stamps mismatched `LC_BUILD_VERSION minos`).
    let deploy_target = std::env::var("MACOSX_DEPLOYMENT_TARGET")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "13.0".to_owned());
    std::env::set_var("MACOSX_DEPLOYMENT_TARGET", &deploy_target);

    cc::Build::new()
        .file("../Sources/status.c")
        .opt_level(3)
        .flag("-Wall")
        .flag("-Wextra")
        .flag("-Werror")
        .compile("cmstatus");

    // `status.c::cm_peer_audit_info` resolves `audit_token_to_*` via
    // `dlsym(RTLD_DEFAULT, ...)`, which lives in Darwin's `/usr/lib/libbsm.0.dylib`.
    println!("cargo:rustc-link-lib=bsm");

    // Embed an empty `__RESTRICT,__restrict` Mach-O segment so Darwin's `dyld`
    // enters restricted mode BEFORE `main()` and ignores `DYLD_INSERT_LIBRARIES`
    // / `DYLD_LIBRARY_PATH` / `DYLD_FRAMEWORK_PATH` even when `uid == euid`.
    println!("cargo:rustc-link-arg=-Wl,-sectcreate,__RESTRICT,__restrict,/dev/null");
}
