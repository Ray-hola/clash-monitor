//! M-4 integration tests for `cfc_gateway::updates` and `cfc_gateway::setup`.
//!
//! Covers:
//! 1. Release archive bounds (`64 MiB` compressed/file cap, `160 MiB` unpacked cap, `1024` entries)
//! 2. ZIP security rejections (path traversal, symlinks, setuid/setgid/sticky, LFH/CD mismatch,
//!    unexpected top-level files, special file modes, encryption, ZIP64)
//! 3. `native_macho_digest` & `native_macho_digest_bytes` (codesign verification, symlink/tamper
//!    rejection, arm64 `LC_UUID` zeroing & `LC_CODE_SIGNATURE` truncation)
//! 4. `atomic_swap_apps` (`renamex_np` `RENAME_SWAP`) full swap, inode exchange, precondition
//!    rejections, and reverse-order rollback on partial failure
//! 5. `verify_santa_pkg` tamper/size/hash/symlink rejections and `parse_pkgutil_santa_signer`
//! 6. `setup.rs` `claude-guard` shortcut symlink safety (`O_NOFOLLOW | O_DIRECTORY`, `0o022`
//!    writability checks, non-clobbering conflict handling) and `ClaudeBinding` symlink safety

use cfc_gateway::clock::VirtualClock;
use cfc_gateway::gate::{Gate, GateConfig};
use cfc_gateway::internal_proxy::{
    InternalAllowlist, InternalProxyConfig, InternalProxyServer, InternalScope, InternalScopeTokens,
};
use cfc_gateway::layer2::UpstreamMode;
use cfc_gateway::setup::{
    check_or_create_shortcut, BindingStatus, ClaudeBinding, SetupError, ShortcutStatus,
};
use cfc_gateway::types::NS_PER_SEC;
use cfc_gateway::updates::{
    atomic_swap_apps, native_macho_digest, native_macho_digest_bytes, parse_pkgutil_santa_signer,
    parse_zip_central_directory, validate_release_zip, validate_updater_url, validate_zip_entries,
    verify_santa_pkg, UpdateError, UpdaterHttpClient, ZipEntryMeta, ALLOWED_TOP_LEVEL_NOTICES,
    APPS, CHECKS_APP, GATEWAY_APP, MAIN_APP, MAX_ARCHIVE, MAX_ENTRIES, MAX_UNPACKED, SANTA_SIZE,
};
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tempfile::TempDir;

// Local PKZIP & Mach-O constants for constructing synthetic test fixtures.
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_CDFH_SIG: u32 = 0x0201_4b50;
const ZIP_LFH_SIG: u32 = 0x0403_4b50;

const MH_MAGIC_64: u32 = 0xfeed_facf;
const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const LC_UUID: u32 = 0x1b;
const LC_CODE_SIGNATURE: u32 = 0x1d;
const MACH_HEADER_64_SIZE: usize = 32;

struct ZipSpec<'a> {
    cd_name: &'a str,
    lfh_name: Option<&'a str>,
    payload: &'a [u8],
    external_attr: u32,
    flag_bits: u16,
    cd_extra: &'a [u8],
    lfh_extra: &'a [u8],
}

impl<'a> ZipSpec<'a> {
    fn file(name: &'a str, payload: &'a [u8], mode: u32) -> Self {
        Self {
            cd_name: name,
            lfh_name: None,
            payload,
            external_attr: mode << 16,
            flag_bits: 0,
            cd_extra: &[],
            lfh_extra: &[],
        }
    }

    fn dir(name: &'a str, mode: u32) -> Self {
        Self {
            cd_name: name,
            lfh_name: None,
            payload: &[],
            external_attr: mode << 16,
            flag_bits: 0,
            cd_extra: &[],
            lfh_extra: &[],
        }
    }
}

fn mode_attr(posix_mode: u32) -> u32 {
    posix_mode << 16
}

fn test_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn build_zip(specs: &[ZipSpec<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();

    for spec in specs {
        let lfh_offset = out.len() as u32;
        let lfh_name = spec.lfh_name.unwrap_or(spec.cd_name);
        let len = spec.payload.len() as u32;
        let crc = test_crc32(spec.payload);

        // Local File Header
        out.extend_from_slice(&ZIP_LFH_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&spec.flag_bits.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(lfh_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&(spec.lfh_extra.len() as u16).to_le_bytes());
        out.extend_from_slice(lfh_name.as_bytes());
        out.extend_from_slice(spec.lfh_extra);
        out.extend_from_slice(spec.payload);

        // Central Directory File Header
        cd.extend_from_slice(&ZIP_CDFH_SIG.to_le_bytes());
        cd.extend_from_slice(&0x031Eu16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&spec.flag_bits.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes()); // stored
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&(spec.cd_name.len() as u16).to_le_bytes());
        cd.extend_from_slice(&(spec.cd_extra.len() as u16).to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&spec.external_attr.to_le_bytes());
        cd.extend_from_slice(&lfh_offset.to_le_bytes());
        cd.extend_from_slice(spec.cd_name.as_bytes());
        cd.extend_from_slice(spec.cd_extra);
    }

    let cd_offset = out.len() as u32;
    let cd_size = cd.len() as u32;
    out.extend_from_slice(&cd);

    let count = specs.len() as u16;
    out.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn build_synthetic_arm64_macho(uuid: [u8; 16], code_body: &[u8], sig_tail: &[u8]) -> Vec<u8> {
    let sizeofcmds: u32 = 24 + 16;
    let sig_offset: u32 = (MACH_HEADER_64_SIZE as u32) + sizeofcmds + (code_body.len() as u32);
    let sig_len: u32 = sig_tail.len() as u32;

    let mut img = Vec::new();
    img.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
    img.extend_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    img.extend_from_slice(&0u32.to_le_bytes());
    img.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    img.extend_from_slice(&2u32.to_le_bytes()); // ncmds
    img.extend_from_slice(&sizeofcmds.to_le_bytes());
    img.extend_from_slice(&0u32.to_le_bytes());
    img.extend_from_slice(&0u32.to_le_bytes());

    img.extend_from_slice(&LC_UUID.to_le_bytes());
    img.extend_from_slice(&24u32.to_le_bytes());
    img.extend_from_slice(&uuid);

    img.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
    img.extend_from_slice(&16u32.to_le_bytes());
    img.extend_from_slice(&sig_offset.to_le_bytes());
    img.extend_from_slice(&sig_len.to_le_bytes());

    img.extend_from_slice(code_body);
    img.extend_from_slice(sig_tail);
    img
}

fn make_executable(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

// ---------------------------------------------------------------------------
// 1. Archive Bounds: 64 MiB Archive / 160 MiB Unpacked / 1024 Entries
// ---------------------------------------------------------------------------

#[test]
fn archive_bounds_64mib_160mib_1024_exact_and_overflow() {
    assert_eq!(MAX_ARCHIVE, 64 * 1024 * 1024);
    assert_eq!(MAX_UNPACKED, 160 * 1024 * 1024);
    assert_eq!(MAX_ENTRIES, 1024);

    let ver = "0.7.0";
    let prefix = "Clash-Monitor-0.7.0-macOS-arm64";

    // --- 64 MiB archive byte bound ---
    // Construct a valid 3-app STORED ZIP whose exact serialized byte length is MAX_ARCHIVE.
    let app1_name = format!("{prefix}/{GATEWAY_APP}/Contents/Info.plist");
    let app2_name = format!("{prefix}/{CHECKS_APP}/Contents/Info.plist");
    let app3_name = format!("{prefix}/{MAIN_APP}/Contents/Info.plist");
    let tiny_payload = b"<p/>";
    let overhead = (30 + app1_name.len() + tiny_payload.len())
        + (46 + app1_name.len())
        + (30 + app2_name.len() + tiny_payload.len())
        + (46 + app2_name.len())
        + (30 + app3_name.len())
        + (46 + app3_name.len())
        + 22;
    let exact_payload_len = MAX_ARCHIVE - overhead;
    let big_payload = vec![b'A'; exact_payload_len];
    let exact_64mib_zip = build_zip(&[
        ZipSpec::file(&app1_name, tiny_payload, 0o100_644),
        ZipSpec::file(&app2_name, tiny_payload, 0o100_644),
        ZipSpec::file(&app3_name, &big_payload, 0o100_644),
    ]);
    drop(big_payload);

    assert_eq!(exact_64mib_zip.len(), MAX_ARCHIVE);
    let summary_64 = validate_release_zip(&exact_64mib_zip, ver).expect("exact 64 MiB ZIP allowed");
    assert_eq!(
        summary_64.total_uncompressed_bytes,
        (exact_payload_len + 2 * tiny_payload.len()) as u64
    );
    drop(exact_64mib_zip);

    // 64 MiB + 1 byte must be rejected immediately.
    let over_64mib = vec![0u8; MAX_ARCHIVE + 1];
    assert!(matches!(
        parse_zip_central_directory(&over_64mib),
        Err(UpdateError::ZipRejected(_))
    ));
    assert!(matches!(
        validate_release_zip(&over_64mib, ver),
        Err(UpdateError::ZipRejected(_))
    ));
    drop(over_64mib);

    // --- 160 MiB unpacked bound ---
    let at_limit_entries = vec![
        ZipEntryMeta {
            filename: format!("{prefix}/{GATEWAY_APP}/Contents/Info.plist"),
            uncompressed_size: 16,
            compressed_size: 16,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
            compression_method: 0,
        },
        ZipEntryMeta {
            filename: format!("{prefix}/{CHECKS_APP}/Contents/Info.plist"),
            uncompressed_size: 16,
            compressed_size: 16,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
            compression_method: 0,
        },
        ZipEntryMeta {
            filename: format!("{prefix}/{MAIN_APP}/Contents/MacOS/cfc-gateway"),
            uncompressed_size: (100 << 20) - 32,
            compressed_size: 1024,
            external_attr: mode_attr(0o100_755),
            flag_bits: 0,
            compression_method: 8,
        },
        ZipEntryMeta {
            filename: format!("{prefix}/{MAIN_APP}/Contents/Helpers/mihomo"),
            uncompressed_size: 60 << 20,
            compressed_size: 1024,
            external_attr: mode_attr(0o100_755),
            flag_bits: 0,
            compression_method: 8,
        },
    ];
    let summary_160 = validate_zip_entries(&at_limit_entries, ver).expect("exact 160 MiB allowed");
    assert_eq!(summary_160.total_uncompressed_bytes, MAX_UNPACKED);

    let mut over_160_entries = at_limit_entries;
    over_160_entries[3].uncompressed_size += 1;
    assert!(matches!(
        validate_zip_entries(&over_160_entries, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    // Arithmetic overflow on u64 total unpacked size must fail closed.
    let overflow_entries = vec![
        ZipEntryMeta {
            filename: format!("{prefix}/Clash Monitor.app/Contents/MacOS/a"),
            uncompressed_size: u64::MAX,
            compressed_size: 1,
            external_attr: mode_attr(0o100_755),
            flag_bits: 0,
            compression_method: 8,
        },
        ZipEntryMeta {
            filename: format!("{prefix}/Clash Monitor.app/Contents/MacOS/b"),
            uncompressed_size: 1,
            compressed_size: 1,
            external_attr: mode_attr(0o100_755),
            flag_bits: 0,
            compression_method: 8,
        },
    ];
    assert!(matches!(
        validate_zip_entries(&overflow_entries, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    // --- 1024 entry bound ---
    let mut exact_1024: Vec<ZipEntryMeta> = vec![
        ZipEntryMeta {
            filename: format!("{prefix}/{GATEWAY_APP}/Contents/Info.plist"),
            uncompressed_size: 4,
            compressed_size: 4,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
            compression_method: 0,
        },
        ZipEntryMeta {
            filename: format!("{prefix}/{CHECKS_APP}/Contents/Info.plist"),
            uncompressed_size: 4,
            compressed_size: 4,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
            compression_method: 0,
        },
    ];
    for i in 0..(MAX_ENTRIES - 2) {
        exact_1024.push(ZipEntryMeta {
            filename: format!("{prefix}/{MAIN_APP}/Contents/Resources/item_{i}.txt"),
            uncompressed_size: 4,
            compressed_size: 4,
            external_attr: mode_attr(0o100_644),
            flag_bits: 0,
            compression_method: 0,
        });
    }
    let summary_1024 = validate_zip_entries(&exact_1024, ver).expect("exact 1024 entries allowed");
    assert_eq!(summary_1024.entry_count, MAX_ENTRIES);

    let mut over_1024 = exact_1024;
    over_1024.push(ZipEntryMeta {
        filename: format!("{prefix}/Clash Monitor.app/Contents/Resources/item_1024.txt"),
        uncompressed_size: 4,
        compressed_size: 4,
        external_attr: mode_attr(0o100_644),
        flag_bits: 0,
        compression_method: 0,
    });
    assert!(matches!(
        validate_zip_entries(&over_1024, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    // Real binary ZIP with 1025 entries rejected during central directory parsing.
    let names_1025: Vec<String> = (0..=MAX_ENTRIES)
        .map(|i| format!("{prefix}/Clash Monitor.app/Contents/Resources/f{i}.txt"))
        .collect();
    let specs_1025: Vec<ZipSpec<'_>> = names_1025
        .iter()
        .map(|n| ZipSpec::file(n, b"x", 0o100_644))
        .collect();
    let zip_1025 = build_zip(&specs_1025);
    assert!(matches!(
        parse_zip_central_directory(&zip_1025),
        Err(UpdateError::ZipRejected(_))
    ));

    // Empty entry list rejected.
    assert!(matches!(
        validate_zip_entries(&[], ver),
        Err(UpdateError::ZipRejected(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. Traversal, Symlink, Setuid/Setgid/Sticky, and Structural Rejections
// ---------------------------------------------------------------------------

#[test]
fn zip_rejects_traversal_symlink_setuid_and_structural_attacks() {
    let ver = "0.7.0";
    let prefix = "Clash-Monitor-0.7.0-macOS-arm64";

    // Positive control: valid release layout with all 4 allowed notices & all 3 apps.
    let mut valid_specs = vec![ZipSpec::dir(
        "Clash-Monitor-0.7.0-macOS-arm64/",
        0o040_755,
    )];
    let notice_paths: Vec<String> = ALLOWED_TOP_LEVEL_NOTICES
        .iter()
        .map(|n| format!("{prefix}/{n}"))
        .collect();
    for p in &notice_paths {
        valid_specs.push(ZipSpec::file(p, b"notice", 0o100_644));
    }
    let app_paths: Vec<String> = APPS
        .iter()
        .map(|a| format!("{prefix}/{a}/Contents/Info.plist"))
        .collect();
    for p in &app_paths {
        valid_specs.push(ZipSpec::file(p, b"<plist/>", 0o100_644));
    }
    let valid_zip = build_zip(&valid_specs);
    let summary = validate_release_zip(&valid_zip, ver).expect("valid release zip passes");
    assert_eq!(summary.notice_files.len(), 4);
    assert_eq!(summary.app_file_count, 3);

    // 1. Path traversal / illegal path characters / wrong prefix.
    let bad_paths = [
        format!("{prefix}/Clash Monitor.app/../../evil"),
        format!("{prefix}/Clash Monitor.app/./Contents/Info.plist"),
        format!("{prefix}/Clash Monitor.app//Contents/Info.plist"),
        format!("/{prefix}/SOURCE.txt"),
        format!("{prefix}\\SOURCE.txt"),
        format!("{prefix}/Clash Monitor.app/Contents/MacOS:evil"),
        format!("{prefix}/SOURCE.txt\x00.zip"),
        format!("{prefix}/SOURCE\x07.txt"),
        "Clash-Monitor-0.6.2-macOS-arm64/SOURCE.txt".to_string(),
        "OtherRoot/SOURCE.txt".to_string(),
        format!("{prefix}/LICENSE"),
        format!("{prefix}/Evil.app/Contents/MacOS/evil"),
    ];
    for bad_path in &bad_paths {
        let zip = build_zip(&[ZipSpec::file(bad_path, b"x", 0o100_644)]);
        assert!(
            matches!(validate_release_zip(&zip, ver), Err(UpdateError::ZipRejected(_))),
            "expected path {bad_path:?} to be rejected"
        );
    }

    // 2. Symlink rejections (`S_IFLNK = 0o120000`) in bundle, notice, and dir positions.
    for sym_path in [
        format!("{prefix}/Clash Monitor.app/Contents/Resources/link"),
        format!("{prefix}/SOURCE.txt"),
        format!("{prefix}/Clash Monitor.app/"),
    ] {
        let zip = build_zip(&[ZipSpec {
            cd_name: &sym_path,
            lfh_name: None,
            payload: if sym_path.ends_with('/') {
                b""
            } else {
                b"/etc/passwd"
            },
            external_attr: mode_attr(0o120_777),
            flag_bits: 0,
            cd_extra: &[],
            lfh_extra: &[],
        }]);
        assert!(
            matches!(validate_release_zip(&zip, ver), Err(UpdateError::ZipRejected(_))),
            "expected symlink {sym_path} to be rejected"
        );
    }

    // 3. Setuid (0o4000), setgid (0o2000), sticky (0o1000), and special file types rejected.
    let bad_file_modes = [
        0o104_755u32, // setuid
        0o102_755,    // setgid
        0o101_755,    // sticky
        0o106_755,    // setuid + setgid
        0o010_644,    // FIFO
        0o020_644,    // char device
        0o060_644,    // block device
        0o140_755,    // socket
        0o000_644,    // missing S_IFREG inside bundle
    ];
    for mode in bad_file_modes {
        let zip = build_zip(&[ZipSpec::file(
            &format!("{prefix}/Clash Monitor.app/Contents/MacOS/cfc-gateway"),
            b"bin",
            mode,
        )]);
        assert!(
            matches!(validate_release_zip(&zip, ver), Err(UpdateError::ZipRejected(_))),
            "expected file mode {mode:#o} to be rejected"
        );
    }

    for dir_mode in [0o044_755u32, 0o042_755, 0o041_755] {
        let zip = build_zip(&[ZipSpec::dir(
            &format!("{prefix}/Clash Monitor.app/"),
            dir_mode,
        )]);
        assert!(
            matches!(validate_release_zip(&zip, ver), Err(UpdateError::ZipRejected(_))),
            "expected dir mode {dir_mode:#o} to be rejected"
        );
    }

    // 4. LFH / CD filename mismatch (zip-slip confusion).
    let lfh_mismatch = build_zip(&[ZipSpec {
        cd_name: &format!("{prefix}/SOURCE.txt"),
        lfh_name: Some(&format!("{prefix}/../../pwn.sh")),
        payload: b"x",
        external_attr: mode_attr(0o100_644),
        flag_bits: 0,
        cd_extra: &[],
        lfh_extra: &[],
    }]);
    assert!(matches!(
        validate_release_zip(&lfh_mismatch, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    // 5. Encrypted entry, duplicate entry, and ZIP64 extra field rejected.
    let encrypted = build_zip(&[ZipSpec {
        cd_name: &format!("{prefix}/SOURCE.txt"),
        lfh_name: None,
        payload: b"secret",
        external_attr: mode_attr(0o100_644),
        flag_bits: 1,
        cd_extra: &[],
        lfh_extra: &[],
    }]);
    assert!(matches!(
        validate_release_zip(&encrypted, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    let duplicate = build_zip(&[
        ZipSpec::file(&format!("{prefix}/SOURCE.txt"), b"a", 0o100_644),
        ZipSpec::file(&format!("{prefix}/SOURCE.txt"), b"b", 0o100_644),
    ]);
    assert!(matches!(
        validate_release_zip(&duplicate, ver),
        Err(UpdateError::ZipRejected(_))
    ));

    // ZIP64 extended information extra field header ID 0x0001
    let zip64_extra = [0x01u8, 0x00, 0x00, 0x00];
    let zip64 = build_zip(&[ZipSpec {
        cd_name: &format!("{prefix}/SOURCE.txt"),
        lfh_name: None,
        payload: b"a",
        external_attr: mode_attr(0o100_644),
        flag_bits: 0,
        cd_extra: &zip64_extra,
        lfh_extra: &[],
    }]);
    assert!(matches!(
        validate_release_zip(&zip64, ver),
        Err(UpdateError::ZipRejected(_))
    ));
}

// ---------------------------------------------------------------------------
// 3. `native_macho_digest` & `native_macho_digest_bytes`
// ---------------------------------------------------------------------------

#[test]
fn native_macho_digest_signed_binary_symlink_and_tamper_checks() {
    let current = std::env::current_exe().expect("current_exe");
    let tmp = TempDir::new().expect("tempdir");
    let copy_a = tmp.path().join("bin_a");
    let copy_b = tmp.path().join("bin_b");
    fs::copy(&current, &copy_a).expect("copy current_exe a");
    fs::copy(&current, &copy_b).expect("copy current_exe b");

    for p in [&copy_a, &copy_b] {
        let out = Command::new("/usr/bin/codesign")
            .args(["--force", "--sign", "-", p.to_str().unwrap()])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .expect("run codesign");
        assert!(out.status.success(), "codesign failed");
    }

    let d1 = native_macho_digest(&copy_a).expect("digest copy_a");
    let d2 = native_macho_digest(&copy_b).expect("digest copy_b");
    assert_eq!(d1, d2);

    // Symlink to valid signed Mach-O must fail closed.
    let link = tmp.path().join("bin_link");
    std::os::unix::fs::symlink(&copy_a, &link).expect("symlink");
    assert!(matches!(
        native_macho_digest(&link),
        Err(UpdateError::MachoFormat(_))
    ));

    // Missing file returns Io error.
    assert!(matches!(
        native_macho_digest(&tmp.path().join("missing")),
        Err(UpdateError::Io { .. })
    ));

    // Tampered copy fails codesign --verify --strict.
    let mut tampered = fs::read(&copy_b).expect("read copy_b");
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xff;
    fs::write(&copy_b, &tampered).expect("write tampered");
    assert!(matches!(
        native_macho_digest(&copy_b),
        Err(UpdateError::CodesignFailed(_))
    ));

    // Unsigned synthetic Mach-O on disk fails codesign --verify --strict.
    let unsigned = build_synthetic_arm64_macho([0x11; 16], b"code", b"sig");
    let unsigned_path = tmp.path().join("unsigned");
    fs::write(&unsigned_path, &unsigned).unwrap();
    assert!(matches!(
        native_macho_digest(&unsigned_path),
        Err(UpdateError::CodesignFailed(_))
    ));

    // Pure byte-level checks: LC_UUID and LC_CODE_SIGNATURE invariance vs code mutation.
    let img_a = build_synthetic_arm64_macho([0x12; 16], b"arm64-instructions", b"sig-1111");
    let img_b = build_synthetic_arm64_macho([0xef; 16], b"arm64-instructions", b"sig-9999");
    let img_c = build_synthetic_arm64_macho([0x12; 16], b"arm64-TAMPERED!!!!", b"sig-1111");
    assert_eq!(
        native_macho_digest_bytes(&img_a).unwrap(),
        native_macho_digest_bytes(&img_b).unwrap()
    );
    assert_ne!(
        native_macho_digest_bytes(&img_a).unwrap(),
        native_macho_digest_bytes(&img_c).unwrap()
    );

    // Reject wrong magic, x86_64 cpu type, trailing bytes past signature, and truncated buffer.
    let mut wrong_magic = img_a.clone();
    wrong_magic[0] = 0xce;
    assert!(matches!(
        native_macho_digest_bytes(&wrong_magic),
        Err(UpdateError::MachoFormat(_))
    ));

    let mut wrong_cpu = img_a.clone();
    wrong_cpu[4] = 0x07;
    assert!(matches!(
        native_macho_digest_bytes(&wrong_cpu),
        Err(UpdateError::MachoFormat(_))
    ));

    let mut trailing = img_a.clone();
    trailing.push(0x90);
    assert!(matches!(
        native_macho_digest_bytes(&trailing),
        Err(UpdateError::MachoFormat(_))
    ));

    assert!(matches!(
        native_macho_digest_bytes(&img_a[..16]),
        Err(UpdateError::MachoFormat(_))
    ));
}

// ---------------------------------------------------------------------------
// 4. `atomic_swap_apps` (`renamex_np` `RENAME_SWAP`) Swap + Rollback
// ---------------------------------------------------------------------------

#[test]
fn atomic_swap_apps_renamex_np_swap_preconditions_and_rollback() {
    let tmp = TempDir::new().expect("tempdir");
    let apps = tmp.path().join("Applications");
    let stage = tmp.path().join("stage");
    fs::create_dir_all(&apps).unwrap();
    fs::create_dir_all(&stage).unwrap();
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o700)).unwrap();

    for name in APPS {
        let live_contents = apps.join(name).join("Contents");
        let stage_contents = stage.join(name).join("Contents");
        fs::create_dir_all(&live_contents).unwrap();
        fs::create_dir_all(&stage_contents).unwrap();
        fs::write(live_contents.join("marker.txt"), format!("live-v1-{name}")).unwrap();
        fs::write(stage_contents.join("marker.txt"), format!("stage-v2-{name}")).unwrap();
    }

    let orig_live_inos: Vec<u64> = APPS
        .iter()
        .map(|n| fs::symlink_metadata(apps.join(n)).unwrap().ino())
        .collect();
    let orig_stage_inos: Vec<u64> = APPS
        .iter()
        .map(|n| fs::symlink_metadata(stage.join(n)).unwrap().ino())
        .collect();

    // 1. Full atomic swap exchanges all 3 bundles AND their directory inodes.
    atomic_swap_apps(&apps, &stage).expect("atomic_swap_apps succeeds");
    for (idx, name) in APPS.iter().enumerate() {
        assert_eq!(
            fs::read_to_string(apps.join(name).join("Contents/marker.txt")).unwrap(),
            format!("stage-v2-{name}")
        );
        assert_eq!(
            fs::read_to_string(stage.join(name).join("Contents/marker.txt")).unwrap(),
            format!("live-v1-{name}")
        );
        assert_eq!(
            fs::symlink_metadata(apps.join(name)).unwrap().ino(),
            orig_stage_inos[idx]
        );
        assert_eq!(
            fs::symlink_metadata(stage.join(name)).unwrap().ino(),
            orig_live_inos[idx]
        );
    }

    // 2. Precondition: apps_dir == stage_dir rejected before touching anything.
    assert!(matches!(
        atomic_swap_apps(&apps, &apps),
        Err(UpdateError::SwapPrecondition(_))
    ));

    // 3. Precondition: symlinked stage_dir rejected.
    let stage_link = tmp.path().join("stage_link");
    std::os::unix::fs::symlink(&stage, &stage_link).unwrap();
    assert!(matches!(
        atomic_swap_apps(&apps, &stage_link),
        Err(UpdateError::SwapPrecondition(_))
    ));

    // 4. Up-front precondition rejection on 3rd bundle (MAIN_APP replaced by symlink in stage):
    //    caught BEFORE swapping GATEWAY_APP or CHECKS_APP, leaving ALL live & staged bundles untouched!
    let pre_fail_live_inos: Vec<u64> = APPS
        .iter()
        .map(|n| fs::symlink_metadata(apps.join(n)).unwrap().ino())
        .collect();
    let decoy_dir = tmp.path().join("decoy_main");
    fs::create_dir_all(&decoy_dir).unwrap();
    fs::remove_dir_all(stage.join(MAIN_APP)).unwrap();
    std::os::unix::fs::symlink(&decoy_dir, stage.join(MAIN_APP)).unwrap();

    let err = atomic_swap_apps(&apps, &stage).expect_err("must reject 3rd app symlink up-front");
    assert!(
        matches!(err, UpdateError::SwapPrecondition(_)),
        "expected SwapPrecondition without mutating live bundles, got: {err:?}"
    );
    for (idx, name) in APPS.iter().enumerate() {
        assert_eq!(
            fs::read_to_string(apps.join(name).join("Contents/marker.txt")).unwrap(),
            format!("stage-v2-{name}")
        );
        assert_eq!(
            fs::symlink_metadata(apps.join(name)).unwrap().ino(),
            pre_fail_live_inos[idx]
        );
    }
    for name in [GATEWAY_APP, CHECKS_APP] {
        assert_eq!(
            fs::read_to_string(stage.join(name).join("Contents/marker.txt")).unwrap(),
            format!("live-v1-{name}")
        );
    }

    // 5. Up-front precondition rejection on 2nd bundle (CHECKS_APP missing in stage): GATEWAY_APP stays untouched.
    fs::remove_dir_all(stage.join(CHECKS_APP)).unwrap();
    let err2 = atomic_swap_apps(&apps, &stage).expect_err("must reject 2nd app missing up-front");
    assert!(
        matches!(err2, UpdateError::SwapPrecondition(_)),
        "expected SwapPrecondition, got: {err2:?}"
    );
    assert_eq!(
        fs::read_to_string(apps.join(GATEWAY_APP).join("Contents/marker.txt")).unwrap(),
        format!("stage-v2-{GATEWAY_APP}")
    );
    assert_eq!(
        fs::read_to_string(stage.join(GATEWAY_APP).join("Contents/marker.txt")).unwrap(),
        format!("live-v1-{GATEWAY_APP}")
    );
}

// ---------------------------------------------------------------------------
// 5. `verify_santa_pkg` Tamper Reject
// ---------------------------------------------------------------------------

#[test]
fn verify_santa_pkg_rejects_tamper_wrong_size_symlink_and_bad_signers() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Missing file rejected.
    assert!(matches!(
        verify_santa_pkg(&tmp.path().join("missing.pkg")),
        Err(UpdateError::SantaIntegrity(_))
    ));

    // 2. Directory at pkg path rejected.
    let dir_pkg = tmp.path().join("dir.pkg");
    fs::create_dir(&dir_pkg).unwrap();
    assert!(matches!(
        verify_santa_pkg(&dir_pkg),
        Err(UpdateError::SantaIntegrity(_))
    ));

    // 3. Undersized and oversized files rejected immediately.
    let small_pkg = tmp.path().join("small.pkg");
    fs::write(&small_pkg, b"tampered small pkg").unwrap();
    assert!(matches!(
        verify_santa_pkg(&small_pkg),
        Err(UpdateError::SantaIntegrity(_))
    ));

    let oversized_pkg = tmp.path().join("oversized.pkg");
    {
        let f = File::create(&oversized_pkg).unwrap();
        f.set_len(SANTA_SIZE + 1).unwrap();
    }
    assert!(matches!(
        verify_santa_pkg(&oversized_pkg),
        Err(UpdateError::SantaIntegrity(_))
    ));

    // 4. Exact SANTA_SIZE file with tampered contents rejected on SHA-256 mismatch
    //    before any pkgutil / spctl subprocess is invoked.
    let tampered_pkg = tmp.path().join("santa-tampered.pkg");
    {
        let f = File::create(&tampered_pkg).unwrap();
        f.set_len(SANTA_SIZE).unwrap();
    }
    assert_eq!(fs::metadata(&tampered_pkg).unwrap().len(), SANTA_SIZE);
    assert!(matches!(
        verify_santa_pkg(&tampered_pkg),
        Err(UpdateError::SantaIntegrity(_))
    ));

    // 5. Symlink to exact-size file rejected via O_NOFOLLOW.
    let sym_pkg = tmp.path().join("santa-symlink.pkg");
    std::os::unix::fs::symlink(&tampered_pkg, &sym_pkg).unwrap();
    assert!(matches!(
        verify_santa_pkg(&sym_pkg),
        Err(UpdateError::SantaIntegrity(_))
    ));

    // 6. pkgutil signer output validation checks.
    let valid_pkgutil = "\
Package \"santa-2026.11.pkg\":
   Status: signed by a developer certificate issued by Apple for distribution
   Certificate Chain:
    1. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)
    2. Developer ID Certification Authority
";
    assert!(parse_pkgutil_santa_signer(valid_pkgutil));
    assert!(!parse_pkgutil_santa_signer(
        "    1. Developer ID Installer: Impostor Corp (AAAAAAAAAA)\n"
    ));
    assert!(!parse_pkgutil_santa_signer(
        "    2. Developer ID Installer: North Pole Security, Inc. (ZMCG7MLDV9)\n"
    ));
    assert!(!parse_pkgutil_santa_signer(
        "    1. Developer ID Installer:   (ZMCG7MLDV9)\n"
    ));
}

// ---------------------------------------------------------------------------
// 6. `setup.rs` `claude-guard` Symlink Safety & `ClaudeBinding` Safety
// ---------------------------------------------------------------------------

#[test]
fn setup_claude_guard_shortcut_symlink_and_permission_safety() {
    let tmp = TempDir::new().expect("tempdir");
    let home = fs::canonicalize(tmp.path()).unwrap();
    let resources = home.join("Applications/Clash Monitor.app/Contents/Resources");
    fs::create_dir_all(&resources).unwrap();
    let command = resources.join("Claude Code.command");
    make_executable(&command, b"#!/bin/sh\nexit 0\n");
    let shortcut = home.join(".local/bin/claude-guard");

    // 1. Read-only probe when absent reports Missing and creates nothing.
    assert_eq!(
        check_or_create_shortcut(&home, &resources, false),
        ShortcutStatus::Missing
    );
    assert!(!home.join(".local").exists());

    // 2. Create mode creates `~/.local/bin/claude-guard` -> `Claude Code.command` idempotently.
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Ok
    );
    assert_eq!(fs::read_link(&shortcut).unwrap(), command);
    let shortcut_ino = fs::symlink_metadata(&shortcut).unwrap().ino();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Ok
    );
    assert_eq!(fs::symlink_metadata(&shortcut).unwrap().ino(), shortcut_ino);

    // 3. Existing regular file at `claude-guard` -> Conflict without overwriting.
    fs::remove_file(&shortcut).unwrap();
    fs::write(&shortcut, "user-custom-script").unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert_eq!(fs::read_to_string(&shortcut).unwrap(), "user-custom-script");

    // 4. Existing directory at `claude-guard` -> Conflict without removing.
    fs::remove_file(&shortcut).unwrap();
    fs::create_dir(&shortcut).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert!(fs::symlink_metadata(&shortcut).unwrap().is_dir());

    // 5. Existing foreign symlink at `claude-guard` -> Conflict without replacing.
    fs::remove_dir(&shortcut).unwrap();
    std::os::unix::fs::symlink("/usr/local/bin/foreign-tool", &shortcut).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert_eq!(
        fs::read_link(&shortcut).unwrap(),
        PathBuf::from("/usr/local/bin/foreign-tool")
    );

    // 6. Symlinked `.local/bin` directory -> O_NOFOLLOW | O_DIRECTORY rejects and never writes inside target.
    fs::remove_file(&shortcut).unwrap();
    fs::remove_dir(home.join(".local/bin")).unwrap();
    let redirected_bin = home.join("redirected-bin");
    fs::create_dir(&redirected_bin).unwrap();
    std::os::unix::fs::symlink(&redirected_bin, home.join(".local/bin")).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert!(!redirected_bin.join("claude-guard").exists());

    // 7. Symlinked `.local` directory -> O_NOFOLLOW | O_DIRECTORY rejects and never creates `bin/`.
    fs::remove_dir_all(home.join(".local")).unwrap();
    let redirected_local = home.join("redirected-local");
    fs::create_dir(&redirected_local).unwrap();
    std::os::unix::fs::symlink(&redirected_local, home.join(".local")).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert!(!redirected_local.join("bin").exists());

    // 8. Group-writable (0o775) and world-writable (0o777) `.local` or `.local/bin` rejected.
    fs::remove_file(home.join(".local")).unwrap();
    fs::create_dir(home.join(".local")).unwrap();
    for bad_mode in [0o775u32, 0o777] {
        fs::set_permissions(home.join(".local"), fs::Permissions::from_mode(bad_mode)).unwrap();
        assert_eq!(
            check_or_create_shortcut(&home, &resources, true),
            ShortcutStatus::Conflict
        );
        assert!(!home.join(".local/bin").exists());
    }
    fs::set_permissions(home.join(".local"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir(home.join(".local/bin")).unwrap();
    fs::set_permissions(home.join(".local/bin"), fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Conflict
    );
    assert!(!shortcut.exists());

    // 9. Non-standard install location, symlinked command, or non-executable command rejected.
    assert_eq!(
        check_or_create_shortcut(&home, &home.join("Desktop/Resources"), true),
        ShortcutStatus::Location
    );
    fs::set_permissions(&command, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Invalid
    );
    fs::remove_file(&command).unwrap();
    let outside_cmd = home.join("outside.command");
    make_executable(&outside_cmd, b"#!/bin/sh\n");
    std::os::unix::fs::symlink(&outside_cmd, &command).unwrap();
    assert_eq!(
        check_or_create_shortcut(&home, &resources, true),
        ShortcutStatus::Invalid
    );
}

#[test]
fn setup_claude_binding_symlink_verification_and_race_protection() {
    let tmp = TempDir::new().expect("tempdir");
    let home = fs::canonicalize(tmp.path()).unwrap();
    let support = home.join("support");
    let binding = ClaudeBinding::new(&home, &support);

    make_executable(&binding.command, b"#!/bin/sh\n");
    make_executable(&binding.native, b"#!/bin/sh\n");
    for (link, target) in binding.primary_links() {
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
    }

    assert_eq!(binding.verify_status(), BindingStatus::Unrequested);
    binding.schedule().unwrap();
    assert_eq!(binding.verify_status(), BindingStatus::PendingOrReverted);

    binding.apply(false).unwrap();
    assert!(binding.connected());
    assert_eq!(binding.verify_status(), BindingStatus::Connected);

    // Concurrent swap race check: replace_link refuses when target != expected_old.
    let race_err = ClaudeBinding::replace_link(
        &binding.local_link,
        Path::new("/unexpected/target"),
        Path::new("/should/not/apply"),
    );
    assert!(matches!(race_err, Err(SetupError::BindingChanged(_))));
    assert_eq!(fs::read_link(&binding.local_link).unwrap(), binding.command);

    // Symlink replaced by third-party binary -> Changed, apply refuses to overwrite.
    fs::remove_file(&binding.managed_link).unwrap();
    std::os::unix::fs::symlink("/custom/claude", &binding.managed_link).unwrap();
    assert!(matches!(binding.verify_status(), BindingStatus::Changed(_)));
    assert!(binding.apply(false).is_err());
    assert_eq!(
        fs::read_link(&binding.managed_link).unwrap(),
        PathBuf::from("/custom/claude")
    );
}

// ---------------------------------------------------------------------------
// 7. Listener 1B (`InternalScope::Updater`) Loopback HTTP Client Verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn updater_http_client_routes_strictly_through_listener_1b_and_gate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let clock = Arc::new(VirtualClock::new(1_000 * NS_PER_SEC));
    let tokens = Arc::new(InternalScopeTokens::generate().expect("generate scope tokens"));

    // 1. Bind a loopback mock upstream + real Gate + real Listener 1B (`InternalProxyServer`).
    let mock_upstream = TcpListener::bind("127.0.0.1:0").await.expect("bind mock upstream");
    let upstream_port = mock_upstream.local_addr().unwrap().port();
    let gate_cfg = GateConfig::new(UpstreamMode::ExternalPlain {
        port: upstream_port,
    })
    .with_clock(clock.clone());
    let gate = Gate::new(gate_cfg);

    // 2. Forbidden ports (0, 7893, 17893) and disallowed hosts fail closed locally.
    for bad_port in [0u16, 7893, 17893] {
        assert!(matches!(
            UpdaterHttpClient::new(
                bad_port,
                tokens.token_for(InternalScope::Updater),
                Arc::clone(&gate)
            ),
            Err(UpdateError::InvalidReleaseMetadata(_))
        ));
    }
    assert!(validate_updater_url("api.github.com", "/repos/Ray-hola/clash-monitor/releases/latest").is_ok());
    assert!(validate_updater_url("api.anthropic.com", "/api/desktop/darwin/universal/zip/latest/redirect").is_ok());
    assert!(validate_updater_url("evil.example", "/releases").is_err());
    assert!(validate_updater_url("1.1.1.1", "/releases").is_err());
    assert!(validate_updater_url("api.github.com", "//evil.example/x").is_err());

    let recorded_connect = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let rec_clone = Arc::clone(&recorded_connect);
    let upstream_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = mock_upstream.accept().await {
            let mut buf = vec![0u8; 4096];
            if let Ok(n) = sock.read(&mut buf).await {
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                rec_clone.lock().await.push(text);
                // Reply 502 immediately (pure loopback, zero outbound network).
                let _ = sock
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
    });

    let allowlist = Arc::new(InternalAllowlist::bundled_default());
    let proxy_srv = InternalProxyServer::bind_with_config(
        Arc::clone(&gate),
        Arc::clone(&tokens),
        allowlist,
        InternalProxyConfig::default(),
    )
    .await
    .expect("bind listener 1B");
    let internal_port = proxy_srv.local_port();
    let proxy_handle = proxy_srv.spawn();

    let client = UpdaterHttpClient::new(
        internal_port,
        tokens.token_for(InternalScope::Updater),
        Arc::clone(&gate),
    )
    .expect("construct updater client");
    assert_eq!(client.internal_port(), internal_port);

    // 3. When Gate is blocked -> immediate fail-closed `GateBlocked` without dialing Listener 1B!
    let blocked_res = client.check_monitor_latest(None).await;
    assert!(matches!(blocked_res, Err(UpdateError::GateBlocked)));
    assert!(recorded_connect.lock().await.is_empty());

    // 4. When cancel flag is set -> immediate fail-closed `Cancelled` even when Gate is permitted!
    assert!(gate.permit(2_000 * NS_PER_SEC, "test permit"));
    let cancel_flag = AtomicBool::new(true);
    let cancelled_res = client.check_claude_desktop_latest(Some(&cancel_flag)).await;
    assert!(matches!(cancelled_res, Err(UpdateError::Cancelled)));
    assert!(recorded_connect.lock().await.is_empty());

    // 5. When Gate is permitted -> UpdaterHttpClient dials Listener 1B with `updater` Basic Auth,
    //    Listener 1B validates & strips Proxy-Authorization and forwards `CONNECT api.github.com:443`
    //    to the loopback upstream!
    let live_res = client.check_monitor_latest(None).await;
    assert!(
        matches!(live_res, Err(UpdateError::Http(_))),
        "expected loopback 502 error, got {live_res:?}"
    );
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), upstream_task).await;
    let seen = recorded_connect.lock().await;
    assert_eq!(seen.len(), 1, "expected 1 CONNECT via Listener 1B");
    assert!(
        seen[0].starts_with("CONNECT api.github.com:443 HTTP/1.1\r\n"),
        "unexpected upstream CONNECT line: {:?}",
        seen[0]
    );
    assert!(
        !seen[0].to_ascii_lowercase().contains("proxy-authorization"),
        "Listener 1B MUST strip Proxy-Authorization before forwarding upstream"
    );

    proxy_handle.shutdown().await;
}
