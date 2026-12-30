# Claude Monitor 0.7.0 发布前人工与硬件门禁清单

本文档记录 Claude Monitor `0.7.0` 正式打标发布前仍待完成的**人工裁决、隔离硬件实测、打包合规门禁与可执行签核步骤**。本地离线自动化基线（`M-1` 非特权架构、`M0` 基线、`M1` `gateway-rs` 状态机与 1,488 步跨语言对照）验证记录见 [M0/M1 验收报告](M0-M1-ACCEPTANCE-REPORT.md)；全量架构契约见 [M-1 架构裁决书](M-1-ARCHITECTURE-DECISIONS.md)。

> **安全边界提醒**：以下涉及 `sudo`、系统网络抓包、PF/Santa 策略变更或长达 72 小时的睡眠唤醒测试，**严禁**在正在使用的工作机上执行，须在独立测试 Mac 或洁净维护窗口中完成。所有构建与测试命令均须显式注入 `SDKROOT="$(/bin/bash scripts/macos-sdk.sh)"` 且全程使用 `--offline --locked`。
>
> **0.7.0 vs 0.8.0 与永久 Non-Goals 范围约束**：0.7.0 仅交付零 Python 常驻核心、外部 TUN 默认路线、实验性离线内置 Mihomo 与 Config Digest V2；远程 `http(s)://` 订阅 URL 导入（0.7.0 必须拒绝并返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`）、定时刷新与 diff 界面、额外代理协议、节点历史趋势、WebKit `ChecksWeb` 原生化及物理 `.app`/目录/仓库改名**全部推迟至 0.8.0**。任意 Mihomo 版本切换、完整规则编辑器、内置模式系统 TUN 接管、第三方脚本执行及付费 Developer ID 属于**永久 Non-Goals**。

---

## 0. 发布前自动化基线复验快照（Phase 7）

最近一轮全仓离线自动化复验（共 15 项验证）中，**13 项全部通过**，尚余 **2 项待关闭/复核项**（在打正式 Tag 前须全部勾选关闭）：

- **已通过基线**：
  - `gateway-rs`（`--offline --locked`）：`244/244` 全部通过（175 lib + 12 `cfc_cli` + 7 `main` + 50 集成测试覆盖 7 个套件）；Release 集成套件（`m2_layer1b_and_layer2_auth` 8、`m2_revocation_and_stress` 9、`m2b_mihomo_fault_injection` 8、`m2b_yaml_digest_and_import` 8、`m3_cfc_cli_e2e` 5、`m3_console_v2_and_panel` 5、`m4_updates_and_handoff` 7）全部通过。
  - `helper-rs`（`--offline --locked`）：`114/114` 全部通过（91 lib + 13 `main` + 10 `helper_security_and_ffi`）；`cargo tree` 确认零 YAML/libyaml 依赖。
  - `checks-rs`（`--release --offline --locked`）：`52` 通过、`0` 失败、`1` 忽略（`listeners::tests::benchmark_unchanged_listeners`）。
  - `Sources/status.c`（`-O3 -Wall -Wextra -Werror`）+ `tests/test_native_status.py`：`18/18` 通过；`tests/compare_gateway.py`：`57/57` 场景、`1488/1488` 步、`0` 差异。
  - 打包与交接回归：`tests/run_setup_flow.py`（5 PASS）、`tests/test_m4_bundle_and_070.py`（`8/8` 通过）、`scripts/verify-062-handoff.py`（轻量 ZIP 6,556,869 B / 解压 14,713,904 B / 44 条目，精准停在 `Sources/handoff.py:133`）、Python 核心 8 套件（`143/143`）、Node 前端回归（`4/4`）。
  - `scripts/release.py` 语法检查 + 3-crate `notices()` 离线预演（`Third-Party-Notices.txt` 860,766 B / `Rust-Notices.html` 1,499,465 B）、`git status --short` 零未跟踪 `target/`、全仓 182 个文件零本机 `$HOME/` 路径泄漏；`build/*.app` 全为 arm64 Mach-O（8 个二进制）、`CFBundleShortVersionString = 0.7.0`、零 `.py`/`.pyc`/`.pyo`/`__pycache__`、严格深度签名通过。
- **待关闭自动化遗留项**：
  - [ ] 关闭 `tests/test_claude_cli.py:406`（`AdmissionTests.test_full_launcher_interactive_and_pipe` 在 16 模块汇总中报 `AssertionError: b'ready True' not found in b''`，119/120）：定位原因并复跑通过。
  - [ ] 关闭 `build/Clash Monitor.app/Contents/MacOS/ClashForClaude` `strings` 扫描检出的嵌入字面量 `"/usr/bin/python3"`（源自 `Sources/App.swift:411` `startStdioTestBackend()`，仅用于调试桩，包内虽无 `.py` 文件但正式 Release 须移除或由发布检查明确处理并复扫清零）。

```sh
# 洁净构建与本地离线全量回归（可直接复制执行）
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path gateway-rs/Cargo.toml
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path helper-rs/Cargo.toml
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path checks-rs/Cargo.toml
/usr/bin/python3 -IB tests/compare_gateway.py
/usr/bin/python3 -IB scripts/verify-062-handoff.py --json
/usr/bin/python3 -IB tests/run_setup_flow.py
/usr/bin/python3 -B -m unittest tests/test_m4_bundle_and_070.py tests/test_claude_cli.py -v
node tests/test_checks_frontend.cjs
```

---

## Gate 0：主仓库 `LICENSE` 人工裁决与提交（M4 公开打标前硬性阻断）

- **当前状态**：主仓库根目录**尚未创建 `LICENSE` 文件**（[README.md](../README.md)「源码范围」小节仍如实标注“当前主仓库尚未指定开源许可证（未创建根目录 `LICENSE`）”）。在发布包含 GPLv3 `mihomo` 二进制的 `0.7.0` 安装包前，必须由仓库维护者明确签署许可证决策。**未经维护者确认，严禁自动提交根目录 `LICENSE`。**

| 选项 | 许可证 | 合规评估与发布要求 |
| --- | --- | --- |
| **选项 A（强烈推荐）** | `GPL-3.0-only` 或 `GPL-3.0-or-later` | 彻底消除打包 GPLv3 `mihomo` 时关于 GPLv3 §5 “聚合体 vs 组合作品”的争议；与当前离线 Rust 依赖（MIT / Apache-2.0 / Unicode-3.0 / BSL-1.0 / Unlicense）、macOS 系统库例外及独立安装包形态的 Apache-2.0 Santa 完全兼容，并防止闭源套壳。 |
| **选项 B（可接受备选）** | `Apache-2.0` | 与 GPLv3 单向兼容且含明确专利授权；须严格维持独立子进程聚合边界（仅通过本地代理/socket 协议通信、零代码链接、包内清晰区分 Mihomo 许可声明）并保持主仓库源码持续公开。 |
| **选项 C（次选）** | `MIT` | 与选项 B 相同的进程边界要求，不含显式专利授权条款。 |
| **选项 D（硬性否决）** | 维持无 `LICENSE`（保留所有权利） | **禁止随包分发 Mihomo**；若应用包被认定为组合作品将与 GPLv3 §5(c)/§7 冲突，不予通过 M4/M5 发布门禁。 |

### 签核与落地步骤

- [ ] 维护者签署主仓库许可证决策：☐ 选项 A（`GPL-3.0-only` / `GPL-3.0-or-later`） / ☐ 选项 B（`Apache-2.0`） / ☐ 选项 C（`MIT`）；签核人 / 日期：`________________`
- [ ] 已将选定许可证全文写入仓库根目录 `LICENSE`（非符号链接、非空、无本机路径泄漏）
- [ ] 已同步更新 [README.md](../README.md)「源码范围」小节（删除“尚未指定开源许可证”表述并标明选定许可证）
- [ ] 已运行 `scripts/release.py:notices()` 离线预演，确认 `checks-rs` + `gateway-rs` + `helper-rs` 全部依赖许可与所选主许可证及 GPLv3 兼容
- [ ] 已提交 `LICENSE` 与 `README.md` 至 Git（`git status --porcelain` 保持干净，满足 `scripts/release.py` 检查）

```sh
# 1) 维护者确认选定许可证全文后写入根目录 LICENSE，并同步编辑 README.md「源码范围」小节
#    （示例：从已审核的本地许可证模板复制到 ./LICENSE）
# cp /path/to/approved/LICENSE ./LICENSE

# 2) 校验 LICENSE 与 README.md 无本机路径泄漏，并离线预演 3-crate notices() 合规生成
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" /usr/bin/python3 -IB - <<'PY'
import pathlib, sys, tempfile
sys.path.insert(0, 'scripts')
import release

root = pathlib.Path('.').resolve()
lic = root / 'LICENSE'
assert lic.is_file() and not lic.is_symlink() and lic.stat().st_size > 0, 'Missing root LICENSE'
release._check_no_path_leaks(lic.read_bytes(), 'LICENSE')
release._check_no_path_leaks((root / 'README.md').read_bytes(), 'README.md')

with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp)
    sdk = release._resolve_sdk(root)
    release.notices(root, out, mihomo=None, sdk=sdk)
    txt = out / 'Third-Party-Notices.txt'
    html = out / 'Rust-Notices.html'
    print('Third-Party-Notices.txt bytes:', txt.stat().st_size)
    print('Rust-Notices.html bytes:', html.stat().st_size)
PY

# 3) 审核变更后提交
git diff -- README.md
git add LICENSE README.md
git commit -m "chore(license): adopt repository LICENSE for 0.7.0 release"
```

> **包内放置约定**：打包阶段 `scripts/release.py` 会将主 `LICENSE` 写入 `Clash Monitor.app/Contents/Resources/Licenses/LICENSE`（**严禁放到 ZIP 顶层目录**，以免破坏 0.6.2 `handoff.py` 的 4 文件顶层白名单）。

---

## Gate 1：固定版本 arm64 Mihomo 构建、`scripts/mihomo-pin.json` 锁定与签名发布

依据 [M-1 架构裁决书](M-1-ARCHITECTURE-DECISIONS.md) §6.4 与 §7.1，**绝不仅提供指向外部上游仓库的 GitHub 链接**，必须在同一 Release 下同发可离线复现的对应源码归档。

### 1.1 离线确定性编译固定版本 arm64 `mihomo`

- [ ] 已确认上游 `MetaCubeX/mihomo` 的固定 `TAG`、`COMMIT_SHA`（40 位十六进制）、`COMMIT_UTC`（ISO-8601）、精确 `BUILD_TAGS`（**不含** `with_gvisor`、**禁用** UPX）与 Go 工具链版本
- [ ] 已在 vendor 离线环境编出纯 Go arm64 可执行文件，确认 `lipo -archs` 仅 `arm64`、`otool -L` 仅系统动态库、无 `$HOME/` 或 `/Users/` 路径泄漏
- [ ] 已记录未签名 `unsigned_sha256` 与 `codesign --force --sign -` 后的 `signed_sha256`

```sh
# 在独立准备好的 mihomo 上游源码目录执行（提前准备好 vendor/，全程离线）
export MIHOMO_TAG="<exact-tag>"
export MIHOMO_SHA="<40-hex-commit-sha>"
export MIHOMO_SHORT_SHA="${MIHOMO_SHA:0:12}"
export MIHOMO_BUILD_TIME="<commit-utc-iso8601>"
export MIHOMO_BUILD_TAGS="<exact-pinned-tags-without-with_gvisor>"
export GO_VERSION="$(go version | awk '{print $3}')"

# 1) 离线确定性构建（确保不启用 with_gvisor / CGO / UPX）
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build \
  -mod=vendor -trimpath -tags "$MIHOMO_BUILD_TAGS" \
  -ldflags="-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=${MIHOMO_TAG} -X github.com/metacubex/mihomo/constant.BuildTime=${MIHOMO_BUILD_TIME}" \
  -o ./mihomo .

# 2) 验证纯 Go arm64 Mach-O 与路径洁净，并记录 unsigned_sha256
/usr/bin/lipo -archs ./mihomo
/usr/bin/file -b ./mihomo
/usr/bin/otool -L ./mihomo
! /usr/bin/strings ./mihomo | grep -E '(/Users/|/private/var/folders/)'
export UNSIGNED_SHA256="$(/usr/bin/shasum -a 256 ./mihomo | awk '{print $1}')"
echo "UNSIGNED_SHA256=$UNSIGNED_SHA256"

# 3) 执行 ad-hoc 签名并记录 signed_sha256（供 cm-helper 编译期钉死）
/usr/bin/codesign --force --sign - ./mihomo
/usr/bin/codesign --verify --strict ./mihomo
export SIGNED_SHA256="$(/usr/bin/shasum -a 256 ./mihomo | awk '{print $1}')"
echo "SIGNED_SHA256=$SIGNED_SHA256"
```

### 1.2 生成 GPLv3 §6(d) 对应源码包并验证字节级离线可复现

- [ ] 对应源码包 `mihomo-<tag>-<shortsha>-corresponding-source.tar.gz` 内已齐备：`go.mod`、非 vendor `.go` 源码、非空 `vendor/`、`build-mihomo.sh`（含 `CGO_ENABLED=0`、`-mod=vendor`、`-trimpath` 且不含 `with_gvisor`）、`BUILD-INFO.json`、GPLv3 原文 `LICENSE`、`MIHOMO-THIRD-PARTY-NOTICES.txt`
- [ ] 已在全新临时目录离线解压源码包并执行 `./build-mihomo.sh`，确认产出的未签名 `mihomo` 与 `UNSIGNED_SHA256` **逐字节一致**
- [ ] 已整理齐备 `--with-mihomo <mihomo_dir>` 所需的 5 个文件，并将对应源码包留存不可变离线备份 **≥ 3 年**

```sh
# 1) 在独立暂存目录组装 --with-mihomo 目录（示例目录：/private/tmp/mihomo-release-assets）
export MIHOMO_STAGE="/private/tmp/mihomo-release-assets"
export TAR_NAME="mihomo-${MIHOMO_TAG}-${MIHOMO_SHORT_SHA}-corresponding-source.tar.gz"
mkdir -p "$MIHOMO_STAGE"

# 需在源码树根目录预先放好：
#   build-mihomo.sh / BUILD-INFO.json / LICENSE (GPLv3) / MIHOMO-THIRD-PARTY-NOTICES.txt
# 并验证 build-mihomo.sh 含 CGO_ENABLED=0 -mod=vendor -trimpath 且不含 with_gvisor
cat > ./build-mihomo.sh <<EOF
#!/bin/sh
set -eu
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build \\
  -mod=vendor -trimpath -tags "${MIHOMO_BUILD_TAGS}" \\
  -ldflags="-s -w -buildid= -X github.com/metacubex/mihomo/constant.Version=${MIHOMO_TAG} -X github.com/metacubex/mihomo/constant.BuildTime=${MIHOMO_BUILD_TIME}" \\
  -o mihomo .
EOF
chmod 0755 ./build-mihomo.sh

/usr/bin/python3 - <<PY > ./BUILD-INFO.json
import json, os
print(json.dumps({
    "upstream": {
        "repository": "MetaCubeX/mihomo",
        "tag": os.environ["MIHOMO_TAG"],
        "commit_sha": os.environ["MIHOMO_SHA"],
        "commit_utc_iso8601": os.environ["MIHOMO_BUILD_TIME"],
    },
    "build": {
        "go_version": os.environ["GO_VERSION"],
        "cgo_enabled": 0,
        "go_mod": "vendor",
        "trimpath": True,
        "build_tags": [t for t in os.environ["MIHOMO_BUILD_TAGS"].split(",") if t],
    },
    "binary": {
        "arch": "arm64",
        "unsigned_sha256": os.environ["UNSIGNED_SHA256"],
    },
}, indent=2))
PY

# 生成对应源码压缩包（清除本机属主/扩展属性泄漏）
COPYFILE_DISABLE=1 /usr/bin/tar --no-xattrs -czf "${MIHOMO_STAGE}/${TAR_NAME}" \
  --exclude='./.git' --exclude='./mihomo' .

export TAR_SHA256="$(/usr/bin/shasum -a 256 "${MIHOMO_STAGE}/${TAR_NAME}" | awk '{print $1}')"
export TAR_SIZE="$(/usr/bin/stat -f '%z' "${MIHOMO_STAGE}/${TAR_NAME}")"
echo "TAR_NAME=$TAR_NAME TAR_SHA256=$TAR_SHA256 TAR_SIZE=$TAR_SIZE"

# 2) 在洁净临时目录验证字节级离线可复现构建
REPRO_DIR="$(mktemp -d /private/tmp/mihomo-repro.XXXXXX)"
/usr/bin/tar -xzf "${MIHOMO_STAGE}/${TAR_NAME}" -C "$REPRO_DIR"
(cd "$REPRO_DIR" && /bin/sh ./build-mihomo.sh)
REPRO_SHA256="$(/usr/bin/shasum -a 256 "$REPRO_DIR/mihomo" | awk '{print $1}')"
test "$REPRO_SHA256" = "$UNSIGNED_SHA256" && echo "REPRODUCIBLE_BUILD_OK=$REPRO_SHA256"
rm -rf "$REPRO_DIR"

# 3) 齐备 --with-mihomo 目录的 5 个必需文件（不含本机路径）
cp ./mihomo ./LICENSE ./MIHOMO-THIRD-PARTY-NOTICES.txt "$MIHOMO_STAGE/"
cat > "${MIHOMO_STAGE}/MIHOMO-SOURCE.txt" <<EOF
Component: mihomo (GPL-3.0-only)
Upstream: https://github.com/MetaCubeX/mihomo
Tag: ${MIHOMO_TAG}
Commit: ${MIHOMO_SHA}
Corresponding Source Archive: ${TAR_NAME}
Corresponding Source SHA-256: ${TAR_SHA256}
EOF
ls -la "$MIHOMO_STAGE"
```

### 1.3 定稿锁定 `scripts/mihomo-pin.json` 并提交

- [ ] 已将 [scripts/mihomo-pin.json](../scripts/mihomo-pin.json) 的 `status` 从 `pending_offline_pin_verification` 更新为 `"verified"`
- [ ] 已填齐 `upstream.{tag,commit_sha,commit_utc_iso8601}`、`build.{go_version,build_tags}`、`binary.{unsigned_sha256,signed_sha256}` 与 `gplv3_section_6.corresponding_source_tarball.{filename,sha256,size_bytes}`
- [ ] 已通过 `scripts/release.py:_validate_finalized_mihomo_pin` 与 `prepare_mihomo_assets` 校验并提交至 Git

```sh
# 在 clash-monitor 仓库根目录更新 scripts/mihomo-pin.json（继承上面导出的环境变量）
/usr/bin/python3 - <<'PY'
import json, os, pathlib, sys
sys.path.insert(0, 'scripts')
import release

pin_path = pathlib.Path('scripts/mihomo-pin.json')
pin = json.loads(pin_path.read_text(encoding='utf-8'))
pin['status'] = 'verified'
pin['upstream']['tag'] = os.environ['MIHOMO_TAG']
pin['upstream']['commit_sha'] = os.environ['MIHOMO_SHA']
pin['upstream']['commit_utc_iso8601'] = os.environ['MIHOMO_BUILD_TIME']
pin['build']['go_version'] = os.environ['GO_VERSION']
pin['build']['build_tags'] = [t for t in os.environ['MIHOMO_BUILD_TAGS'].split(',') if t]
pin['binary']['unsigned_sha256'] = os.environ['UNSIGNED_SHA256']
pin['binary']['signed_sha256'] = os.environ['SIGNED_SHA256']
tar_pin = pin['gplv3_section_6']['corresponding_source_tarball']
tar_pin['filename'] = os.environ['TAR_NAME']
tar_pin['sha256'] = os.environ['TAR_SHA256']
tar_pin['size_bytes'] = int(os.environ['TAR_SIZE'])

release._validate_finalized_mihomo_pin(pin)
pin_path.write_text(json.dumps(pin, indent=2) + '\n', encoding='utf-8')
print('Updated scripts/mihomo-pin.json successfully')
PY

# 校验脚本对资产目录的完整性检查，然后提交（release.py 要求工作区干净）
/usr/bin/python3 -IB - <<'PY'
import pathlib, os, sys
sys.path.insert(0, 'scripts')
import release
res = release.prepare_mihomo_assets(pathlib.Path('.').resolve(), os.environ['MIHOMO_STAGE'])
print('prepare_mihomo_assets OK:', res['source_tarball'].name, res['source_sha256'])
PY

git add scripts/mihomo-pin.json
git commit -m "chore(mihomo): pin verified arm64 binary and GPLv3 corresponding source"
```

### 1.4 准备 Santa 资产与签名密钥并执行全量发布打包

- [ ] `<santa_dir>` 已包含且 SHA-256 精确匹配：`santa-2026.11.pkg`、`SantaLicense.txt`（`8c6db340475136df3c1201d458fa5755698eace76e510471ecc9d857d6083dac`）、`ThirdPartyLicenses.txt`（`2c15cad129a96ac6aa400cbc4a542c99f045ee07f9ff22d29ebc89d4e3fbc572`）
- [ ] 发布签名私钥 `$HOME/.config/clash-monitor-signing/releases` 权限为 `0600`、非符号链接、归属当前用户
- [ ] `git status --porcelain` 为空，已运行 `scripts/release.py --with-mihomo <mihomo_dir> --with-santa <santa_dir> --sign` 并生成 6 组完整资产
- [ ] 已验证 3 组 `SHA256SUMS*.txt` 均为严格单行且全部通过 `shasum -a 256 -c` 与 `/usr/bin/ssh-keygen -Y verify`
- [ ] 已验证包内含 `Contents/Helpers/mihomo`、`Contents/Resources/Mihomo/{LICENSE,MIHOMO-SOURCE.txt,MIHOMO-THIRD-PARTY-NOTICES.txt}`、`Contents/Resources/Licenses/LICENSE`，零 `.py`/符号链接/setuid/未登记 `.mmdb`/`.dat`、零本机路径泄漏，且通过 `codesign --verify --deep --strict`

```sh
# 1) 校验 Santa 资源目录与签名私钥权限
export SANTA_STAGE="/path/to/santa-2026.11-assets"
ls -la "$HOME/.config/clash-monitor-signing/releases"
/usr/bin/shasum -a 256 "${SANTA_STAGE}/SantaLicense.txt" "${SANTA_STAGE}/ThirdPartyLicenses.txt" "${SANTA_STAGE}/santa-2026.11.pkg"

# 2) 执行 0.7.0 正式签名打包（产出位于 build/releases/<HEAD>/）
git status --porcelain
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" \
  /usr/bin/python3 -IB scripts/release.py \
  --with-mihomo "$MIHOMO_STAGE" \
  --with-santa "$SANTA_STAGE" \
  --sign

# 3) 逐一核验 6 组发布资产的 SHA-256 与 SSH 签名（严格单行清单，Mihomo 源码清单独立）
REL_DIR="build/releases/$(git rev-parse HEAD)"
(
  cd "$REL_DIR"
  /usr/bin/shasum -a 256 -c SHA256SUMS.txt
  /usr/bin/shasum -a 256 -c SHA256SUMS-Full.txt
  /usr/bin/shasum -a 256 -c SHA256SUMS-Mihomo-Source.txt
)
/usr/bin/ssh-keygen -Y verify -f Sources/release_signers -I clash-monitor -n clash-monitor-release -s "${REL_DIR}/SHA256SUMS.txt.sig" < "${REL_DIR}/SHA256SUMS.txt"
/usr/bin/ssh-keygen -Y verify -f Sources/release_signers -I clash-monitor -n clash-monitor-release -s "${REL_DIR}/SHA256SUMS-Full.txt.sig" < "${REL_DIR}/SHA256SUMS-Full.txt"
/usr/bin/ssh-keygen -Y verify -f Sources/release_signers -I clash-monitor -n clash-monitor-release -s "${REL_DIR}/SHA256SUMS-Mihomo-Source.txt.sig" < "${REL_DIR}/SHA256SUMS-Mihomo-Source.txt"

# 4) 核验包内签名、零 Python 与 0.6.2 交接兼容性（含签名与清单校验）
/usr/bin/python3 -IB scripts/verify-062-handoff.py --json \
  --zip "${REL_DIR}/Clash-Monitor-0.7.0-macOS-arm64.zip" \
  --sums "${REL_DIR}/SHA256SUMS.txt" \
  --sig "${REL_DIR}/SHA256SUMS.txt.sig" \
  --signers Sources/release_signers
```

---

## Gate 2：隔离 Mac M-1 Gate 1 / Gate 2 `sudo tcpdump` 抓包与离线 `geo-check` / `zip-budget`

### 2.1 `sudo tcpdump` 三流实机抓包（[M-1 架构裁决书](M-1-ARCHITECTURE-DECISIONS.md) §1.2–§1.5）

- [ ] 已在**独立测试 Mac** 上运行前后环境不变式快照（`env_drift == false`）
- [ ] 已完成 **T0 阳性对照**（直连 UDP/53、`mDNSResponder` canary、`trustd` OCSP、ICMP 4 类向量均捕获 `>= 1` 条线速报文）
- [ ] 已完成 **T1**（网关 UP/DOWN 下内置与外部模式直接 TCP/UDP 逃逸均为 **0**，子进程 100% 继承 GID）
- [ ] 已完成 **T6a–T6d**（纯 IP 节点零 DNS 包、显式 DoH 仅查节点自身域名、黑洞引导解析 `192.0.2.53` fail-closed 零回退 `/etc/resolv.conf`、零 Geo/provider 后台下载）
- [ ] 已在内置与外部两种模式下分别完成受保护 Chrome（**T5a**）、Claude Desktop（**T5b**）与 Claude Code CLI（**T5c**）各 `>= 3` 轮「冷启动 + 活跃会话 + 60s 静默」抓包分析
- [ ] 已完成 **T7**（宿主机无关进程 0 断联、系统路由/代理/DNS 0 变化、临时 PF 锚点 100% 清理）
- [ ] 已生成脱敏报告 `docs/benchmarks/m1-dns-isolation-0.7.0.json` 并立即删除 `0700` 临时 `.pcapng`/`.ndjson` 原始抓包
- [ ] **Gate 2 默认晋升判定**：☐ 通过（内置模式三款应用 `en*` 业务域名 `mDNSResponder` 查询严格为 0 且 `trustd` OCSP/CRL 边界受控） / ☐ 未通过（**内置模式继续保持实验性 opt-in**，UI 如实披露按应用边界，0.7.0 维持外部 TUN 默认）

```sh
# === 步骤 0：打印非特权抓包计划并采集前置只读网络不变式（无需 sudo） ===
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py dns-plan \
  --interface en0 --utun utun4 --output-dir /tmp/m1-dns-capture

mkdir -p /tmp/m1-dns-capture
mkdir -p -m 0700 /private/tmp/cm-m1-run
{
  route -n get default
  route -n get 1.1.1.1
  route -n get 192.0.2.1
  scutil --nwi
  scutil --dns
  scutil --proxy
  ifconfig -a
  /sbin/pfctl -s info 2>/dev/null || true
} > /tmp/m1-dns-capture/env-before.txt

# === 步骤 1：内置 Mihomo（Mode A: app-scope, 127.0.0.1:17893）实机抓包 ===
# 终端 1（特权）：文本线速抓取 + 权威 Apple PKTAP Pcap-ng（T0-T7 正式取证）
sudo /usr/sbin/tcpdump -i pktap,all -k INP -nn -l '(port 53 or port 853 or icmp or icmp6)' \
  | tee /tmp/m1-dns-capture/app-scope.tcpdump.txt

# （另开终端或正式取证单跑）深度 Pcap-ng（含 pid/epid/if 元数据）
sudo /usr/sbin/tcpdump -i pktap,all --apple-pcapng -k INPSDF -U -n -s 0 \
  -w /private/tmp/cm-m1-run/capture-app-scope.pcapng \
  '(port 53 or port 853 or port 5353 or port 80 or port 443 or icmp or icmp6 or udp)'

# 终端 2（非特权）：mDNSResponder / trustd 统一日志佐证
/usr/bin/log stream --info --style compact \
  --predicate 'process == "mDNSResponder" OR process == "trustd" OR subsystem == "com.apple.mDNSResponder"' \
  | tee /tmp/m1-dns-capture/app-scope.mdns.log

# === 步骤 2：外部 Clash Verge Rev TUN（Mode B: external-tun, 127.0.0.1:7893）对比抓包 ===
# 终端 1a（全接口）与 1b（物理网卡绕过检查）
sudo /usr/sbin/tcpdump -i pktap,all -k INP -nn -l '(port 53 or port 853 or icmp or icmp6)' \
  | tee /tmp/m1-dns-capture/external-tun.tcpdump.txt
sudo /usr/sbin/tcpdump -i pktap,en0 -k INP -nn -l '(port 53 or port 853 or icmp or icmp6)' \
  | tee /tmp/m1-dns-capture/external-tun-physical.tcpdump.txt

# 终端 2（非特权）：mDNSResponder / trustd 统一日志佐证
/usr/bin/log stream --info --style compact \
  --predicate 'process == "mDNSResponder" OR process == "trustd" OR subsystem == "com.apple.mDNSResponder"' \
  | tee /tmp/m1-dns-capture/external-tun.mdns.log

# === 步骤 3：离线分析、PKTAP 委托切片与环境不变式复核（无需 sudo） ===
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py analyze-capture \
  --file /tmp/m1-dns-capture/app-scope.tcpdump.txt --mode app-scope --fail-on-findings
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py analyze-capture \
  --file /tmp/m1-dns-capture/external-tun.tcpdump.txt --mode external-tun --fail-on-findings
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py analyze-capture \
  --file /tmp/m1-dns-capture/external-tun-physical.tcpdump.txt --mode external-tun --fail-on-findings

# 离线检查 PKTAP Pcap-ng 中 mDNSResponder / trustd 在物理网卡 en* 上的出站报文
/usr/sbin/tcpdump -r /private/tmp/cm-m1-run/capture-app-scope.pcapng -k A -nn -tt \
  -Q '(proc=mDNSResponder or proc=trustd) and if=en and dir=out' \
  > /private/tmp/cm-m1-run/delegated-en-out.txt

# 复核后置环境不变式，确认 env_drift == false
{
  route -n get default
  route -n get 1.1.1.1
  route -n get 192.0.2.1
  scutil --nwi
  scutil --dns
  scutil --proxy
  ifconfig -a
  /sbin/pfctl -s info 2>/dev/null || true
} > /tmp/m1-dns-capture/env-after.txt
diff -u /tmp/m1-dns-capture/env-before.txt /tmp/m1-dns-capture/env-after.txt

# 汇总生成脱敏报告 docs/benchmarks/m1-dns-isolation-0.7.0.json 后立即清理原始抓包
rm -rf /private/tmp/cm-m1-run
```

### 2.2 离线 Geo 裁剪（`geo-check`）与 0.6.2 轻量 ZIP 体积预算（`zip-budget`）

- [ ] **V0（首选零 Geo 文件）** 离线启动 `/configs` 返回 `200` 且回环 403 陷阱捕获 **0** 次后台 Geo/provider 下载请求
- [ ] 已运行 `--geodata-mode` 对照（如 V0 报错才评估 V1 空 MMDB 桩或 V2 补丁 + V3 GEOIP 负对照，并同步更新 `scripts/mihomo-pin.json`）
- [ ] `zip-budget` 核验含固定 `mihomo` 后的轻量 ZIP 满足：**≤ 64 MiB**（目标 **≤ 32 MiB**）、解压后 **≤ 160 MiB**、总条目数 **≤ 1024**

```sh
# 1) V0（首选）：零 Geo 文件隔离离线启动，经回环 403 陷阱确认 0 后台下载且 /configs 返回 200
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py geo-check \
  --mihomo "${MIHOMO_STAGE}/mihomo" --timeout 10.0 --settle-ms 300

# 2) 对照开启 geodata-mode（排查隐式 Geo 资产依赖）
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py geo-check \
  --mihomo "${MIHOMO_STAGE}/mihomo" --geodata-mode --timeout 10.0 --settle-ms 300

# 3) 核算合入 arm64 Mihomo 后的 0.7.0 轻量 ZIP 体积与条目数预算
/usr/bin/python3 -IB scripts/m1_verify_dns_and_geo.py zip-budget \
  --mihomo "${MIHOMO_STAGE}/mihomo" \
  --lite-zip "${REL_DIR}/Clash-Monitor-0.7.0-macOS-arm64.zip"
```

---

## Gate 3：隔离 Mac PF / Santa 安装、`verify-santa.py`、回滚演练与 72 小时浸泡测试（M5 准入）

### 3.1 独立测试机零开发工具安装、PF 隔离审计与 `verify-santa.py`

- [ ] **无开发工具干净 Mac 安装实测**：在未安装 Xcode Command Line Tools（`xcode-select`）、`/usr/bin/ruby` 或三方 Python 环境的独立 Mac 上安装 `0.7.0` 完整版（`-Full.zip`）与轻量版，确认：
  - `~/Applications/` 三个 `.app` 均正常启动且显示名统一为 **Claude Monitor**；
  - 「设置向导」不再检查或提示安装 `xcode-select` / Python / Ruby；
  - 完整版随附 `santa-2026.11.pkg` 完成安装、系统扩展（Endpoint Security）与完全磁盘访问授权后，点击「接入并启用保护」14 条签名规则与 PF 生效；
  - 外部 TUN 默认模式 5 项 VPN 必检全部通过；
  - 实验性内置 Mihomo opt-in 首次离线导入 YAML / `vless://` / `trojan://` 正常（且输入 `http(s)://` 远程订阅 URL 时正确拒绝并返回 `E_SUBSCRIPTION_UNSUPPORTED_IN_0_7`）。
- [ ] **独立组 PF 隔离审计通过**：运行 `audit-network-scope.py` 返回 `"production_rules_unchanged": true` 与 `"production_pf_still_enabled": true`，非测试锚点零受影响。
- [ ] **普通桌面用户 `verify-santa.py` 全通过**：新副本、改名副本、原子替换副本（Claude Desktop / 原生 CLI / Electron Helper / 内置 CLI）均在 `/var/db/santa/santa.log` 确认 `action=EXEC|decision=DENY|reason=SIGNINGID|teamid=Q6L2SF6YDW` 拒绝记录，且普通用户回环 TCP 对照成功。
- [ ] **缓存目录核验（若已接入 Desktop 内置 CLI 缓存）**：`claude-cache.py verify` 通过且桌面文件夹权限无退化。

```sh
# 1) 独立测试组 PF 规则与 ICMP 边界核验（在独立测试机以管理员执行，不触碰生产锚点）
sudo /usr/bin/python3 -IB scripts/audit-network-scope.py audit --uid "$(id -u)"

# 2) 以普通桌面用户身份（严禁 sudo）验证 Santa 对新副本、改名副本与替换签名二进制的 EXEC 拒绝记录
/usr/bin/python3 -IB scripts/verify-santa.py

# 3) 若测试机已接入 Claude Desktop 内置 CLI 缓存，核验专有目录副本权限与摘要一致性
sudo /usr/bin/python3 -IB scripts/claude-cache.py verify --uid "$(id -u)"
```

### 3.2 0.6.2 更新器回放、交接回归与回滚演练

- [ ] **预发布隔离**：所有正式发布前 RC 版本在 GitHub Release 必须标记 `prerelease: true`，确保 0.6.2 的 `/releases/latest` 轮询不会误拉未定稿 RC。
- [ ] **0.6.2 原版更新器离线回放通过**：`verify-062-handoff.py` 复现 0.6.2 `delivery.py` / `handoff.py` 对 0.7.0 轻量 ZIP + 单行 `SHA256SUMS.txt` + `.sig` 的校验与解包，确认精准停在 `handoff.py:133` 手动升级提示，不损坏现有会话与 `~/Applications/`，不循环重试。
- [ ] **外部 TUN 老用户升级验证**：从 0.6.2 外部 TUN 环境（含已登记 `fallback-v1.sha256`）手动升级到 0.7.0，确认不自动切到内置 Mihomo、不启动多余 Mihomo 进程、`fallback-v1.sha256` 安全单向迁移至 `fallback-v2.sha256`、断掉外部 TUN 时立即阻断。
- [ ] **升级回滚与断网恢复演练（独立测试机）**：
  - [ ] 验证「设置向导 / 软件更新 → Desktop 安全更新」或 `backups/` 保留机制可在新版本异常时回滚至上一已验签版本且保留用户数据；
  - [ ] 验证「停止网关并断网」后受保护 CLI 立即失败（exit 125），重新打开网关并授权后在 5 项必检通过瞬间恢复；
  - [ ] 验证完整卸载/回滚路径（恢复 `claude-cache.py restore`、清理本应用 PF 锚点 `com.apple/clashforclaude-<uid>` 且不影响宿主机其余 PF 规则）。

```sh
# 1) 0.7.0 零 Python 交接与回滚自动化回归（在本机/测试机均可执行）
/usr/bin/python3 -IB scripts/verify-062-handoff.py --json
/usr/bin/python3 -B -m unittest tests/test_m4_bundle_and_070.py -v
/usr/bin/python3 -IB tests/run_setup_flow.py
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --release --offline --locked \
  --manifest-path gateway-rs/Cargo.toml --test m4_updates_and_handoff
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --release --offline --locked \
  --manifest-path helper-rs/Cargo.toml --test helper_security_and_ffi

# 2) 独立测试机升级回滚后清理与卸载演练命令（仅在独立测试机执行）
#    先退出 Claude Desktop / CLI 并在菜单栏点击「停止网关并断网」，再执行：
sudo /usr/bin/python3 -IB scripts/claude-cache.py restore --uid "$(id -u)"
sudo /sbin/pfctl -a "com.apple/clashforclaude-$(id -u)" -F rules
```

> 注：`tests/run_handoff.py` 与 `tests/run_native_handoff.py` 属于 0.6.2 旧版 Python（`relay.py` / `guard.py`）交接对照脚本，仅用于 0.6.2 基线参考，不直接运行在 0.7.0 零 Python `build/` 产物上。

### 3.3 原生基准对比与 72 小时休眠 / DarkWake / 网络切换浸泡测试

- [ ] **原生状态探针基准对比通过**：`scripts/benchmark-status.py --samples 7` 确认原生 `CMStatus.dylib` 与 CLI 对照结果 100% 一致且延迟显著降低（中位 `< 100 µs`）。
- [ ] **72 小时浸泡实测通过**：
  - [ ] 覆盖睡眠 `>= 2.5s` / DarkWake 后唤醒瞬间过期租约立刻失效（依赖 `CLOCK_MONOTONIC` 校验，**0 漏放行**）；
  - [ ] 覆盖 Wi-Fi / VPN 切换、PF 异常、助手重启、更新失败与手工断网恢复场景；
  - [ ] `cfc-gateway`、`cm-helper`、`cfc-checks`、`ClashForClaude` 与内置 `mihomo` 无持续 RSS 泄漏、无 FD 泄漏、无孤儿进程；
  - [ ] 128 并发撤销后用户态新增写入严格为 `0`；`audit_pause` 恢复后流校验 SHA-256 100% 一致。
- [ ] **最终发布打标放行（M5）**：
  - [ ] 上述 Gate 0、Gate 1、Gate 2、Gate 3 全部勾选通过；
  - [ ] GitHub Release `v0.7.0` 已上传 6 组资产（Lite ZIP + `SHA256SUMS.txt(.sig)`、Full ZIP + `SHA256SUMS-Full.txt(.sig)`、Mihomo 对应源码归档 + `SHA256SUMS-Mihomo-Source.txt(.sig)`）并完成异机下载复验 `ssh-keygen -Y verify` 与 `shasum -a 256 -c`；
  - [ ] 确认无遗留工作后解除 `prerelease: true`，正式发布 `v0.7.0`。

```sh
# 1) 隔离测试机活跃保护态运行状态与探针基准
/usr/bin/python3 -IB scripts/benchmark-status.py --samples 7

# 2) 72 小时持续浸泡采样（覆盖休眠/DarkWake、Wi-Fi/VPN 切换、PF 异常/助手重启/更新失败与手工断网恢复）
while true; do
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  ps -Ao pid,ppid,user,group,rss,vsz,etime,command \
    | grep -E 'ClashForClaude|cfc-gateway|cfc-checks|cm-helper|mihomo' | grep -v grep
  lsof -nP -c cfc-gateway -c cm-helper -c mihomo 2>/dev/null | wc -l
  sleep 300
done | tee -a /tmp/cm-0.7-soak-72h.log

# 3) 72 小时浸泡结束后检索异常增长、FD 趋势与孤儿进程（PPID=1 的残留子进程）
awk '/^202[0-9]-/{ts=$1; next} /cfc-gateway|cm-helper|mihomo/{print ts, $1, $2, $6, $7, $9}' /tmp/cm-0.7-soak-72h.log | head -n 40
awk '/^202[0-9]-/{ts=$1; next} /cfc-gateway|cm-helper|mihomo/{print ts, $1, $2, $6, $7, $9}' /tmp/cm-0.7-soak-72h.log | tail -n 40
```
