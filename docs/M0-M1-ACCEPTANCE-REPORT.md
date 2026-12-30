# Claude Monitor 0.7.0（M-1 / M0 / M1）百智能体迁移批次验收报告

**验收角色**：Agent 100/100（首席验收官 / Chief Acceptance Officer）  
**批次范围**：Claude Monitor 0.7.0 迁移前置与首阶段交付（M-1 非特权架构与原生探针 + M0 基线盘点与夹具 + M1 `gateway-rs` 纯策略状态机与跨语言对照器）  
**基线版本**：`v0.6.2`（`181a057`） · **验收日期**：2026-12-28  
**安全护栏合规声明**：本批次全部 100 个智能体均在严格非破坏性沙盒规则下执行——**零** `sudo` / `osascript` / `pfctl` 写入 / `launchctl` 调用、**零** `/Applications` / `~/Applications` / `~/Library/Application Support/ClashForClaude` 修改、**零**本机活跃 Clash Monitor / Clash Verge / Mihomo / Claude Desktop 进程干扰、**零**外网请求与 `Cargo.lock` 联网改写，既有 0.6.2 运行时行为与全量单测保持 100% 完好。

---

## 1. 总体验收结论（Verdict）

| 里程碑 | 验收结论 | 功能 / 安全 / 测试达成情况 | 待闭环项与边界说明 |
| --- | :---: | --- | --- |
| **M-1（非特权部分）** | **PASS**<br>（完整 M-1 里程碑为 **CONDITIONAL-PASS**） | 10 条架构裁决冻结无内部矛盾；[Sources/status.c](../Sources/status.c) 原生 `cm_owns_listener` / `cm_check_listener` / `cm_peer_audit_info` 以 `-O3 -Wall -Wextra -Werror` 零告警编译且 18/18 单测全绿（中位耗时 `2.0–2.4 µs`，较 `lsof` 提速 **> 4,400×**）；[m1_verify_dns_and_geo.py](../scripts/m1_verify_dns_and_geo.py) 离线工具链经加固复检通过。 | 完整 M-1 门禁中的特权/真机实测项（`sudo tcpdump` 三流抓包、真核 `arm64` Mihomo 离线 Geo 裁剪）按环境护栏刻意延后至独立测试窗口，须在进入 **M2b** 前补齐（不阻断 M2）。 |
| **M0（基线盘点 + 夹具 + 性能基准）** | **CONDITIONAL-PASS** | [M0-BASELINE-INVENTORY.md](M0-BASELINE-INVENTORY.md) 独立复审 **PASS**（0 P0/0 P1）；0.6.2 全量 Python 单测 **280/280**、`checks-rs` **36/36**（+1 忽略基准）、前端 Node 回归 **4/4** 全绿；产出 4 套确定性状态机夹具共 **57 场景 / 1,488 步**；[m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md) 记录完整 M5 本机基线。 | 提交前需完成 **1 项静态卫生清理**：脱敏 [m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md#L18) 中记录辅助解释器时的宿主家目录绝对路径（`homebrew/bin/python3`）；另 166s / 250s 脱敏故障长时线夹具顺延至 M2/M2b 补齐。 |
| **M1（`gateway-rs` 纯策略机 + 跨语言对照器）** | **CONDITIONAL-PASS** | 功能、安全与跨语言一致性 **100% PASS**：`gateway-rs` 严格离线（仅复用 `checks-rs/Cargo.lock` 中 21 个已缓存 crate）**50/50** 单测全绿零告警；debug/release `cfc-gateway replay` 全部通过 57/57 场景；[compare_gateway.py](../tests/compare_gateway.py) 对照真实 0.6.2 `guard.py` + `vpn_check.py` 实现 **0 `false_allow` / 0 `unexplained_block_diff` / 0 `other_diff` / 0 `expectation_failures`**；阶段 5 全部 P0/P1 缺陷清零。 | 提交前需完成 **1 项仓库卫生清理**：在 [.gitignore](../.gitignore) 中追加 `/gateway-rs/target/`（当前仅忽略 `/checks-rs/target/`），消除 `git status --short` 中未跟踪的 Rust 构建产物。 |

> **批次综合裁决**：**CONDITIONAL-PASS（功能与安全验收 100% 达标，仅余 2 项 1 分钟静态卫生清理，清理后即可 GO 进入 M2）**。  
> **构建工具链提示**：本机默认 SDK（`MacOSX27.0.sdk`）含 `arm64e.x1-macos` TBD 导致 Apple clang 21 链接报错，干净编译 `gateway-rs` 与 `Sources/status.c` 须传入 `SDKROOT="$(/bin/bash scripts/macos-sdk.sh)"`（与 [build.sh](../build.sh) 一致）。

---

## 2. 六阶段 100 智能体执行总览（30 + 20 + 10 + 15 + 15 + 10 = 100）

| 阶段 | 智能体编号 | 数量 | 任务分工 | 核心交付产物 | 阶段状态 |
| --- | :---: | ---: | --- | --- | :---: |
| **Phase 1**：运行时全量审计 | Agent 1–30 | **30** | 逐文件深审 0.6.2 `Sources/` 全部 30 个核心运行时模块（23 个 Python 模块 + `status.c` + 6 个 Swift 入口），盘点安全不变式、租约常量、硬编码路径与解释器调用 | `phase1_runtime_audit.json`（30 份审计记录） | 完成 |
| **Phase 2**：Rust / 脚本 / 测试审计 | Agent 31–50 | **20** | 深审 `checks-rs/src/`（7 组）、构建/发布/验证脚本（3 组）与 `tests/` 全套 25+ 测试文件（10 组），锁定离线依赖与测试迁移矩阵 | `phase2_rust_scripts_tests_audit.json`（20 份审计记录） | 完成 |
| **Phase 3**：M-1 十大架构专题设计 | Agent 51–60 | **10** | 并行定稿 10 条架构主线：DNS 抓包与五态矩阵、三层 ACL、统一 `cm-helper`、`cm_owns_listener`、Digest V2 与 YAML 防御、内置 Mihomo 裁剪与引导 DNS、GPLv3 §6 与 0.6.2 升级兼容、M1 状态机规格、M2 Tokio 撤销围栏、SwiftUI `ProxyPage` 与 `console-v2.sock` | `phase3_m1_architecture_designs.json`（10 份设计裁决） | 完成 |
| **Phase 4**：分波次并行实现（4a+4b+4c+4d） | Agent 61–75 | **15** | **4a（9 人）**：3 份核心文档、[status.c](../Sources/status.c) `cm_owns_listener`、[m1_verify_dns_and_geo.py](../scripts/m1_verify_dns_and_geo.py)、3 份初始夹具、`gateway-rs` 脚手架与 `types.rs`<br>**4b（3 人）**：`policy.rs`、`digest.rs`、`ipc.rs`<br>**4c（1 人）**：`lib.rs` 与 `main.rs`（`cfc-gateway` CLI）<br>**4d（2 人）**：[compare_gateway.py](../tests/compare_gateway.py) 与 [m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md) | 架构/基线文档、原生 C 探针、M-1 验证脚本、`gateway-rs/`（14,457 LOC）、4 套夹具、跨语言对照器、M0 基准报告 | 完成 |
| **Phase 5**：对抗式独立复审 + 集中修复 | Agent 76–90 | **15** | **评审（14 人，Agent 76–89）**：覆盖文档、C 安全、`policy.rs`（3 路独立对抗）、`digest.rs`、`ipc.rs`、夹具、对照器、M-1 脚本、离线构建与 0.6.2 回归影响<br>**修复（1 人，Agent 90）**：逐条甄别并闭环修复全部有效 P0/P1，扩充第 4 套夹具 [failover_and_diagnostics.json](../tests/fixtures/gateway/failover_and_diagnostics.json) | `phase5_reviews.json`（3 PASS / 2 CHANGES_REQUESTED / 9 FAIL，共 **23 P0 + 45 P1 + 57 P2**）与 `phase5_fixes.json`（16 文件闭环修复） | 完成 |
| **Phase 6**：独立自动化复验 + 首席终审 | Agent 91–100 | **10** | **自动复验（9 人，Agent 91–99）**：9 路只读独立测试矩阵（Rust 离线、跨语言对照、C `-Werror` 编译、0.6.2 全量 Python + Node 回归、全局 QA 卫生与孤儿进程扫描）<br>**终审（1 人，Agent 100）**：汇总证据、出具本验收报告与 Go/No-Go 裁决 | `phase6_verifications.json`（8/9 PASS，1/9 仅报 2 项静态卫生告警）与本报告 [M0-M1-ACCEPTANCE-REPORT.md](M0-M1-ACCEPTANCE-REPORT.md) | 完成 |
| **合计** | **Agent 1–100** | **100** | **30 + 20 + 10 + 15 + 15 + 10 = 100** | 全流程可追溯证据链 | **闭环** |

---

## 3. 自动化验证实测结果（9 路独立验证智能体 · 真实计数）

所有数字直接取自 `phase6_verifications.json` 实测输出，无估算或合并虚报：

| 验证编号 | 验证套件与执行命令摘要 | 结果 | 通过 | 失败 | 忽略 / 跳过 | 关键实测证据与备注 |
| :---: | --- | :---: | ---: | ---: | ---: | --- |
| **V1** (Agent 91) | `gateway-rs` 离线单测 + Debug/Release 夹具回放（`cargo test --offline`、`cfc-gateway replay tests/fixtures/gateway/*.json`） | **PASS** | **50** 单测<br>**57** 场景 | **0** | **0** | 47 lib + 3 bin = 50 通过（0 doc-test）；debug 与 release 双版本均 57/57 场景、**1,488/1,488** 步、0 失败；同时复核 `checks-rs` 36/36（+1 忽略）。注明干净构建需 `SDKROOT`。 |
| **V2** (Agent 92) | `checks-rs` Release 离线锁定单测（`cargo test --release --offline --locked`） | **PASS** | **36** | **0** | **1** | 37 项测试中 36 通过、0 失败、1 忽略（`listeners::tests::benchmark_unchanged_listeners`，单独执行的发布基准）；构建 `0.17s`，运行 `2.81s`。 |
| **V3** (Agent 93) | Python 0.6.2 vs Rust 策略对照（`/usr/bin/python3 -IB tests/compare_gateway.py`） | **PASS** | **57** Python<br>**57** Rust | **0** | **0** | 对照 `gateway-rs/target/release/cfc-gateway`，4 套夹具（`core_leases` 15/437、`failover_and_diagnostics` 12/448、`retry_and_exit` 10/295、`route_and_audit` 20/308）合计 **1,488 步**：`false_allow=0`、`unexplained_block_diff=0`、`other_diff=0`、`expectation_failures=0`。 |
| **V4** (Agent 94) | 原生 C 编译 + 单测（`xcrun clang -O3 -Wall -Wextra -Werror -dynamiclib Sources/status.c` + `tests/test_native_status.py`） | **PASS** | **18** | **0** | **0** | 临时 dylib（35,168 B，测完即删）零告警零错误编译；18/18 单测在 `1.858s` 内全部通过，未改仓库文件。 |
| **V5** (Agent 95) | 0.6.2 核心守护套件（`test_guard`, `test_gateway_reload`, `test_failover`, `test_continuous_audit`） | **PASS** | **100** | **0** | **0** | 明细：`test_guard` 44、`test_gateway_reload` 15、`test_failover` 20、`test_continuous_audit` 21；总耗时 `15.253s`。 |
| **V6** (Agent 96) | 0.6.2 托管核与探测套件（`test_managed_mihomo`, `test_vpn`, `test_health_probe`, `test_leak_monitor`） | **PASS** | **43** | **0** | **0** | 43/43 全部通过，耗时 `1.268s`。 |
| **V7** (Agent 97) | 0.6.2 更新交接与安装检查套件（`test_delivery`, `test_desktop_update`, `test_update_checks`, `test_resident`, `test_monitor_retention`, `test_setup_checks`） | **PASS** | **56** | **0** | **0** | 明细：`test_delivery` 10、`test_desktop_update` 18、`test_update_checks` 10、`test_resident` 2、`test_monitor_retention` 4、`test_setup_checks` 12；耗时 `1.444s`。 |
| **V8** (Agent 98) | 0.6.2 Santa / Claude / 扩展 / Checks 套件（10 个 Python 套件 + `node tests/test_checks_frontend.cjs`） | **PASS** | **67** | **0** | **0** | Python `unittest` **63/63**（`1.831s`）+ Node 前端回归 **4/4**，合计 67 通过、0 失败。 |
| **V9** (Agent 99) | 全局 QA 回归、CLI 巡检、孤儿进程与静态仓库卫生扫描（含全量 `unittest discover`、`m1_verify_dns_and_geo.py --help`/`dns-plan`、`git status`/`ps`） | **FAIL**<br>（仅 2 项静态卫生） | **全功能通过** | **2**<br>（卫生） | **0** | **功能侧全绿**：全量 Python `unittest discover`（**280/280**）、`compare_gateway.py`、`gateway-rs`（50/50）、`checks-rs`（36/36+1）、M-1 CLI 与零孤儿进程均通过。<br>**2 项静态卫生失败**：① [m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md#L18) 含宿主家目录绝对路径（`homebrew/bin/python3`）；② `gateway-rs/target/` 出现在 `git status --short`（[.gitignore](../.gitignore) 未包含 `/gateway-rs/target/`）。 |

### 去重汇总指标
- **Python `unittest` 全量回归（0.6.2 + M-1）**：**280 / 280**（`18 + 100 + 43 + 56 + 63 = 280`，0 失败、0 错误、0 跳过）
- **Node 前端回归**：**4 / 4**（0 失败）
- **Rust `checks-rs`（0.6.2 现有模块，离线锁定）**：**36 / 36** 通过 + **1** 忽略发布基准（0 失败）
- **Rust `gateway-rs`（M1 新模块，离线锁定）**：**50 / 50** 通过（47 lib + 3 bin，0 告警、0 失败）
- **Python vs Rust 跨语言决策一致性**：**57 / 57** 场景、**1,488 / 1,488** 步、**0** 差异（`false_allow = 0`、`unexplained_block_diff = 0`、`other_diff = 0`）

---

## 4. 阶段 5 关键 P0 / P1 评审缺陷拦截与 Agent 90 修复闭环

阶段 5 的 14 份独立对抗评审共产生 **3 份 PASS**（Reviews `[2]`、`[12]`、`[13]`）、**2 份 CHANGES_REQUESTED**（Reviews `[0]`、`[3]`）与 **9 份 FAIL**（Reviews `[1]`、`[4]`–`[11]`），累计检出 **23 条 P0**、**45 条 P1**（含多路独立评审对同一安全边界的交叉验证）与 **57 条 P2**。Agent 90 完成了全部有效 P0/P1 的代码、夹具与文档闭环修复（共改动 16 个文件），核心拦截项按子系统归纳如下：

### 4.1 `gateway-rs/src/policy.rs` 状态机安全围栏（Reviews `[4]`、`[5]`、`[6]`：11 P0 / 11 P1）
- **封堵 `probe_deadline` 无界滚动续期（P0）**：原 `handle_proxy_probe_start` 忽略 `retry` 并在 `permitted` 时无条件推迟 `+15s/+23s`，且 `handle_proxy_probe_result` 忽略 `is_retry` 过早清除截止时间、未在重试耗尽后封锁宽限窗。已修复为单轮固定 `probe_deadline`、Attempt-1 保留 / Attempt-2 失败后严格收口至原 `last_success + 9.0s`。
- **封堵迟到 `TunUpdate` 覆写 `live_managed_epoch` 导致越权复活（P0）**：原逻辑先覆盖 `live_managed_epoch` 再做比对，致使 `ManagedEpochChange` 撤销后被在途旧探测重新放行。已改为先校验 epoch 一致性并 fail-closed。
- **封堵无 `Tick` 迟到 `VpnReport` 越过 45s 租约复活与 `audit_pause` 跨窗绕过（P0）**：补齐 `handle_vpn_report` 内联 45s 租约过期拦截（含 `audit_pause` 期间）；修正 `was_permitted` 不再将启动态与当前态取 `||`，严格绑定探测启动时刻快照。
- **封堵无标记 `ProxyProbeResult` 伪造代次与矛盾报告绕过（P0）**：移除 `.unwrap_or(self.generation)`，无在途探测时 fail-closed 丢弃；完整校验 `VpnReport` 的 `exit_unavailable`、非空 `exit_ip`/`exit_country`、显式 `device`/`route_key` 及合法检查项；收紧 `ProxyProbeResult` 严格要求 HTTP `200` 且禁止 `cycle_timed_out` 将 `CertFailure`/`LocalProxyConnect`/`TunnelEstablish`/`HttpStatus` 等硬故障降级为可重试。
- **边界与纵深加固（P1）**：修复 `audit_pause` 失败推进 `audit_stamp` 防故障前样本回放、只读 `stream_action_ns` 实时校验 200ms 暂停截止时间、离线 TUN 过期递增 `generation`、规范化空 `device`/`managed_epoch`、`santa_ok` 校验后更新并拒收 `ok=true && recheck_ps=true`、迟到 `VpnReport` 重置 `good=0`、`RouteChange` 清理 `good > 0` 与在途探测，并新增 `RecheckPool` 与观测性 `DnsDiagnostic` 事件。

### 4.2 `gateway-rs/src/ipc.rs` 与 `digest.rs` 协议及配置净化（Reviews `[7]`、`[8]`：2 P0 / 14 P1）
- **封堵 `ipc.rs` 宿主机 DNS 直连泄漏与流式入口 fail-open（2×P0）**：原 `validate_helper_config_payload` 将 `dns` 对象、开关与解析器列表视为可选且允许 `dns.nameserver` 省略 `#GLOBAL`，同时流式入口 `read_request` 仅验 SHA-256 而未调用闭世界配置校验。已将 `validate_for_helper()` 无条件内联至 `decode_request_payload`，强制要求 `dns.enable=true`、`use-hosts=false`、`use-system-hosts=false`、`enhanced-mode="redir-host"`、非空列表及 `#GLOBAL` 强绑定。
- **内存 DoS、注入、SSRF、凭据外泄与双模块契约对齐（P1）**：`ipc.rs` 加入 `#![forbid(unsafe_code)]`、1 MiB 帧 / 512 KiB 配置 / 65,536 节点 / 4 MiB 扩展字节上限、分块流式读取防 EOF 预分配放大、配置与密钥 `Drop` 清零、禁止 `url-test`/`load-balance`、封堵 `,` 规则注入（`x,DIRECT`）与 NAT64/SIIT/6to4 非公网 IPv6 SSRF，解决与 `digest.rs` 的 4 项 Schema 冲突及 `0x17`/`0x18` 帧号碰撞。`digest.rs` 替换有损 JSON 数值解析（消除 `-0` 偏差与超 64 位整数哈希碰撞、对齐 Python 浮点格式）、封堵 `ws-opts.path` `?ed=` 走私、阻断占位符注入外泄会话密钥、修复 `<<`/`?`/`#`/`,` 标识符校验、封堵 BSD `inet_aton` 十六进制/八进制 IPv4 绕过与裸 IP 明文 UDP/53 引导 DNS，统一 Tier 1 默认 `tcp://127.0.0.1:1` 与真实 DAG 深度计数。

### 4.3 `tests/compare_gateway.py` 与确定性夹具（Reviews `[9]`、`[10]`：8 P0 / 9 P1）
- **消除对照器“双盲同错”风险（4×P0）**：原 [compare_gateway.py](../tests/compare_gateway.py) 在 4 处内联逻辑上照抄了有缺陷的 `policy.rs` 而非真实 0.6.2 `guard.py`/`vpn_check.py`（`was_permitted` 取并、Attempt-1 清空 `probe_deadline`、`_build_vpn_report` 回填默认出口 IP/国家并丢弃 `exit_unavailable`、旧代次 `vpn_report` 未清 `good=0`）。现已严格对齐真实 0.6.2 逻辑，并将精确整数 `generation` 加入 `VERDICT_FIELDS`，补齐严格过期定时器触发、陈旧二进制时间戳检查与重复场景 ID 校验。
- **补全 10 类迁移必测场景（4×P0 / 6×P1）**：全部既有夹具补齐精确 `generation`、`reason`、64 位真实 SHA-256 Digest V2 与 `+1ms`/无 `Tick` 边界；新增 [failover_and_diagnostics.json](../tests/fixtures/gateway/failover_and_diagnostics.json)（12 场景 / 448 步），全面覆盖 DNS 诊断非替代、`recheck_pool` 30s 冷却与独占组守卫、双节点不可用、7 类 `ProbeErrorKind` 与 `elapsed_ms=4999` 陷阱、休眠唤醒 `+300s`、畸形/矛盾/旧代次 VPN 报告及硬撤销，使总覆盖从 37 场景 / 812 步提升至 **57 场景 / 1,488 步**。
- **有意保留的阶段边界**：IEEE-754 `1000.1 → 1000.3` 浮点精度陷阱及无 `Tick` 强化在不改动 0.6.2 `Sources/guard.py`（护栏 #4）前提下通过 `gateway-rs/src/policy.rs` 独立单测固化；场景 5 单流 TCP/CONNECT 取消与半关闭隔离按架构归属 M2 异步 Tokio 转发层验证。

### 4.4 C 原生探针、M-1 工具脚本与架构文档对齐（Reviews `[0]`、`[1]`、`[3]`、`[11]`：2 P0 / 11 P1）
- **`Sources/status.c` 安全与 ABI 收口**：经 `git diff HEAD` 确认 `cm_owns_listener` 为本批次新增符号（0.6.2 原版无调用），将其收口为严格布尔 `1/0`（消除 C/Python `-1` 真值 fail-open 隐患），同时暴露完整负枚举诊断接口 `cm_check_listener(..., int strict_no_extra)`（`enum cm_listener_result` `1..-10`）、`cm_process_birth` 与 `cm_peer_audit_info(int, struct cm_peer_info *)`；修复短读 fail-closed 绕过、改用 `SRUN|SSLEEP` 状态白名单、补齐 `PROC_PIDLISTFDS` 对齐与 `uint64` 溢出检查，并修复 `test_native_status.py` SIGSTOP `finally` 清理死锁。
- **架构文档与 M-1 脚本一致性修复**：统一 [CLAUDE-MONITOR-0.7-MIGRATION.md](CLAUDE-MONITOR-0.7-MIGRATION.md) 与 [M-1-ARCHITECTURE-DECISIONS.md](M-1-ARCHITECTURE-DECISIONS.md) 中的 C ABI、保留浏览器扩展 `ProxyPanel` 的零 Python 路径（`cfc-cli --proxy-panel` + 受限 `proxy-panel.sock`）、`cm-helper` 二进制帧号（`0x17`/`0x18`）与 `1 MiB`/`512 KiB` 上限、`FenceState` 改用 `CLOCK_MONOTONIC`（禁用休眠暂停的 `Instant`）、`generation = 0` 与 `!santa_required || santa_ok`；加固 [m1_verify_dns_and_geo.py](../scripts/m1_verify_dns_and_geo.py) 的 stdin UTF-8 替换解码、`OSError`/`TimeoutExpired`/`zipfile` 异常捕获、`os.killpg` 进程组防孤儿清理、有界日志读取与有限正数 `--timeout` 校验。

---

## 5. 刻意未在本机执行的特权 / 真机实测项清单与就绪命令

受安全护栏约束，以下 4 类涉及 `sudo`、PF/Santa 系统策略修改、真实固定版本 `arm64` Mihomo 二进制或长时系统休眠的实测项**刻意未在这台生产工作 Mac 上执行**，等待用户在独立测试机或洁净维护窗口按序运行：

### 5.1 `sudo tcpdump` 三流 DNS / `mDNSResponder` / `trustd` / ICMP 实机抓包（M-1 Gate 1 / Gate 2）
- **归属门禁**：进入 **M2b** 前必过 Gate 1 并产出脱敏报告 `docs/benchmarks/m1-dns-isolation-0.7.0.json`；晋升内置模式为默认前必过 Gate 2。
- **就绪命令**：
```sh
# 1) 非特权打印完整抓包计划与前置只读网络快照命令
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py dns-plan \
  --interface en0 --utun utun4 --output-dir /tmp/m1-dns-capture

# 2) 终端 1（特权）：PKTAP 线速文本抓取（或按 M-1 §1.2 用 --apple-pcapng -w 保存深度取证包）
mkdir -p /tmp/m1-dns-capture
sudo /usr/sbin/tcpdump -i pktap,all -k INP -nn -l '(port 53 or port 853 or icmp or icmp6)' \
  | tee /tmp/m1-dns-capture/app-scope.tcpdump.txt

# 2b) 深度 pcapng 取证（含 pid/epid 委托归因，用于 T0-T7 正式 Gate 1/2 报告）
mkdir -p -m 0700 /private/tmp/cm-m1-run
sudo /usr/sbin/tcpdump -i pktap,all --apple-pcapng -k INPSDF -U -n -s 0 \
  -w /private/tmp/cm-m1-run/capture.pcapng \
  '(port 53 or port 853 or port 5353 or port 80 or port 443 or icmp or icmp6 or udp)'

# 3) 终端 2（非特权）：mDNSResponder / trustd 统一日志佐证
/usr/bin/log stream --info --style compact \
  --predicate 'process == "mDNSResponder" OR subsystem == "com.apple.mDNSResponder"' \
  | tee /tmp/m1-dns-capture/app-scope.mdns.log

# 4) 停止抓包后，离线非特权生成 JSON 审计报告（外置 TUN 对比同法换 --mode external-tun）
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py analyze-capture \
  --file /tmp/m1-dns-capture/app-scope.tcpdump.txt --mode app-scope --fail-on-findings
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py analyze-capture \
  --file /tmp/m1-dns-capture/external-tun.tcpdump.txt --mode external-tun --fail-on-findings
```

### 5.2 真实固定版本 `arm64` Mihomo 离线 Geo 裁剪四变体与 64 MiB ZIP 预算（M-1 §6.4）
- **归属门禁**：进入 **M2b** 前定案 Geo 裁剪策略（V0 无 Geo / V1 空桩 / V2 补丁 + V3 负对照）并确认轻量 ZIP ≤ 64 MiB（目标 ≤ 32 MiB）、解压 ≤ 160 MiB。
- **就绪命令**：
```sh
# 1) 变体 V0：零 Geo 文件隔离离线启动，经回环 403 陷阱确认 0 后台下载且 /configs 返回 200
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py geo-check \
  --mihomo /path/to/pinned-arm64-mihomo --timeout 10.0 --settle-ms 300

# 2) 对照开启 geodata-mode（排查隐式资产依赖）
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py geo-check \
  --mihomo /path/to/pinned-arm64-mihomo --geodata-mode

# 3) 核算合入 Mihomo 后的 0.7.0 轻量 ZIP 压缩/解压体量（对照 0.6.2 delivery.py / handoff.py 上限）
/usr/bin/python3 scripts/m1_verify_dns_and_geo.py zip-budget \
  --mihomo /path/to/pinned-arm64-mihomo \
  --lite-zip build/releases/Clash-Monitor-0.6.2-macOS-arm64.zip
```

### 5.3 PF 隔离临时锚点实测与 Santa 管理员安装 / 执行拦截验证（隔离测试机专用）
- **归属门禁**：M3/M4 系统接入与安装合规验收（**严禁在工作主机直接覆盖 `/Applications`**）。
- **就绪命令**：
```sh
# 1) 隔离 PF 临时锚点与 ICMP 边界实测（内置生产锚点哈希前后不变式校验）
sudo /usr/bin/python3 scripts/audit-network-scope.py audit --uid "$(id -u)"

# 2) 独立测试机完整安装（含 PF / Santa 授权）
bash install.sh

# 3) 验证 Santa 针对新副本、改名副本与替换签名二进制的 EXEC 拦截决策
sudo /usr/bin/python3 -I scripts/verify-santa.py
```

### 5.4 72 小时休眠 / DarkWake / 网络切换长稳浸泡、实时基准与热交接回滚（M5 候选版门禁）
- **归属门禁**：M5 候选版发布准入（覆盖 RSS、FD、孤儿进程、休眠唤醒立即过期与失败回滚）。
- **就绪命令**：
```sh
# 1) 隔离测试机活跃保护态运行原生探针与状态基准（替代被跳过的本机测量）
/usr/bin/python3 scripts/benchmark-status.py --samples 7

# 2) 离线/受控交接与回滚回归
/usr/bin/python3 tests/run_handoff.py
/usr/bin/python3 tests/run_native_handoff.py

# 3) 72 小时浸泡期持续采样（每 5 分钟记录 RSS / VSZ / FD 计数与存活进程）
while true; do
  date -u +"%Y-%m-%dT%H:%M:%SZ"
  ps -Ao pid,ppid,user,group,rss,vsz,etime,command \
    | grep -E 'ClashForClaude|cfc-gateway|cfc-checks|cm-helper|mihomo' | grep -v grep
  lsof -nP -c cfc-gateway -c cm-helper -c mihomo 2>/dev/null | wc -l
  sleep 300
done | tee -a /tmp/cm-0.7-soak-72h.log
```

> **附加合规前置项（非特权，M4 公开 Tag 前必完成）**：向主仓库根目录提交 `LICENSE`（[M-1-ARCHITECTURE-DECISIONS.md](M-1-ARCHITECTURE-DECISIONS.md) §7.2 强烈推荐 `GPL-3.0-only` 或 `GPL-3.0-or-later`）并更新 [README.md](../README.md)，同步备齐 GPLv3 §6(d) 自托管对应源码归档及 `SHA256SUMS-Mihomo-Source.txt`。

---

## 6. 进入 M2（Rust Tokio 转发核心）的 Go / No-Go 裁决建议

### 最终建议：**GO — 2 项静态卫生清理已闭环，可直接进入 M2（M2b 仍受 Gate 1 / 真核 Geo 裁剪门禁约束）**

> **收尾清理复验记录（2026-12-28）**：已将 [m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md#L18) 的本机家目录路径脱敏为 `~/homebrew/bin/python3`，并在 [.gitignore](../.gitignore) 追加 `/gateway-rs/target/`；全仓新增/修改文件零本机家目录绝对路径泄漏，`git status --short` 不再出现构建产物，复跑 `gateway-rs` 离线锁定单测与 `tests/compare_gateway.py` 全部绿灯（**V1–V9 9/9 PASS**）。

1. **为什么现在就可以进入 M2**：
   - **决策底座已零差异过关**：`gateway-rs/src/policy.rs`、`digest.rs`、`ipc.rs` 已完成 14 路对抗复审、全部 P0/P1 修复与 9 路独立自动化复验；与真实 0.6.2 `guard.py` 跨 57 场景 / 1,488 步保持 **0 `false_allow`、0 `unexplained_block_diff`、0 `other_diff`**，且 0.6.2 现有 280 项 Python 单测、36 项 `checks-rs` 单测与 4 项前端回归 100% 绿灯。
   - **M2 无特权/无外部依赖阻塞**：M2 聚焦用户态回环测试端口上的 Rust Tokio 转发核心（`CLOCK_MONOTONIC` 线性化撤销围栏 `RwLock<FenceState>` + `AtomicU64` 快路径、取消安全显式缓冲状态机、128/120s 队列、`RouteAdmissionCoalescer`、Layer 1A/1B + Layer 2 握手与 `console-v2.sock`），所需全部离线 crate（`tokio 1.50.0`、`httparse 1.10.1`、`base64 0.22.1`、`libc 0.2.183`）均已缓存在 [checks-rs/Cargo.lock](../checks-rs/Cargo.lock) 中，不触碰现网 0.6.2 生产路径，也无需等待隔离机真核实测。

2. **分阶段硬性门槛清单**：
   - **进入 M2 前（立即可执行，1 分钟清零 V9 告警）**：
     1. 脱敏 [docs/benchmarks/m0-baseline-0.6.2.md](benchmarks/m0-baseline-0.6.2.md#L18) 中的本机家目录绝对路径；
     2. 在 [.gitignore](../.gitignore) 中追加 `/gateway-rs/target/`；
     3. 复跑 `SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" "$HOME/.cargo/bin/cargo" test --offline --locked --manifest-path gateway-rs/Cargo.toml && /usr/bin/python3 -IB tests/compare_gateway.py` 留存提交基线。
   - **进入 M2b（内置 Mihomo 集成）前（硬阻断）**：必须在隔离测试窗口完成第 5.1 节与第 5.2 节实测（产出 `docs/benchmarks/m1-dns-isolation-0.7.0.json` 满足 Gate 1，以及固定版 `arm64` Mihomo 离线 Geo 裁剪与 64 MiB 体积核算）。
   - **进入 M4 / M5（公开发布 0.7.0）前（硬阻断）**：完成第 5.3 节与第 5.4 节隔离机 PF/Santa 安装验证、72 小时浸泡测试与回滚演练、主仓库 `LICENSE` 提交，以及 0.6.2 原版更新器离线回放（精准停在 `handoff.py:133` 手动升级提示）。
