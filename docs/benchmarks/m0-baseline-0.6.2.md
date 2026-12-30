# Clash Monitor 0.6.2（M0）本地基线性能与代码盘点报告

> **基线版本**：`v0.6.2`（Git 提交 `181a0575e59a9219c099ab3cfafdbfd9cf0448f1`）  
> **采集日期**：2026-12-27（本地时间 UTC-6 / 2026-12-28T04:42Z–04:45Z）  
> **安全边界**：本报告全部数据均来自**严格本机、非破坏性、回环/单元测试与离线编译**测量。未调用 `sudo`、`osascript`、`pfctl`、`launchctl`，未读写 `/Applications`、`~/Applications` 或 `~/Library/Application Support/ClashForClaude`，未干扰本机任何运行中的 Clash Monitor、Clash Verge、Mihomo 或 Claude Desktop 进程，未发起任何外网请求，未修改 `Cargo.lock` 或任何代码文件，且**未触碰 `gateway-rs/`**（由 Agent 74 并发验证中）。  
> **历史对照参考**：[PERFORMANCE.md](../PERFORMANCE.md)（0.5.10 网关基准）与 [PERFORMANCE-0.5.16.md](../PERFORMANCE-0.5.16.md)（0.5.14–0.5.16 原生探针与监听缓存基准）。

---

## 1. 测试机器与工具链环境

| 项目 | 实测配置 |
| --- | --- |
| 机型与芯片 | MacBook Air，Apple M5（`arm64`），10 核 CPU（4 性能核 + 6 能效核） |
| 内存 | 24 GiB（`25,769,803,776` bytes） |
| 操作系统 / 内核 | macOS `27.2.1`（Build `26B131`），Darwin `27.2.0`（`RELEASE_ARM64_T8142`） |
| 运行时 Python（本次测试使用） | `/usr/bin/python3` → **Python 3.9.6**（与 `build.sh` 及 0.6.2 安装包运行时一致） |
| PATH 辅助 Python（未用于基线测试） | `~/homebrew/bin/python3` → Python 3.15.2 |
| Rust 工具链 | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` / `cargo 1.99.1 (5f94df478 2026-08-27)` |
| C 编译器与 SDK | Apple clang `21.0.0`（`clang-2100.1.1.101`），`SDKROOT=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk`，`MACOSX_DEPLOYMENT_TARGET=13.0` |
| Node.js | `v22.23.4` |
| Git 状态与范围备注 | `HEAD` 指向 `v0.6.2`（`181a057`）；当前工作树已包含未提交的 `cm_owns_listener` 增量（`Sources/status.c`、`Sources/native_status.py`、`tests/test_native_status.py`）及 M0/M1 文档与夹具。本文第 6 节分别给出 `v0.6.2` 冻结提交与工作树增量统计，并**完整排除 `gateway-rs/`**。 |

---

## 2. 核心 Python 单元测试执行耗时与通过统计

使用系统解释器 `/usr/bin/python3 -B`（Python 3.9.6）逐套件独立启动测量，并额外执行一次 6 套件合并单进程运行，以及 `test_native_status.py` 单测（覆盖 `status.c` 及新增 `cm_owns_listener`）。所有用例均使用本地临时目录、Mock 或回环套接字，无外部网络或系统副作用。

| 测试套件 | 用例数 | 通过 / 失败 / 跳过 | `unittest` 报告耗时 (s) | 进程总耗时 wall (s) | 主要验证范围 |
| --- | ---: | :---: | ---: | ---: | --- |
| [tests/test_guard.py](../../tests/test_guard.py) | 44 | 44 / 0 / 0 | 8.136 | 8.2420 | `Gate` 默认阻断、代理图校验、端口复用、健康租约、TLS 有界重试、半关闭 EOF |
| [tests/test_gateway_reload.py](../../tests/test_gateway_reload.py) | 15 | 15 / 0 / 0 | 0.978 | 1.0607 | 配置摘要变更检测、监听元数据缓存失效、代次隔离与并发重写复核 |
| [tests/test_failover.py](../../tests/test_failover.py) | 20 | 20 / 0 / 0 | 4.407 | 4.4849 | 专用自动组 SHA-256 信任钉扎、隔离前置验证、闭闸自动组修复与有界延迟探测 |
| [tests/test_continuous_audit.py](../../tests/test_continuous_audit.py) | 21 | 21 / 0 / 0 | 0.782 | 0.8563 | 连续 PF 审计、单调时钟租约、`RecheckPS` 暂停/恢复、root Unix 套接字鉴权 |
| [tests/test_managed_mihomo.py](../../tests/test_managed_mihomo.py) | 7 | 7 / 0 / 0 | 0.563 | 0.6386 | 受管 Mihomo 配置规范化、受限 `Broker` 路由白名单与安全默认阻断 |
| [tests/test_vpn.py](../../tests/test_vpn.py) | 21 | 21 / 0 / 0 | 0.253 | 0.3458 | 五项必检、网关级 429 `ExitBackoff`、代理环境变量全量清洗、代次隔离 |
| **核心 6 套件单项累加** | **128** | **128 / 0 / 0** | **15.119** | **15.6283** | 6 次独立解释器启动累计 |
| **核心 6 套件合并单进程运行** | **128** | **128 / 0 / 0** | **15.259** | **15.3491** | 单解释器一次加载执行全部 6 个核心套件 |
| 附：[tests/test_native_status.py](../../tests/test_native_status.py) | 17 | 17 / 0 / 0 | 2.775 | 2.8487 | 现场编译 `status.c` 并验证 `cm_alive`/`cm_processes`/`cm_audit_processes`/`cm_peers`/`cm_interface`/`cm_owns_listener`（含工作树新增 3 项 `cm_owns_listener` 用例） |

> **说明**：`test_guard.py`（8.136s）与 `test_failover.py`（4.407s）共占核心 6 套件总运行时间的 82.2%，耗时主要来自有界超时、重试退避窗口及子进程隔离用例，属预期行为。

---

## 3. `checks-rs` Release 单元测试与合成监听配置基准

严格离线锁定执行：

```sh
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" MACOSX_DEPLOYMENT_TARGET=13.0 \
  "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path checks-rs/Cargo.toml
```

### 3.1 Release 测试执行耗时（离线缓存 105 个 crate，零网络访问）

| 运行轮次 | 结果统计 | Cargo 构建检查耗时 | 测试框架 `finished in` | 进程总耗时 wall | 备注 |
| --- | --- | ---: | ---: | ---: | --- |
| 第 1 轮（冷启动 Cargo 检查） | `36 passed; 0 failed; 1 ignored` | `0.26s` | `2.81s` | `3.1295s` | 发布测试二进制已就绪，零网络 |
| 第 2 轮（热运行） | `36 passed; 0 failed; 1 ignored` | `0.04s` | — | `2.8816s` | 纯测试执行开销稳定 |
| 第 3 轮（热运行） | `36 passed; 0 failed; 1 ignored` | `0.05s` | — | `2.8886s` | 抖动 `< 0.01s` |
| 热运行复核 | `36 passed; 0 failed; 1 ignored` | `0.13s` | `2.80s` | — | 36 项测试全绿，1 项为基准测试 `#[ignore]` |

- `checks-rs` 共含 **37** 个 Rust 测试函数（36 个常规单测全部通过，1 个标记 `#[ignore]` 的发布基准 `listeners::tests::benchmark_unchanged_listeners`）。

### 3.2 `checks-rs` 重复监听配置合成基准（仅临时文件，无网络）

运行 `cargo test --release --offline --locked --manifest-path checks-rs/Cargo.toml listeners::tests::benchmark_unchanged_listeners -- --ignored --nocapture`（7 组中位数，进程总耗时 `0.9888s`，框架报告 `0.91s`）：

| 合成输入规模 | 文件大小 (B) | 基线（每次解析 YAML） | 0.6.2 缓存+复核（Apple M5） | 加速比 | 参考：0.5.16 历史值（旧机） |
| --- | ---: | ---: | ---: | ---: | ---: |
| 150 条规则，0 节点 | 4,788 | 70.947 µs | 2.756 µs | 25.7 倍 | 4.558 µs（26.3 倍） |
| 4,000 条规则，0 节点 | 130,988 | 1,458.583 µs | 2.577 µs | 566.0 倍 | 4.578 µs（611.3 倍） |
| 50,000 条规则，0 节点 | 1,688,988 | 18,859.000 µs | 2.522 µs | 7,477.7 倍 | 4.606 µs（7,916.8 倍） |
| 150 条规则，15,000 节点 | 1,362,577 | 32,184.333 µs | 2.629 µs | 12,241.5 倍 | 4.507 µs（14,645.1 倍） |

> 跨 4.7 KiB 至 1.69 MiB 文件规模，命中 `kqueue (EVFILT_VNODE)` + 元数据核验后的单次检查稳定在 **2.52–2.76 µs**，与配置体积近似无关（O(1)）；该项仅测重复本地配置元数据核验与固定代理图校验，不含网络或控制器 I/O。

---

## 4. `status.c` 原生快照与 `cm_owns_listener` 对比 `lsof` / CLI 开销（纯临时回环隔离实测）

### 4.1 测量方法与安全隔离

- **未直接运行 [scripts/benchmark-status.py](../../scripts/benchmark-status.py)**：该脚本会调用 `guard.protected_instances()` 与 `guard.inspect_tun()` 读取本机实际受保护进程与 Clash TUN 控制器。为严守不触碰本机运行中服务与网络的约束，本次改为在独立临时目录以与 `build.sh` 相同的发布参数现场编译 [Sources/status.c](../../Sources/status.c)（`-O3 -Wall -Wextra -Werror -dynamiclib -target arm64-apple-macosx13.0`，编译耗时 **111.97 ms**，零警告），测试结束后自动清理。
- **监听归属对比对象**：完全复刻 [Sources/managed_mihomo.py](../../Sources/managed_mihomo.py#L298) 的 CLI 命令：
  `/usr/sbin/lsof -nP -a -p <pid> -iTCP@127.0.0.1:<port> -sTCP:LISTEN -Fp`
  目标仅为本次测试临时派生的独立 `/usr/bin/python3` 子进程，其仅绑定随机回环端口 `127.0.0.1:0`（`listen(4)`），结束后立即关闭并回收。
- **进程树快照对比对象**：复刻 [Sources/firewall_watch.py](../../Sources/firewall_watch.py#L153-L156) 的 `/bin/ps -axww -o pid=,ppid=,uid=,ruid=,gid=,rgid=,stat=,lstart=`，传入本机未占用的虚拟测试组 ID（`gid = 65432`，匹配进程数为 0），在完整遍历当时全部 **653 个系统进程**的同时，零接触任何受保护应用。
- **统计口径**：每项交替执行 **7 组**（偶数组先 CLI 后原生，奇数组先原生后 CLI），每组断言两条路径返回值完全一致，取各组单次耗时的**中位数**（附最小–最大值区间）。

### 4.2 `cm_owns_listener` vs `/usr/sbin/lsof`（临时回环子进程）

| 场景 | CLI `lsof` 中位数（最小–最大） | `DarwinStatus.owns_listener`（Python ctypes） | 加速比（vs Python 包装） | 原生 C FFI `cm_owns_listener` | 加速比（vs C FFI） |
| --- | ---: | ---: | ---: | ---: | ---: |
| 命中归属（临时子进程，常规 FD） | **10,647.567 µs**（10,500.975–13,362.500） | **2.388 µs**（2.354–2.549） | **4,458.78 倍** | **1.976 µs**（1.963–2.010） | **5,388.44 倍** |
| 未命中（错误端口，常规 FD） | **10,658.550 µs**（10,501.792–11,607.083） | **2.390 µs**（2.347–2.737） | **4,459.64 倍** | **2.052 µs**（1.976–2.382） | **5,194.23 倍** |
| 命中归属（子进程额外打开 64 个管道 FD） | **11,200.350 µs**（10,662.133–11,485.175） | **2.652 µs**（2.514–3.063） | **4,223.36 倍** | — | — |

> **工程意义**：0.6.2 `managed_mihomo.py` 监督循环每 `0.4 s` 核验一次端口归属（2.5 次/秒，约 **216,000 次/天**）。旧版 `lsof` 每次消耗约 **10.65–11.20 ms**（约占单核 2.66%–2.80% 的持续开销，且产生大量 root `fork+exec`）；切换至 `status.c` 的 `cm_owns_listener` 后单次降至 **~2.0–2.7 µs**，持续 CPU 占用低于 0.0007%，且因 C 层在调用 `proc_pidfdinfo` 前先按 `PROX_FDTYPE_SOCKET` 过滤，额外增加 64 个非套接字 FD 仅增加 **0.264 µs** 延迟。

### 4.3 `status.c` 进程快照与其他只读探针 vs CLI（纯本地隔离）

| 操作（本机当时共 653 个进程） | CLI 路径中位数（最小–最大） | `status.c` 原生路径中位数（最小–最大） | 加速比 | 备注 |
| --- | ---: | ---: | ---: | --- |
| 全系统进程快照 + `ProcessTree.inspect()` | **13,302.181 µs**（12,855.778–13,801.611） | **190.012 µs**（174.810–211.923） | **70.01 倍** | CLI 为 `/bin/ps -axww ...`；虚拟 `gid=65432` |
| 单进程身份与路径检查（`cm_alive` vs `/bin/ps -p`） | **2,030.883 µs**（1,826.242–2,563.283） | **1.048 µs**（0.990–1.139） | **1,937.87 倍** | 目标仅为临时 `/bin/sleep` 子进程 |
| 回环接口状态与地址核验（`lo0` `127.0.0.1/8`） | **2,297.850 µs**（1,950.908–2,465.508） | **37.443 µs**（35.989–38.848） | **61.37 倍** | CLI 为 `/sbin/ifconfig lo0`；不涉及 TUN/路由 |

**原生进程快照内部耗时拆解（653 个进程，7 组中位数）**：

| 阶段 | 中位数（最小–最大） | 说明 |
| --- | ---: | --- |
| 纯 C 快照 `DarwinStatus.snapshot()`（`cm_processes`） | **45.331 µs**（43.087–56.024） | `sysctl(KERN_PROC_ALL)` + C 紧凑结构体填充 |
| `DarwinStatus.processes()`（含 Python `struct.iter_unpack`） | **72.424 µs**（70.400–91.725） | 解包为 653 个 Python 元组（解包约占 `~27 µs`） |
| `DarwinStatus.audit_processes()`（C 审计扫描 + 解包） | **74.749 µs**（73.012–95.553） | C 层扫描仅增约 `~2.3 µs` |
| `ProcessTree.inspect()` 总计（含 Python 建表与父子校验） | **190.012 µs**（174.810–211.923） | 其余 `~115 µs` 为 Python 字典与树校验，M3 迁至 Rust 后可进一步压缩 |

---

## 5. 合成局部网关与回环转发基线（`scripts/benchmark-gateway.py`）

[scripts/benchmark-gateway.py](../../scripts/benchmark-gateway.py) 仅使用 Git 历史对照提交（`2051070`）、内存合成代理图、临时目录 YAML 与 `127.0.0.1:0` 回环回显服务器，不接触任何实机网关、PF 或网络。本次在 Apple M5 / Python 3.9.6 上按 `depth=18` 与 `depth=20` 各运行 7 组交替测量（中位数），用于为 0.7.0 M2 Rust 网关建立同机对照基线：

| 合成场景 | 历史基线 `2051070`（本机 M5） | 0.6.2 现行实现（本机 M5） | 相对 `2051070` | 备注（对照 [PERFORMANCE.md](../PERFORMANCE.md)） |
| --- | ---: | ---: | ---: | --- |
| `shared_proxy_graph_37_nodes`（depth=18） | 211.844 ms | **0.025446 ms** | 8,325.4 倍 | 旧机 0.5.10 为 0.042231 ms |
| `shared_proxy_graph_41_nodes`（depth=20） | 848.209 ms | **0.027934 ms** | 30,364.6 倍 | 旧机 0.5.10 为 0.048026 ms |
| `simple_proxy_graph`（depth=18 / 20 两组） | 0.001252 / 0.001187 ms | **0.001569 / 0.001609 ms** | 0.80 / 0.74 倍 | 约多 0.3–0.4 µs（微秒级） |
| `unchanged_listener_metadata`（depth=18 / 20） | 43.358 / 42.481 ms | **0.033201 / 0.032200 ms** | 1,305.9 / 1,319.3 倍 | 自 0.5.27 起每次校验完整配置 SHA-256 摘要，安全加固后仍保持千倍级加速 |
| `loopback_relay_16_mib`（depth=18 / 20，Python `Gate`） | 848.13 / 824.25 MiB/s | **843.36 / 813.23 MiB/s** | 约持平（±1.3%） | Apple M5 上 Python 3.9.6 `asyncio` 回环吞吐基线（旧机为 ~486–497 MiB/s）；不可推断为外网吞吐 |

---

## 6. 0.6.2 代码库规模（文件数与 LOC 分布）及测试运行时汇总

> **统计边界声明**：
> 1. 主表统计 Git 冻结提交 `v0.6.2`（`HEAD 181a057`）的全部受控文件（不含构建产物 `build/`、`checks-rs/target/`、`__pycache__/` 及 `.gitignore` 排除的本机私有记录）。
> 2. 工作树增量表单独列出截至本次采集的未提交改动。
> 3. **`gateway-rs/` 目录全程未触碰、未扫描、未计入**（由 Agent 74 并发验证）。

### 6.1 `v0.6.2`（提交 `181a057`）按目录分布

| 目录分区 | 文件数 | 总行数（LOC） | 非空行数 | 说明 |
| --- | ---: | ---: | ---: | --- |
| `Sources/`（顶层源码） | 34 | 9,676 | 8,864 | 23 个 `.py`、8 个 `.swift`、1 个 `.c`（`status.c`）、`Claude Code.command`、`release_signers` |
| `Sources/ChecksWeb/` | 4 | 707 | 702 | 完整检测页前端（`index.html`/`checks.css`/`checks.js`/`targets.json`） |
| `Sources/ProxyPanel/` | 5 | 248 | 242 | Chromium 代理面板 MV3 扩展 |
| `checks-rs/src/` | 9 | 2,677 | 2,596 | Rust 检测引擎源码（`cfc-checks`） |
| `checks-rs/`（清单与锁） | 2 | 1,505 | 1,348 | `Cargo.toml`（19 行）+ `Cargo.lock`（1,486 行） |
| `scripts/` | 18 | 2,009 | 1,800 | 发布、基准、验收、安全策略与运维脚本 |
| `tests/` | 30 | 5,775 | 5,286 | 25 个 `test_*.py`、1 个 `.cjs`、1 个 `SetupFlow.swift`、3 个 `run_*.py` 端到端脚本 |
| `docs/`（不含 `benchmarks/`） | 10 | 461 | 305 | 9 份 Markdown 文档 + 1 个二进制图标 `docs/monitor.png` |
| `docs/benchmarks/` | 11 | 518 | 518 | 历史基准 JSON 原始记录 |
| 仓库根目录 | 4 | 541 | 392 | `README.md`、`build.sh`、`install.sh`、`.gitignore` |
| **合计（`v0.6.2` 冻结提交）** | **127** | **24,117** | **22,053** | 含 126 个文本文件 + 1 个二进制文件（`docs/monitor.png`） |

### 6.2 `v0.6.2`（提交 `181a057`）按语言/文件类型分布

| 语言 / 类型 | 全仓库文件数 | 全仓库 LOC | 全仓库非空行 | 其中 `Sources/` 文件数 | 其中 `Sources/` LOC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python (`.py`) | 66 | 14,457 | 13,093 | 23 | 6,980 |
| Rust (`.rs`) | 9 | 2,677 | 2,596 | — | — |
| Swift (`.swift`) | 9 | 2,440 | 2,328 | 8 | 2,305 |
| Cargo (`.toml`/`.lock`) | 2 | 1,505 | 1,348 | — | — |
| Markdown (`.md`) | 10 | 836 | 533 | — | — |
| JSON (`.json`) | 13 | 818 | 818 | 2 | 300 |
| JavaScript / CJS (`.js`/`.cjs`) | 4 | 451 | 443 | 3 | 393 |
| C (`.c`) | 2 | 319 | 303 | 1 | 274 |
| HTML / CSS (`.html`/`.css`) | 4 | 262 | 259 | 4 | 262 |
| Shell (`.sh`) | 4 | 215 | 212 | — | — |
| Python 入口脚本 (`.command`) | 1 | 116 | 101 | 1 | 116 |
| 其他文本（`.gitignore`/`release_signers`） | 2 | 21 | 19 | 1 | 1 |
| 二进制（`.png`） | 1 | 0 | 0 | — | — |
| **合计** | **127** | **24,117** | **22,053** | **43** | **10,631** |

> 迁移视角核心指标：`Sources/` 运行时代码中，Python 占 **7,096 行**（23 个 `.py` 计 6,980 行 + `Claude Code.command` 116 行，占 `Sources/` 文本总量的 66.7%），是 0.7.0 M1–M4 去解释器迁移的主体。

### 6.3 当前工作树相对 `v0.6.2` 的增量（严格排除 `gateway-rs/`）

| 状态 | 文件路径 | 行数变化 / 行数 | 说明 |
| --- | --- | ---: | --- |
| 修改 | [Sources/status.c](../../Sources/status.c) | `274 → 400`（`+126`） | 新增只读端口归属核验 `cm_owns_listener` |
| 修改 | [Sources/native_status.py](../../Sources/native_status.py) | `89 → 99`（`+10`） | 新增 `DarwinStatus.owns_listener` 安全包装 |
| 修改 | [tests/test_native_status.py](../../tests/test_native_status.py) | `219 → 438`（`+219`） | 新增 3 项 `cm_owns_listener` 边界与生命周期测试（用例 `14 → 17`） |
| 新增文档 | `docs/CLAUDE-MONITOR-0.7-MIGRATION.md`、`docs/M-1-ARCHITECTURE-DECISIONS.md`、`docs/M0-BASELINE-INVENTORY.md` | 301 / 691 / 467（合计 1,459） | 0.7 迁移方案、M-1 架构决策与 M0 基线清单 |
| 新增脚本 | `scripts/m1_verify_dns_and_geo.py` | 1,636 | M1 DNS 与地理校验对照脚本 |
| 新增夹具 | `tests/fixtures/gateway/{core_leases,retry_and_exit,route_and_audit}.json` | 7,908 / 6,527 / 3,495（合计 17,930） | M1 离线状态机回放夹具 |
| 并发排除 | `gateway-rs/` | 未扫描 | Agent 74 并发验证中，本次未触碰 |

### 6.4 0.6.2 全量本地自动化测试运行时汇总

| 测试层 | 执行命令 | 套件/模块数 | 用例数（通过/失败/跳过） | 框架耗时 | 进程总耗时 wall |
| --- | --- | ---: | :---: | ---: | ---: |
| Python 核心 6 套件（合并） | `/usr/bin/python3 -B -m unittest tests.test_guard ...` | 6 文件 | 128（128 / 0 / 0） | 15.259s | 15.3491s |
| Python 全量单元测试 | `/usr/bin/python3 -B -m unittest discover -s tests -p 'test_*.py'` | 25 文件 | **279**（279 / 0 / 0）* | **23.911s** | **24.0596s** |
| Rust `checks-rs` Release 测试 | `cargo test --release --offline --locked --manifest-path checks-rs/Cargo.toml` | 8 有测模块 | **36**（36 / 0 / 0，另有 1 项 `#[ignore]` 基准） | **2.80–2.81s** | **2.8816–3.1295s** |
| 前端回归测试（Node CJS） | `node tests/test_checks_frontend.cjs` | 1 文件 | **4**（4 / 0 / 0） | — | **0.0279s** |
| **本地常规自动化测试总计** | — | **34 套件/模块** | **319（319 / 0 / 0）** | — | **~27.0s**（热态） |
| 附：Rust 监听缓存合成基准 | `... benchmark_unchanged_listeners -- --ignored --nocapture` | 1 项（4 组规模） | 1（1 / 0 / 0） | 0.91s | 0.9888s |

> \* 注：全量 279 项 Python 测试包含 `v0.6.2` 冻结提交的 **276** 项，加上当前工作树 `tests/test_native_status.py` 新增的 **3** 项 `cm_owns_listener` 测试。全部 25 个 Python 测试文件明细如下：  
> `test_guard.py` (44)、`test_continuous_audit.py` (21)、`test_vpn.py` (21)、`test_failover.py` (20)、`test_desktop_update.py` (18)、`test_native_status.py` (17)、`test_gateway_reload.py` (15)、`test_setup_checks.py` (12)、`test_leak_monitor.py` (11)、`test_claude_binding.py` (10)、`test_delivery.py` (10)、`test_santa.py` (10)、`test_update_checks.py` (10)、`test_claude_updates.py` (9)、`test_claude_cli.py` (7)、`test_managed_mihomo.py` (7)、`test_claude_execution.py` (6)、`test_claude_directories.py` (5)、`test_claude_runtime.py` (5)、`test_proxy_panel.py` (5)、`test_health_probe.py` (4)、`test_monitor_retention.py` (4)、`test_checks.py` (3)、`test_claude_published.py` (3)、`test_resident.py` (2)。

---

## 7. 明确延后至独立测试硬件的验收与基准项目

以下项目涉及特权系统配置、生产防火墙、真实代理核心或长时物理网络行为，**严禁在当前开发/生产 Mac 上执行**，已明确登记为延后至隔离测试机（Dedicated Test Mac）完成：

| 类别 | 延后项目 | 延后原因与隔离要求 | 对应验收手段 / 目标指标 |
| --- | --- | --- | --- |
| **长时稳定性（72h Soak）** | 72 小时连续驻留浸泡、RSS/FD/套接字泄漏曲线、多次 DarkWake 与睡眠唤醒自动恢复实测 | 需独占测试机连续运行 72h 并触发系统休眠/网络切换，避免干扰日常工作进程与在线会话 | 记录 0h/24h/48h/72h RSS、开放 FD 数、持续轮询 CPU%、唤醒恢复耗时与异常断联次数 |
| **真实 Mihomo / Clash Verge 联调** | 真实内置 Mihomo（`nobody` 降权 + 私有 `Broker` + `127.0.0.1:17893`）启动/故障切换/高并发转发压测；实机 TUN 模式完整基准（`scripts/benchmark-status.py`、`scripts/benchmark-health.py`、`scripts/observe-health.py`、`scripts/observe-exit.py`） | 涉及真实 Mihomo / Clash Verge 控制器、`utun` 路由表与运行中受保护应用状态 | 对比 0.6.2 与 0.7.0 在真实代理链路下的健康探测延迟、出口复核恢复耗时与故障切换稳定性 |
| **实机 DNS 抓包与隔离审计（Live DNS Capture）** | 外网实机抓包（`tcpdump` / 接口包捕获）验证受保护进程零明文 UDP/TCP 53 DNS 泄漏；`scripts/audit-network-scope.py`（root PF 临时锚点隔离边界）；`scripts/verify-santa.py`（Santa Endpoint Security 实机拦截） | 需 root 权限操控 PF 规则、抓包网卡、访问外网与测试系统级安全扩展 | 实证受保护组仅能连接 `127.0.0.1:<gateway_port>`、零直连 DNS 泄漏、PF/Santa 阻断与回滚保持规则指纹一致 |
| **特权升级、热交接与无依赖安装演练** | `scripts/verify-claude-updates.py`（root APFS 升级与原子回滚）、`tests/run_handoff.py` / `tests/run_native_handoff.py` / `tests/run_setup_flow.py`、无 Python/Ruby/CLT 干净 macOS 安装验收 | 涉及修改 `~/Applications`、签名安装、LaunchServices 与 APFS 暂存目录 | 验证 0.6.2 → 0.7.0 升级、失败自动回滚与干净系统零解释器运行 |
| **Rust 网关 `gateway-rs/` 对照基准** | `gateway-rs/` 编译、单测、LOC 统计及 16 MiB 回环吞吐/延迟与本报告 0.6.2 Python `Gate`（813–843 MiB/s）同机对照 | 当前由 Agent 74 并发验证，本文严守文件范围未触碰 `gateway-rs/` | 待 `gateway-rs/` 验证收口后在同机补充 M1/M2 对照章节 |

---

## 8. 本地安全复现命令

以下命令均为本报告实际使用的只读/本地回环命令（可在仓库根目录安全复现，不依赖外网、不触碰运行中服务）：

```sh
# 1. 核心 6 个 Python 单元测试套件（合并）
/usr/bin/python3 -B -m unittest \
  tests.test_guard tests.test_gateway_reload tests.test_failover \
  tests.test_continuous_audit tests.test_managed_mihomo tests.test_vpn

# 2. 全量 Python 单元测试与前端回归
/usr/bin/python3 -B -m unittest discover -s tests -p 'test_*.py'
node tests/test_checks_frontend.cjs

# 3. checks-rs 离线锁定 Release 测试与合成监听缓存基准
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" MACOSX_DEPLOYMENT_TARGET=13.0 \
  "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path checks-rs/Cargo.toml
SDKROOT="$(/bin/bash scripts/macos-sdk.sh)" MACOSX_DEPLOYMENT_TARGET=13.0 \
  "$HOME/.cargo/bin/cargo" test --release --offline --locked --manifest-path checks-rs/Cargo.toml \
  listeners::tests::benchmark_unchanged_listeners -- --ignored --nocapture

# 4. 合成局部网关基准（无实机网络/网关交互）
/usr/bin/python3 -B scripts/benchmark-gateway.py --baseline-ref 2051070 --depth 18
/usr/bin/python3 -B scripts/benchmark-gateway.py --baseline-ref 2051070 --depth 20
```
