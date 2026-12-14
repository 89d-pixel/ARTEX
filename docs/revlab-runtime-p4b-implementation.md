# RevLab P4b：平台观测与证据边界

## Native Frida 外部进程 attach 与恢复（最新）

2026-12-14，已补齐全机 Mach-O 外部进程 Frida attach、真实命中、进程重启和恢复后再次 attach。hostd 提供 `POST /v1/native/frida/trace` 与 `POST /v1/native/process/action`；ARTEX Server 提供 `runtime-observations/native-frida` 和 `{observation_id}/native-restore`。Server 不走 Android 包绑定，而是要求目标样本 SHA-256 与运行进程可执行文件 SHA-256 完全一致。恢复保存旧/新 PID、进程实例、可执行文件摘要和第二次跟踪结果；零命中及复测异常按 inconclusive/unknown 落盘，不升级成恢复成功。

- 真实 fixture：`dist/native-frida-fixture.dylib`，首次 PID 52830、重启后 PID 52861；进程实例由 `8d8970c81d9b9a0e2d4a5eb156508f963ed68d2d4340fd0a5052ce0a43640e78` 变为 `ba4d98fa1a8484b9c9ed9917d9bffe7a2ea3e5f179b8beed2421b753750969bc`，可执行文件 SHA-256 均为 `dd124a6270949f2d69282e0f8d479081e346406f44f34f391cdd65b2388fd84c`。
- 重启前后 `fixture_score` 各捕获 3 次命中，参数为 `a0=0x1, a1=0xffffffffffffffff`，返回 `0xa`；端到端输出 `NATIVE_FRIDA_RESTART_TRACE_E2E_OK`。
- 主 mux 测试覆盖首次观测、重启复测、CAS、零命中后 PID/恢复状态持久化。存储允许已投影观测只做元数据 CAS 更新，禁止再次投影命中。Go 定向 race、74 项 RevLab Node 测试、11 项 i18n、TypeScript 和 Biome 检查通过。
- 原始 `TestRuntimeFixtureLiveAcceptance` 已在授权 Android `127.0.0.1:26656` 通过：基线与实验均 passed，PID 21493 → 22188，执行 `execution-9e24c2436573b2cd75b27404`，恢复 `restoration-637223dc49bbf8ea8438e77c`，恢复后 0→10→20→30，测试包清理完成。证据目录为 `dist/revlab-runtime-validation/run-p4-recovery-cONo6z/`。夹具 `prepareScore` 的重复查找竞态和恢复启动后的身份读取时序已修复。
- 独立 PostgreSQL 16 的事务、观测原子性和真实任务流量归属测试通过。Linux ARM64 Alpine 断网/只读容器完成两轮 fixture，PID 20 → 26，六个事件。Chrome → ARTEX → hostd → 隔离 AVD 通过，Android FixtureSuiteRunner 4/4；iOS=no_device、Unidbg=runtime_unconfigured 如实保留。
- 能力声明只开放本机 attach 与 restart+trace，不开放 spawn 或通用修改。iOS 无设备、Windows CDB 无实机和 Unidbg 通用目标执行仍为各自的 not_run/unsupported；Native 通过不替代这些平台门槛。

## 增量验收：自有程序、模拟器与隔离设备（此前记录）

2026-12-14，以下结论覆盖后面的首轮记录。通过范围是自有程序主动上报和固定模拟器自检；当时尚未实现 Frida 动态 attach、外部进程观测或 iOS 动态恢复，不能据此签收整个平台。

| 平台 | 已实际运行 | 边界 |
| --- | --- | --- |
| macOS arm64 | Mach-O 自检子程序两次，PID 69149 → 69150，6 个事件，确认退出并复测。Chrome 另一次为 69204 → 69205 | 只读自报；不是 Frida 或 LLDB 进程 attach |
| Linux arm64 | Alpine 3.20，断网、只读挂载 ELF，PID 13 → 19，自检及拒绝伪造事件测试通过 | 容器执行，不是独立物理主机 |
| Windows CDB | 模拟会话契约 | 实机 not_run |
| iOS | 检查路由实测 not_run/no_device；工具缺失和身份缺失分支由模拟测试覆盖 | 无可确认设备和 pymobiledevice3；没有安装、进程、观测或恢复证明 |
| Unidbg | 0.9.10-SNAPSHOT 同版本 Android、API JAR，OpenJDK 27；真实创建 ARM64 模拟器，检查后端和内存对象，关闭 | 仅固定自检，没有加载应用或执行目标代码；通用执行 unsupported |
| PostgreSQL | 临时 16-alpine、tmpfs、随机回环端口；交易、观测原子性和任务流量用例通过 | 自有构造交换、真实任务与快照数据库，不是线上流量；无调用标识时只保存候选 |
| 浏览器 | 系统 Chrome + Playwright，390 和 1280 宽；打开隔离页上的真实 RuntimePlatformPanel，点击三个自检，再从 ARTEX 经 hostd 读取只读 AVD 的夹具包 | Android pixel_6_api35，emulator-5586，未覆盖安装版；不是 iOS，也不是完整工作台导航验收 |

### 自检契约

- `platform_checks_v1` 和 `platform_adapters_v1` 分开。自检可用只表示配置具备，不能替代平台能力。hostd `POST /v1/platform-checks/{adapter}` 仅接收空对象；不接受外部路径、PID、脚本或向量。native 使用 hostd 自身受限子命令；unidbg 只运行嵌入的 Java 源。没有可信的主机端 JAR 配置时返回 unsupported/runtime_unconfigured，执行故障返回 502。ios 当前只返回就绪缺口，绝不降级为设备成功。
- 服务端 `POST /api/revlab/targets/{id}/runtime-observations/platform-check` 要求 project_id、run_id、host_id、adapter、confirm_self_check=true。经权限和作用域校验，复用原 observation CAS。自检 SHA 与目标 SHA 分开；execution_plane=fixture 或 emulated，device_evidence=false，acceptance=not_run。原始 scope 不注入虚构的目标安装或进程身份。
- 自有子进程 PID 与父进程实际启动的 PID 核对；start_ticks 是子程序自报的 UTC 启动标记，不是内核 ticks。另记 UID、host epoch、可用的 Linux boot ID 与进程实例摘要。父进程每次核对可执行文件摘要，收到停止确认且进程退出后才开始第二轮。只记录 fixture_retested，不表示被分析目标已恢复。
- `POST /api/revlab/targets/{id}/runtime-observations/{observation_id}/check-review` 要求 project_id、run_id、revision、check_sha256、verdict 和 note，复核范围为 self_check_only。测试以 rejected 验证写入，重放 409。未执行记录不能签收。不会修改原实验的审批、人工结论或恢复状态。

### 复测和工件

- Go 定向 race 41 通过，另 4 跳过，其中 3 项在单独临时 PG 测试中均通过；旧 TestRuntimeFixtureLiveAcceptance 仍 not_run。另跑 TestPlatformIsolatedBrowser -race 通过。Node 73/73、i18n 11/11、TypeScript、Biome 9 文件、git diff --check、隔离正式 build:static 通过。正式导出不含 p4b-check。
- Mach-O SHA-256 `0a855293d4c9ad383ada6e231df40b8b78ebf20acd656ded3d3c3071e84e6c6d`；Linux ELF `1f55452f19f19725f43f353cb6c79b7859e67b37f3d3b8cf0d589fad3faba258`；Unidbg 自检 Java 源 `27485f34c16f3f13f33605fe0e1ebede2f72c5729047fe744e5255a5b6ab67d3`。临时测试服务的 Chrome 观测 ID：Native obs-74e9bc94dc6a7525a4d3adb9，iOS obs-b39adf8ae6cadede360c887a，Unidbg obs-783ebe75cb8eed1df6de4dd6。测试数据库与服务均为临时，不是持久归档。
- 复测时将 cmd/revlab-hostd 编译到临时路径并设 ARTEX_P4B_HOSTD。REVLAB_UNIDBG_CHECK_CLASSPATH 仅由受信任的主机管理员配置绝对 JAR 文件列表。仅在 Web 临时副本将 scripts/p4b-fixture-page.tsx.txt 放到 src/app/p4b-check/page.tsx，运行 npm run build:static。ARTEX_P4B_WEB 指向该副本 out，ARTEX_P4B_AVD=1 仅在测试端口空闲且已存在自有 debug APK 与 AVD 时启用。执行 `go test -race ./server -run '^TestPlatformIsolatedBrowser$' -count=1 -v`。数据库测试仅对临时库启用 ARTEX_P4B_ISOLATED_PG=1；ARTEX_PG_DSN、ARTEX_TEST_POSTGRES_DSN、ARTEX_REVLAB_TEST_PG_DSN 均指向临时库。

### 增量文件

- cmd/revlab-hostd/main.go；revlab/hostd/{types,server,capability_matrix,platform_checks,platform_checks_test}.go；revlab/hostd/fixtures/UnidbgCheck.java。
- server/revlab_analysis_runs_test.go、server/revlab_runtime_{observations,platforms,platform_checks,platform_postgres_test,platform_e2e_test}.go。
- web/scripts/p4b-browser.py、web/scripts/p4b-fixture-page.tsx.txt、Web 平台面板、契约与 Node 测试及五个 locale JSON。

## 首轮只读适配记录（历史）

2026-12-14，Darwin arm64。本轮是只读元数据适配，不是跨平台动态执行验收。未修改安装版、生产容器、P4a 安装集合或审批路径。没有新增数据库、项目或独立的成功状态。

## 接口和记录

- hostd 的 `GET /v1/capabilities` 增加 `platform_adapters_v1`。只声明协议和探测结果。工具列表、iOS 在线标志都不是验收。无字段、404、501 时服务端只允许读取历史，缺字段、伪造能力、主机身份冲突拒绝。Web 在当前运行的实验抽屉内刷新。
- `GET /api/revlab/targets/{id}/runtime-platforms?project_id=…&run_id=…&host_id=…`，返回同 scope 的目标摘要、类型和矩阵。`POST /api/revlab/targets/{id}/runtime-observations/platform` 仅接收 project_id、run_id、host_id、adapter（ios 或 native），native 可带已有 session_id。没有传路径、命令、脚本、地址或审批的入口。
- 使用 resolveRuntimeScope 和原 SaveRuntimeObservation CAS。原 runtime-observations 列表及详情可回读。purpose=platform，platform.operation 记录读取类型，样本摘要和会话摘要分开，保留探测上下文、时间和 gaps。completed 只表示读取完成，不投影图，不生成真机身份、人工 verdict 或恢复证明。reviews、restorations 复用原结构，初始为空；本轮未开放平台观测的新审核或恢复动作。
- 样本从原任务根目录受限打开，至多 512 MiB；核对目标类型、文件头和完整 SHA-256。IPA 还要求唯一主应用 Info.plist 条目。不是签名、完整可执行性或安装验证。Mach-O 仅表示文件格式，不推断运行平台。
- 会话要求服务端和 hostd 的目标、项目、操作者及权限一致，核对服务端绑定主机；control 再检查已有授权策略。只读已有状态，不复制路径、初始输出或寄存器。会话摘要是 host、target、project、session、创建时间、backend、PID 的 JSON SHA-256；不能证明进程启动时间或样本正在执行。会话消失返回冲突或拒绝，不重开；停止不等于恢复。静态 recovery=not_applicable，会话 recovery=unknown。

## 实际能力

| 适配器 | attach | spawn | read | modify | restore | 验收 |
| --- | --- | --- | --- | --- | --- | --- |
| iOS | 不支持 | 否 | IPA/Mach-O 静态身份；Frida、pymobiledevice3 仅探测 | 否 | 否 | 模拟 IPA 通过；设备 not_run |
| Native | 本机 Frida PID；已有 LLDB/CDB 会话元数据 | 否 | Mach-O/ELF/PE 家族文件身份、会话状态、本机 Frida trace | 否 | 本机重启并复测跟踪 | 真实 Mach-O attach/命中/重启复测通过；Linux 仅自报 fixture；CDB 实机 not_run |
| Unicorn | 否 | 否 | 既有离线边界 | 否 | 否 | 真实模拟器通过，非设备证据 |
| Unidbg | 否 | 否 | 无运行路由 | 否 | 否 | unsupported |
| 流量 | 否 | 否 | 原有证据引用 | 否 | 否 | 窗口与候选测试通过；真实数据库 not_run |

Unicorn 的 REST、MCP 返回和验证结果标 `execution_plane=emulated`，验证结果还标 `device_evidence=false`。缺失向量、缺步数、错误执行平面不能判定通过。Unidbg 即使有工具目录也不启用。

流量仍经 Finding 的任务绑定和原快照 ID、来源 ID 校验，限定 HTTP(S)、准确域名、观测开始前 5 秒至结束后 5 秒。只保留引用、摘要、窗口、任务、重写标志和观察内正命中节点候选，不复制完整 URL、头或正文。当前快照没有可靠 invocation ID，统一 candidate=true，gap=no_invocation_id，不把单节点、时间接近或总命中量升级成调用事实。

## 复测

Go 1.26.11，Node 26.5.0。在隔离工作目录执行，ARTEX_P4B_PYTHON 指向已安装 Unicorn 的解释器。未提供测试数据库或真机凭据。

    ARTEX_P4B_PYTHON=/Users/leo/.venvs/reverse315/bin/python go test -race -count=1 ./revlab/hostd ./revlab/runtimeexp ./revlab/store ./server -run '^TestPlatform(Matrix|Local|Real|Observation|IPA|Native|Session|Traffic|Wire|Boundary)|DebugSession|CapabilityMatrix|^TestRuntime(Experiment|Evidence|Observation|Scope|Fixture|Snapshot|Execution)|TestPackageMux|TestEmulateBoundary|Unicorn|TestRevlabX1Verification' -v

定向顶层 39 通过，3 跳过：TestRuntimeExperimentPostgresTransactions、TestRuntimeObservationPostgresAtomic、TestRuntimeFixtureLiveAcceptance。覆盖主路由、旧协议、权限、跨 scope、模拟 CDB、窗口及伪造状态。P4a 仅回归模拟主路由，没有重做安装回滚。

- 真实 LLDB 2100.0.17.108，打开本机 Go 测试文件，magic cffaedfe，ready → 关闭，SHA-256 `077488c7fd27fa72bcf959a688a99fc9cf938c01b42ab4c694191d7342e16349`。未启动被调试程序。
- 独立服务器测试程序上传后从目标存储回读，Mach-O，80,048,754 字节，SHA-256 `46c862d9a116897a9ad36703c3da06edffe50d285e2493e9e6006818623eea08`。重新编译摘要可能变化。
- 真实 Unicorn 2.1.4，hostd HTTP 边界 ARM64，2 + 3 = 5，2 步。Frida 17.9.11 仅探测；没有已确认 iOS 真机或 pymobiledevice3、CDB。ELF 路由是夹具，不是 Linux 真机。
- web 下 `node --import ./scripts/register-alias.mjs --test 'src/components/revlab/*.test.mjs'` 72/72，`npm run test:i18n` 11/11，`tsc --noEmit --incremental false` 通过，Biome 9 文件通过。临时副本 `npm run build:static` 通过，生成 /function/revlab。未运行浏览器到设备 E2E。

发布前仍须区分未实现与未验收：macOS Native Frida 已在最新一节单独验收；Linux 外部 ELF attach/恢复、真实 iOS、Windows CDB 和真实任务流量仍未验收。Unidbg 通用目标执行仍缺运行路由，固定自检不等于通用执行。数据库与隔离浏览器已有各自实测记录，不能替代上述缺口。

## 本轮文件

- revlab/hostd/：capability_matrix.go、platform_adapters.go、platform_adapters_test.go、debug_session.go、emulate_boundary.go、mcp_http.go
- server/：revlab_runtime_platforms.go、revlab_runtime_platforms_test.go、revlab_runtime_observations.go、revlab_runtime_evidence.go、revlab_verification.go
- web/src/components/revlab/：runtime-experiment-dock.tsx、runtime-platform-panel.tsx、runtime-platforms.ts、runtime-platforms.test.mjs
- web/src/i18n/locales/：zh-CN.json、fr.json、pt-BR.json、tr.json、vi.json
- docs/revlab-runtime-p4b-implementation.md
