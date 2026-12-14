# REVLAB 二开设计文档 (Reverse-Engineering Lab — v2 三端架构)

> 状态: **实现契约对账版 (Design v2)** — 已按 hostd/static 实际注册工具、设备 API 与桌面端生命周期修订。文中未列入附录 C 的第三方引擎均为操作员辅助或后续规划，不代表已有同名 MCP 工具。
> 分支: `dev/revlab` · 模块: `github.com/Autumn-27/artex/revlab`
> 形态: **macOS 桌面端 + Windows 桌面端 + Web UI 三端统一**（Tauri v2 原生壳 + 纯 Go `revlab-hostd` + 沙箱 `revlab-static`）。
> 目标: 把 ARTEX 从 Web/网络渗透平台，扩成**移动 + 桌面原生多端逆向分析平台**，任务可自动完成静态/模拟/动态/动静结合逆向，UI 直连模拟器画面并支持多主机联合调度。

---

## 1. 目标与范围

把一个 APK / IPA / `.so` / Mach-O / PE(`.exe`/`.dll`/`.sys`) 丢进一个 ARTEX 任务，平台能自动：

1. 拆包与指纹识别，主体落原生 `assets(type='app')`，端点落 `assets(type='endpoint')`，细粒度组件/权限/`.so`/壳指纹入 `revlab/store`；
2. 建跨层调用图（Java/Kotlin ↔ JNI ↔ native；Obj-C/Swift ↔ native；PE 导入/导出与交叉引用）；
3. 自动路由到有能力的在线宿主机（Mac / Windows / Linux），连模拟器或真机跑起来，用 Frida / LLDB / x64dbg 挂钩调试，流量进 `:8788`；
4. 把动态命中回写到调用图高亮真实执行路径，动态发现的新类/端点反哺静态；
5. 按 OWASP MASTG / MASVS 归类，出带「源码位点 + 调用链图 + 动态证据 + 抓包」的报告。

**平台覆盖**: Android(APK/AAB/DEX)、iOS(IPA/Mach-O)、Windows(PE/EXE/DLL/SYS)、macOS(Mach-O/Dylib)、Linux/裸 Native(ELF/.so)、Unity(IL2CPP, Android/iOS)、Flutter(AOT, Android/iOS)。
**能力覆盖**: 反编译(IDA Pro 9.5 / Ghidra / JADX / r2)、调用图、JNI/Swift 跨层、Frida/LLDB/x64dbg/WinDbg 动态调试、Unicorn/Qiling 片段模拟、脱壳、SSL-pin/反调试绕过、模拟器管理与实时投屏/人机接管、流量取证。

---

## 2. 三端形态与双平面执行架构

### 2.1 为什么必须拆成“双平面”

核查 [docs/MCP-CONTAINERS.md](file:///Users/leo/Desktop/ARTEX/docs/MCP-CONTAINERS.md#L73-L103) 可知，ARTEX 的 task-scoped stdio MCP 容器具有五条硬隔离约束：
1. 仅挂任务内部网，强制走 HTTP/SOCKS egress proxy，直连阻断 → `adb connect` / `frida -H` / `lldb` / MuMu TCP 端口全部无法直连；
2. `read_only` + `cap_drop ALL` + 禁额外 `VOLUME` + 不挂 Docker socket → 无法访问 USB(`usbmuxd`)、宿主机 `IDA Pro`、`mumu-cli`/`avd`、`x64dbg` 或 `redroid`；
3. 同任务同 server 名下调用**严格串行** → 长驻 Frida trace 或 scrcpy 投屏会锁死整个 MCP；
4. 禁止 `*_KEY`/`*_TOKEN`/`*_SECRET` profile env → 无法传入云真机(Corellium)凭证；
5. Apple Silicon 宿主跑 amd64 容器模拟极慢，而宿主机原生工具链（IDA 9.5 / ARM64 Ghidra / MuMu）性能领先数倍。

因此，**revlab 明确拆为两个执行平面 + 三端统一展示**：

```text
                ┌────────────────────────────────────────────────┐
                │   Web UI 端 (ARTEX Next.js — 唯一一套前端源码)   │
                │   浏览器直开  ·  macOS Tauri 壳  ·  Windows Tauri 壳 │
                └───────────────────────┬────────────────────────┘
                                        │ HTTP / SSE
                ┌───────────────────────▼────────────────────────┐
                │          ARTEX Server + revlab/ 核心包          │
                │  Host 注册与能力路由 · 独立 store · 审批 · :8788  │
                └──────┬────────────────────────┬────────────────┘
                       │                        │
     ┌─────────────────▼──────────┐   ┌─────────▼─────────────────────────┐
     │ 平面 A: revlab-static       │   │ 平面 B: revlab-hostd (跨平台纯 Go) │
     │ Task-scoped stdio MCP 容器  │   │ Remote HTTP/SSE MCP + 独立投屏流   │
     │ (Python 3.12, 无网络, 只读)  │   │ 按 GOOS 编译: darwin / windows / linux│
     ├────────────────────────────┤   ├───────────────────────────────────┤
     │ · apktool / aapt2 / dex2jar│   │ [macOS 节点 (arm64)]              │
     │ · androguard / apkid       │   │  IDA Pro 9.5 (idalib/idat/ida-mcp)│
     │ · qiling / blutter         │   │  ARM64 Ghidra / r2 / yara / upx   │
     │ · Il2CppDumper             │   │  MuMuPlayer Pro / AVD / scrcpy    │
     │ · ipsw / dsdump            │   │  reverse315 (Frida 17 / Unicorn)  │
     │   (纯离线、隔离老版本依赖)   │   │  Xcode LLDB / iOS 静态 & USB 真机  │
     └────────────────────────────┘   ├───────────────────────────────────┤
                                      │ [Windows 节点 (amd64)]            │
                                      │  IDA Pro (idat64/idalib/ida-mcp)  │
                                      │  x64dbg / WinDbg (PE 动态调试)     │
                                      │  雷电(dnconsole) / MuMu 12 / AVD  │
                                      │  ADB / scrcpy / Frida / Unicorn   │
                                      │  USB 真机 (Android + usbmuxd)     │
                                      ├───────────────────────────────────┤
                                      │ [Linux 服务器节点 (可选)]          │
                                      │  redroid 弹性容器 + Ghidra sidecar │
                                      └───────────────────────────────────┘
```

### 2.1.1 `revlab-static` → `artex-runner` 运行配置

仓库提供管理员 profile `revlab/mcp-static/mcp-profiles.revlab.json`，与 `sandbox/mcp.go` 的 `MCPProfile` 字段一一对应：

```json
{
  "revlab-static": {
    "image": "artex-mcp-revlab-static:local",
    "command": "/usr/local/bin/python3",
    "args": ["/opt/revlab/mcp-static/server.py"],
    "env": {"XDG_CACHE_HOME": "/workspace/.revlab-cache"},
    "memory_mib": 2048
  }
}
```

`command` 必须是绝对路径；入口与 `Dockerfile.mcp-revlab-static` 的 `CMD ["python3", "/opt/revlab/mcp-static/server.py"]` 一致。`memory_mib=2048` 位于加载器允许的 128–32768 MiB 范围内，profile env 只声明非敏感缓存路径。

`docker-compose.revlab.yml` 已为 `artex-runner` 增加只读挂载和管理员环境变量：

```yaml
services:
  artex-runner:
    environment:
      ARTEX_MCP_PROFILES_FILE: ${ARTEX_MCP_PROFILES_FILE:-/etc/artex/mcp-profiles.revlab.json}
    volumes:
      - ./revlab/mcp-static/mcp-profiles.revlab.json:/etc/artex/mcp-profiles.revlab.json:ro
```

> **变量名以源码为准**：`cmd/artex-runner/main.go` 当前调用 `LoadMCPProfiles(os.Getenv("ARTEX_MCP_PROFILES_FILE"))`；仓库没有 `ARTEX_SANDBOX_MCP_PROFILES` 的读取逻辑，设置后者不会启用 profile。

`LoadMCPProfiles` 只打开并解析文件，不检查 mode/owner，也没有额外的 UID/GID 要求；runner 镜像默认以 root 运行。只读 bind mount 同时适用于 macOS Docker Desktop/Colima 与 Linux，挂载源文件保持管理员可读即可。缺失或非法文件会使 runner 启动失败，修改 profile 后必须重建 runner 服务。

```bash
# 在 runner 使用的同一个 Docker engine 中构建镜像
docker compose -f docker-compose.yml -f docker-compose.revlab.yml \
  --profile build-only build artex-mcp-revlab-static

# 桌面部署的完整叠加顺序
docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.revlab.yml up -d

# 校验三文件合并结果
docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.revlab.yml config >/dev/null
```

在 MCP 管理页注册 stdio server `revlab-static`，表单命令填 `/usr/local/bin/python3`、参数填 `/opt/revlab/mcp-static/server.py` 并绑定目标 Agent。沙箱开启时，同名 runner profile 才是实际执行配置，数据库表单不会覆盖镜像、命令、参数、env 或内存限制。

### 2.2 三端交付形态 (方案 B — 独立桌面壳 + Web UI)

| 端 | 交付物 | 职责 |
| --- | --- | --- |
| **Web UI 端** | ARTEX 现有 Next.js (`web/src/app/(main)/function/revlab/` + 任务详情 Tab) | 唯一前端源码；支持任意浏览器访问、宿主节点切换、调用图、实时投屏/接管、样本上传 |
| **macOS 桌面端** | `revlab/desktop/` (Tauri v2 → `.app` / `.dmg`) + 内嵌 `revlab-hostd` (`darwin/arm64`) | 双击即用原生窗口加载 Web UI；后台托管本机 `revlab-hostd`；菜单栏图标显示在线状态与探测到的 IDA/模拟器数量 |
| **Windows 桌面端** | `revlab/desktop/` (Tauri v2 → `.exe` / `.msi`) + 内嵌 `revlab-hostd.exe` (`windows/amd64`) | 同上；后台托管 Windows `revlab-hostd.exe`；系统托盘显示本机 IDA/x64dbg/雷电/MuMu 状态；也可无头纯守护模式接入局域网内的 ARTEX Server |

桌面 capability 仅允许固定 `revlab-hostd` sidecar，不开放任意 shell 命令。token 配置文件在 Unix 写入前设为 `0600`，状态 IPC 不返回 token；Rust 健康检查统一携带 Bearer token。关闭主窗口、托盘退出和应用退出均停止并回收 hostd；仅通过托盘切换窗口可见性时保留运行。

### 2.3 多主机协同与路径抽象

- **能力探测与路由 (`revlab/host.go`)**：每个 `revlab-hostd` 启动时按 OS build tags（`probe_darwin.go` / `probe_windows.go` / `probe_linux.go`）扫描本机工具路径、模拟器列表、已连设备并心跳上报 `revlab_hosts`。Server 按「在线 + 平台亲和度 + 必需工具」自动路由：
  - `.ipa` / Mach-O / ARM64 MuMu → **macOS 节点**；
  - `.exe` / `.dll` / `.sys` / `x64dbg` / 雷电模拟器 → **Windows 节点**；
  - APK / `.so` / IDA / Frida → 任意匹配在线节点（支持 UI 手动钉选）。
- **任务文件路径自动翻译**：LLM 工具参数**永远只传任务内相对路径**（如 `samples/target.apk`）。
  - 同机部署：`revlab-hostd` 直接映射到 `./data/tasks/<task_id>/...`；
  - 跨机部署（如 Mac 跑 Server、Windows 跑 `revlab-hostd`）：`revlab-hostd` 通过带签名的任务文件 API 拉取样本到本地缓存，完成后自动回传脱壳 DEX / patch APK / trace 日志，彻底消除 `skills/rea` 里手工换算容器/宿主路径的痛点。

---

## 3. 设计原则 — 低侵入 + 可平滑合并上游

| 约束 | 做法 | 为什么 |
| --- | --- | --- |
| 独立 Go 包 | 全部后端逻辑在 `revlab/` 与 `cmd/revlab-hostd/`，`server/` 仅留薄胶水 `server/revlab_routes.go` | 上游改 `server/` 时冲突面最小 |
| 独立迁移 | `revlab/store/migrations/*.sql` + `revlab_schema_migrations` 表，**不碰 `db/migrations/`** | 官方 `db/migrate_test.go` 强校验 `1..N` 连续编号 |
| 独立桌面壳目录 | Tauri v2 工程完全放在 `revlab/desktop/`，不改 `web/` 构建链 | 与上游前端构建解耦 |
| 独立 Compose 叠加 | `docker-compose.revlab.yml` + `Dockerfile.mcp-revlab-static` | 与 `docker-compose.ghidra.yml` 一致，默认不启用主栈零变化 |
| 可选环境变量开关 | `ARTEX_REVLAB_ENABLED` / `ARTEX_REVLAB_HOSTD_URL`，空值回落为未配置 | 不破坏现有自检 |
| 独立前端与 Skill | `web/src/app/(main)/function/revlab/`、`web/src/components/revlab/`、`skills/revlab-*` | 追加而非修改 |

---

## 4. 本机环境基线（已实地核验）与跨平台工具矩阵

### 4.1 已核验的 macOS 开发机本机家底（Apple Silicon ARM64）

以下工具已在当前机器实地验证存在，Phase 1 直接通过 `revlab-hostd` 一级纳管（无需放容器降级）：

| 类别 | 已核验路径 / 版本 | 接入方式 |
| --- | --- | --- |
| **IDA Pro 9.5** | `/Applications/IDA Professional 9.5.app`（`idat`、`libidalib.dylib`、`idapro-0.0.10` whl、`hexarm`；用户插件 `~/.idapro/plugins/{ida-mcp,assist}`；`uvx ida-mcp`） | `revlab-hostd` 默认启用：批处理走 `idalib`/`idat`，实时交互接 `ida-mcp` |
| **Ghidra (ARM64原生)** | `/Users/leo/Desktop/Open ReverseLab/tools/本机工具/06_兼容版本/ghidra_12.1.4_PUBLIC` + Homebrew `Ghidra 12.2` (`/opt/homebrew/opt/ghidra/libexec/support/analyzeHeadless`) | macOS 节点直调原生 ARM64 Ghidra；Linux 服务器回落 `docker-compose.ghidra.yml` |
| **Android 模拟器** | **MuMuPlayer Pro** (`/Applications/MuMuPlayer Pro.app`，含 `mumu-cli`/`mumutool`，当前在线 `127.0.0.1:26688` Android 12 arm64)；**Android AVD** 4 个 (`g1_play`/`n41probe`/`pixel_6`/`pixel_6_api35`) | `mumu` 为 macOS 默认 Provider，`avd` 次之 |
| **Android 工具链** | `adb 37.0.1`、`scrcpy 5.0.1`、`jadx 1.5.6` + `jadx-headless-mcp-0.7.1-all.jar`、`apktool 3.0.3`、`aapt2`/`apksigner`/`zipalign` (SDK build-tools 34/35)、NDK 30、`rea 6.8.0` | `revlab-hostd` 直接调用 + 复用现有 `rea` MCP |
| **Python 逆向环境** | `/Users/leo/.venvs/reverse315` (**Python 3.15**)：`frida 17.9.11`、`frida-tools 14.8.1`、`unicorn 2.1.4`、`capstone 5.0.9`、`androguard 4.1.4`、`apkInspector 1.3.7`、`uiautomator2 3.7.1`、`pyelftools 0.33`、`mitmproxy 12.3.1`、`scapy 2.8.0` | `revlab-hostd` 绑定该 venv 执行 Frida/Unicorn/uiautomator2 |
| **Native & 辅助** | `radare2 6.2.6 (r2)`、`YARA 4.6.0`、`UPX 5.3.0`、`LLVM/LLD 23.1.5`、`WABT`、`Hopper 6.6.1`、`Charles 5.1`、`NeverD` | `revlab-hostd` 自动探测 |
| **iOS / Apple 工具** | `Xcode 27.2` (`/Applications/Xcode.app`，含 `lldb`/`otool`/`nm`/`lipo`；注：完整 iOS 设备调试需终端执行一次 `xcodebuild -license accept`) | Tier 1 静态完整支持；动态待接越狱机/Corellium 激活 |

> **Python 3.15 / Frida 17 兼容策略**：`qiling`、`apkid`、`objection`、`blutter`、`Il2CppDumper` 等对老版本 Python/Frida 敏感的工具，**刻意留在平面 A 的 Python 3.12 `revlab-static` 沙箱容器中**，避免破坏本机健康的 `reverse315` 环境；Frida 17 脚本采用自带模板替代老旧 objection。

### 4.2 Windows 宿主机对等工具矩阵 (`revlab-hostd.exe`)

- **反编译/静态**：IDA Pro (`idat64.exe` / `idalib` / `ida-mcp`)、Ghidra、radare2/Rizin、YARA、UPX、PE 分析（LIEF/pefile）。
- **PE 动态调试**：**x64dbg**（经 x64dbg MCP/插件桥）、**WinDbg / CDB**（无头命令行脚本）。
- **Android 模拟器与动态**：**雷电模拟器** (`dnconsole.exe`)、**MuMu 12** (`MuMuManager.exe`)、Android AVD (`emulator.exe`)、`adb.exe`、`scrcpy.exe`、Frida / uiautomator2 / Unicorn。
- **USB 真机**：Android ADB、iOS 经 `pymobiledevice3` + iTunes `usbmuxd`。

---

## 5. 四阶段自动化工作流与原生底座复用

### 5.1 直接复用的 ARTEX 原生底座

| 逆向需求 | 复用的原生能力 | revlab 增量 |
| --- | --- | --- |
| 静态反编译 | `Dockerfile.mcp-rea` + `skills/rea` + `ghidra` sidecar | 叠加本机 IDA 9.5 / ARM64 Ghidra + `revlab-static` 容器 |
| 调用图渲染 | 前端已装 `@xyflow/react` + `@antv/g6` | `components/revlab/call-graph.tsx` 独立类型，不改 `web/src/lib/types.ts` |
| 实时画面+人工接管 | `server/sharedbrowser*.go` SSE 帧流 + Take over 交互 | `revlab/stream` 复刻同协议，画面源来自 `revlab-hostd` scrcpy/adb 异步流 |
| 流量取证 | `traffic/` MITM 代理(`:8788`, CA 在 `data/traffic/_ca/mitmproxy-ca-cert.pem`) + `evidence/store` | 按时间窗 + 目标 App 域名过滤后调 `evidence.Bind` |
| 任务规划与审批 | 原生 `Planner` + `Worker` + `intercept/` + `server/task_templates.go` | 逆向任务模板 + 分层审批规则 + 1 Planner Skill + 6 Worker Skills |
| Remote MCP | `docs/MCP-CONTAINERS.md:6` 原生 HTTP/SSE MCP 传输 | `revlab-hostd` 以 Remote HTTP/SSE MCP 注册，绕开 stdio 串行与断网限制 |

### 5.2 四阶段闭环

```text
┌ Phase 1 Static Triage ┐   ┌ Phase 2 Deep Static ┐   ┌ Phase 3 Dynamic ┐   ┌ Phase 4 Hybrid+Report ┐
│ 拆包/Manifest/PE头/    │   │ 调用图 Java↔JNI     │   │ 选Mac/Win节点    │   │ 动态命中回写调用图      │
│ 权限/端点/壳指纹       │──▶│ IDA 9.5 / Ghidra    │──▶│ Frida/LLDB/x64dbg│──▶│ 新类/端点反哺静态       │
│ → assets(app+endpoint) │   │ 去混淆 / 解VM / 模拟 │   │ UI遍历 / 抓包调试│   │ 验收对拍 → 证据报告     │
└───────────────────────┘   └─────────────────────┘   └─────────────────┘   └───────────────────────┘
        │                            │                        │
        └── 加壳(APKiD/cryptid)? ────┘     静态混淆受阻 ───────┘ → Planner 改派动态/模拟/解混淆 intent
```

### 5.2.1 五层行为与功能链路闭环（Planner + Worker 共同约束）

所有软件架构分析与授权安全评估任务都围绕同一个 `target_id` 建图，不能把各 Worker 的文本报告当作最终调用图：

1. **静态骨架**：Planner 首先调用 `revlab_callgraph_analyze_static(target_id)`，获取 `entry → app → bridge → native → sink` 五层初始骨架、行为热点与候选功能链路，再按缺口派发静态、原生、解混淆、模拟、动态或流量子任务。
2. **深度分析与即时回写**：每确认函数业务语义、跨层桥接边、反编译伪代码、动态入参/返回值或完整功能链路，Worker 立即调用 `revlab_callgraph_upsert(target_id, nodes, edges, flows)` 小批次回写，不等阶段结束。
3. **节点语义**：节点保留稳定 ID，并写中文 `semantic_name`、`summary`、`layer`、`behavior`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。`layer` 仅取 `entry|app|bridge|native|sink`；`behavior` 仅取 `memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`。动态样本必须脱敏，模拟证据不得冒充真机命中。
4. **功能切片**：`flows` 使用原生 `FeatureFlow` 结构（`id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，`title` 必填），关联入口、处理节点、跨层边、行为 Sink 与验证证据。没有 Native/Bridge 的真实短链路保持原样，不能为凑五层虚构节点。
5. **路径验证**：收尾调用 `revlab_callgraph_paths(target_id, from, to, max_depth, limit)`，从真实入口验证到关键行为 Sink 的有界路径。无路径时补真实缺边并复验；静态猜测、单次函数命中或孤立模拟输出均不等于完整链路已验证。

### 5.3 解混淆与解 VM 混淆流水线 (Deobfuscation & Devirtualization)

针对实战中最容易卡住自动化分析的各类混淆，框架按强度分三级自动匹配工具链：

| 混淆等级 | 典型形态 | 自动化解法与武器 | 产出 |
| --- | --- | --- | --- |
| **L1 符号/字符串/AST** | ProGuard/R8、DEX 字符串加密与反射、.NET 混淆、JS `obfuscator.io`/Webpack | `jadx --deobf`、`simplify`（Dalvik 虚拟执行还原 DEX 字符串与常量）、`de4dot`（.NET/Unity Mono）、`webcrack` + `synchrony`（JS/WebView/Electron AST 还原） | 可读源码/明文字符串与端点 |
| **L2 控制流与算术 (OLLVM/MBA)** | OLLVM `fla`（控制流平坦化）、`bcf`（虚假控制流）、`sub`、不透明谓词、MBA 表达式 | 首选本机 IDA 9.5 内置 **`goomba.dylib`** + **`d810-ng`** 在 Hex-Rays microcode 层直接去平坦化与 MBA 化简；残留复杂块交沙箱 **`angr` / `Triton` + `Z3`** 求解状态转移与不透明谓词，**`msynth`** 做 AST 级 MBA 合成化简 | 恢复真实 CFG 与干净伪代码 |
| **L3 VM / VMP 虚拟化** | VMProtect 3.x (x64)、移动端自研 ARM64 Native VMP、JS-VMP | **路线 A（结构化反虚拟化）**：先 dump 干净镜像、识别 `VMEnter`/`VMExit`；x64 VMP 3.x 走 Windows/Linux 节点 **`NoVmp` + `VTIL`**；ARM64/自研 VM 用 `Frida Stalker` / `Unidbg` 采集指令 trace → **`Triton` / `Miasm`** 污点+符号执行提纯 → 提升 LLVM IR 编译器优化还原核心算法。<br>**路线 B（工程速通）**：目标只需复现算法/校验输出而非源码级还原时，直接用 **`Unidbg`**（Android `.so` 全 JNI/syscall 模拟）或 **`Unicorn` / `Qiling`** 补环境黑盒跑通 | 还原后的核心算法 IR/伪代码，或可直接调用的等价模拟/对拍脚本 |

### 5.4 端到端闭环保障（如何做到“给一个任务，真正达到目的”）

仅堆叠工具会导致 Agent 遇到异常就放弃或产出“纸上谈兵”的报告，revlab 在编排策略层额外补齐五项实战闭环机制：

1. **抗对抗自动自愈（反调试 / 反 Frida / 反模拟器 / 签名校验）**：
   - 只要动态启动闪退或 Frida 断连，Worker 不得直接判失败，必须触发对抗排查阶梯：检测 `TracerPid`/`maps`/端口 `27042`/`svc` 内联检测/签名校验/root 检测 → 依次切换隐藏端口与反检测模板脚本 → 遇强内核/强 `svc` 反调试自动切 **`Unidbg` / `Unicorn`** 无设备模拟或无痕 patch 绕过。
2. **非 HTTP / 加密二进制协议覆盖**：
   - 针对不使用明文 HTTP 的 App/游戏（Protobuf / gRPC / WebSocket / 自定义 TCP·UDP / Flutter Cronet / mTLS），除 `:8788` 代理外，自动回退到 **Frida Hook `SSL_write`/`SSL_read`（含 `libflutter.so` BoringSSL）** 在加密前/解密后直抓明文，并支持提取 Protobuf schema 还原字段。
3. **硬性验收门槛（Verification-First Definition of Done）**：
   - Planner 在收敛结案前，必须按任务类型校验可机检的完成证据（严禁仅凭静态猜测结案）：
     - *算法/协议还原*：产出可独立运行的复现脚本，并与真机 / `Unidbg` / `Unicorn` 输出**多组输入对拍一致**；
     - *脱壳/解混淆*：产出可被 JADX / IDA 正常反编译的干净产物并通过可读性校验；
     - *逻辑验证/补丁方案*：在模拟器上实际运行并通过截图/日志/抓包确认目标状态已达成。
4. **卡死升级梯子 + 人机无缝接力（Escalation & Take-over）**：
   - 同一路线连续 2 轮无进展自动升级换轨（静态 → 去混淆/IDA → 动态 Frida trace → Unidbg 模拟）；
   - 遇到短信验证码、人机滑块、实名登录等必须人工介入的阻塞点，Agent 主动挂起并在 Web/Mac/Win 桌面端提醒「接管模拟器」，人工操作完成后点 Hand back，Agent 从原状态断点续跑。
5. **跨任务经验沉淀**：
   - 复用 ARTEX 原生 outcome/lessons 机制，把本次验证通过的脱壳参数、OLLVM 去平坦化脚本、SSL pinning 偏移、Unidbg 补环境桩沉淀为可复用模板，后续遇到同指纹样本直接提速。

---

## 6. 数据模型与双图映射（修正版）

严格遵守**不改 `db/migrations/`**，同时与原生双图真实打通：

1. **原生 `assets` 表（受 SQL `CHECK` 约束，仅允许 `root_domain/ip/subdomain/app/service/endpoint`）**：
   - 每个被分析 APK / IPA / PE 样本映射为一条 **`assets(type='app')`**（`bundle_id` 存包名/Bundle ID，`app_name` 存应用名，`extra` JSONB 存 `sha256`、`platform`、`target_kind`、`revlab_target_id`）；
   - 静态/动态提取出的后端 API 写入 **`assets(type='endpoint')`**，自动进入 ARTEX 原生 Web/API 渗透视野。
2. **原生 `exploration_nodes` 表（`begin/goal/intent/fact/finding/hint/digest`）**：
   - Planner 派发逆向 `intent`，Worker 产出 `fact`（如“发现 JNI 校验函数 `0x14a20`”）与 `finding`（附 `evidence.Bind` 抓包/trace 证据）。
3. **`revlab/store` 独立表（走 `revlab_schema_migrations`）**：
   - `revlab_hosts`：已注册的 Mac / Windows / Linux 宿主机节点、OS/Arch、探测到的工具与模拟器、在线心跳；
   - `revlab_targets`：样本元数据（关联 `task_id`、`asset_id`、`sha256`、壳/混淆状态）；
   - `revlab_entities`：逆向细粒度实体（`component` / `permission` / `native_lib` / `packer` / `sdk` / `pe_section`）；
   - `revlab_callgraph_nodes` & `revlab_callgraph_edges`：静态边 + 动态 Frida/LLDB/x64dbg 命中次数、首次命中时间、参数快照；
   - `revlab_device_sessions`：模拟器/真机租约与投屏控制权状态（Agent vs Operator Take-over）。

---

## 7. 组件目录结构

```text
revlab/                                 # 独立 Go 包 (仅 stdlib，核心领域与路由)
  revlab.go                             # Target / Platform(含Windows/macOS) / Phase / TargetKind
  host.go                               # HostNode / ExecutionPlane / ToolApprovalTier / SelectHost路由
  toolkit.go                            # 全平台武器库目录 Catalog() + 按平面/OS/审批分级查询
  store/migrations/*.sql                # 独立迁移 + revlab_schema_migrations 表
  hostd/                                # 宿主机桥接逻辑 (probe_{darwin,windows,linux}.go)
  emulator/                             # 跨平台 Provider: mumu / ldplayer / avd / redroid / corellium
  stream/                               # 异步投屏帧流 Hub (复刻 sharedbrowser SSE 协议)
  callgraph/                            # 动静合并调用图模型
  desktop/                              # Tauri v2 桌面壳 (macOS .app/.dmg + Windows .exe/.msi)
  docs/REVLAB-DESIGN.md                 # 本设计文档

cmd/revlab-hostd/                       # 跨平台宿主机守护进程入口 (GOOS=darwin/windows/linux)
server/revlab_routes.go                 # 薄胶水: 路由注册 + hostd/stream/store 生命周期
Dockerfile.mcp-revlab-static            # 平面 A: 纯离线静态/模拟沙箱 MCP (Python 3.12)
docker-compose.revlab.yml               # 可选 overlay: 启用 revlab-static + (Linux可选)redroid
web/src/app/(main)/function/revlab/     # Web UI 独立页面 (Host管理 / 模拟器投屏 / 调用图)
web/src/components/revlab/              # 调用图(@xyflow/react + @antv/g6) / 投屏画布组件
skills/revlab-*/SKILL.md                # 1个 Planner 策略 Skill + 6个 Worker 执行 Skill
knowledge/data/{mastg,masvs}.json       # OWASP MASTG / MASVS 知识包
scripts/sync-upstream.sh                # 上游同步脚本
```

---

## 8. 设备中心 API、投屏接管与 `:8788` 流量取证

### 8.1 ARTEX Server 设备中心（ARTEX 登录会话）

| API | 真实请求契约 |
| --- | --- |
| `GET /api/revlab/devices` | 聚合各 host 的设备，返回 `id`, `host_id`, `online`, `control` 等 |
| `POST /api/revlab/devices/{id}/control` | body `host_id`, `action=take/release/start/stop/screenshot`，可选 `lease_seconds`, `reason`；Take over 用 `take`，Hand back 用 `release`，没有 `agent` action |
| `POST /api/revlab/devices/{id}/input` | body `host_id`, `action=tap/swipe/text/keyevent` 与坐标/`text`/`keycode`；兼容 UI 的 `kind=key` 和 swipe `x1/y1` 起点 |
| `POST /api/revlab/devices/{id}/proxy` | body `host_id`, `enable`；转发 hostd 设置/清理 `127.0.0.1:8788` |
| `GET /api/revlab/devices/{id}/stream?host_id=<host_id>` | 会话鉴权 SSE，Server 与 hostd 建桥后向 `<canvas>` 提供 PNG 帧 |

### 8.2 hostd 直连（Bearer hostd token）

- `GET /health`：健康与快照；桌面 Rust 端总是发送 `Authorization: Bearer <token>`，兼容启用鉴权的部署。
- `GET /v1/probe`, `GET /v1/devices`：能力刷新与实时设备列表。
- `POST /v1/devices/{id}/input`：`action=tap/swipe/text/keyevent`，字段 `x`, `y`, `x2`, `y2`, `duration_ms`, `text`, `keycode`。
- `GET /v1/devices/{id}/screenshot`：PNG；`GET /v1/devices/{id}/stream?interval_ms=100..5000`：SSE 帧流。
- `POST /v1/devices/{id}/proxy`：`action=set/clear`，set 使用 `host`+`port` 或 `proxy`。
- `POST /v1/workspace/sync`：`task_id`, `rel_path`, `content_base64`，可选 `sha256`。
- `POST /mcp`, `DELETE /mcp`：Streamable HTTP MCP。

### 8.3 流量取证边界

- 代理地址：本机 MuMu / AVD 指向 `127.0.0.1:8788`（AVD 内部 `10.0.2.2:8788`），CA 证书取自 ARTEX `data/traffic/_ca/mitmproxy-ca-cert.pem`，也可经 `GET /api/revlab/proxy/ca.pem` 下载。
- CA 安装与 SSL pinning 绕过属于设备变更；当前没有专用 CA 部署或 SSL 脚本 MCP 工具，需操作员或经审批的任务 Frida 脚本完成。
- `:8788` 为全局代理，绑证 (`evidence.Bind`) 时必须按**任务动态运行时间窗 + 样本静态/动态提取的域名白名单**过滤，剔除系统心跳与无关任务流量。

---

## 9. 安全 · 分层审批 · 隔离

核查 [intercept/intercept.go](file:///Users/leo/Desktop/ARTEX/intercept/intercept.go#L446-L454)：`defaultEnabledTools` 默认拦截 `ExecuteExtraTool`（所有 MCP/deferred 工具均经过）。为避免自动化流程被只读查询弹窗卡死，revlab 按 `ToolApprovalTier` 严格分层：

| 分级 | 真实工具 | 实际能力 | 推荐默认策略 |
| --- | --- | --- | --- |
| `read_only` | 8 个 `revlab_static_*` 沙箱工具；hostd `revlab_host_probe`, `revlab_static_triage`, `revlab_ida_analyze`, `revlab_ghidra_analyze`, `revlab_deobf_run`, `revlab_emulate_unicorn`, `revlab_device_read` | 查壳、反编译、MBA/CFG 分诊、ARM64 片段模拟、设备/包/Activity/logcat 读取 | 默认 `allow`（不打断自动循环） |
| `mutating` | `revlab_device_exec`, `revlab_frida_run`, `revlab_dbg_exec` | 安装/启动/端口转发、任务 Frida 脚本、LLDB 批命令 | 默认 `ask`（走原生 `intercept/` 人工审批 + 审计留痕） |

原生 `revlab_callgraph_paths` 是只读图查询；`revlab_callgraph_analyze_static` 会提取并合并持久化静态骨架，`revlab_callgraph_upsert` 写当前任务的语义、边与功能切片。后两者只变更任务图数据，不变更目标设备或样本，但仍须保留真实证据与审计信息。

当前没有专用 dexdump、iOS dump、补丁重签、调试写入、模拟器启停、Unidbg、Qiling、x64dbg/WinDbg MCP 工具；这些能力不得靠通配符名称假定存在。设备截图/输入/投屏使用第 8 节 REST API，不是 `revlab_device_read` 的 action。

- 仅分析**授权范围内**样本（沿用 `skills/ghidra` 边界）；
- `revlab-hostd` 与 ARTEX Server 之间使用独立 Bearer Token 鉴权，桌面端默认仅监听 `127.0.0.1`（跨机部署时走显式绑定 IP + TLS/WireGuard）。
- Server 连接本机/私网 Remote HTTP MCP 时显式设置 `ARTEX_MCP_ALLOW_LOCAL=1`；`docker-compose.revlab.yml` 已为 `artex` 服务提供默认值。该变量属于 Server，不属于任务容器或桌面 IPC。
- `revlab_ida_analyze` 仅在 hostd 环境设置 `REVLAB_IDA_PATH=/path/to/idat`（或 Windows 对应 `idat64`）后启用；未配置返回 `unconfigured`，不得写成调用失败或已自动发现授权 IDA。

---

## 10. Skills 精简分层 (`skills/revlab-*`)

原生 `server/assembly.go` 仅加载 DB 中显式绑定给对应 Agent 的 skill，且只向系统提示词注入名称索引。为避免碎片化稀释路由准确度，收敛为 **1 Planner + 6 Worker**（复用现有 `rea`、`ghidra`）：

| Skill | 绑定角色 | `mcps:` 门控 | 职责 |
| --- | --- | --- | --- |
| `revlab-hybrid-orchestrator` | **`planner`** | 无（ARTEX 原生调用图工具 + 只读探索图、派 `intent`） | 逆向总控状态机：五层静态骨架、完成谓词与硬验收门槛、即时 upsert/FeatureFlow、paths 验证、先静后动、卡死升级换轨、多主机路由决策 |
| `revlab-mobile-static` | **`worker`** | `revlab-static`, `rea` | APK/IPA 拆包、清单/权限/entitlements、APKiD 查壳、JADX/Androguard 调用图、资产入库 |
| `revlab-native-re` | **`worker`** | `revlab-hostd`, `ghidra` | 本机 IDA Pro 9.5 (`idalib`/`idat`/`ida-mcp`)、ARM64 Ghidra、r2、YARA、JNI/Swift/PE 跨层分析 |
| `revlab-deobfuscate-vm` | **`worker`** | `revlab-static`, `revlab-hostd` | L1/L2/L3 解混淆与解 VM：goomba/d810-ng/angr/msynth/Z3 去 OLLVM 与 MBA，NoVmp/VTIL/Triton/Miasm 反虚拟化，Simplify/de4dot/webcrack 还原 |
| `revlab-emulate` | **`worker`** | `revlab-static`, `revlab-hostd` | Unidbg（Android/iOS `.so` 全环境模拟）、Unicorn、Qiling 片段模拟取值与算法对拍 |
| `revlab-dynamic-debug` | **`worker`** | `revlab-hostd` | MuMu/雷电/AVD/真机操控、Frida 17 脚本注入与 Stalker 回写、反调试/反检测自愈、LLDB/x64dbg/WinDbg 调试、uiautomator2 |
| `revlab-unpack-traffic` | **`worker`** | `revlab-static`, `revlab-hostd` | frida-dexdump/frida-ios-dump/Blutter/Il2CppDumper/UPX 脱壳还原、`:8788` 代理+CA+非 HTTP SSL_write 抓包绑证、patch 重签 |

同时在 `server/task_templates.go` 增加**逆向任务模板**（如「APK 漏洞/逻辑逆向」「Native/PE 二进制分析」），创建任务时自动附带样本上传提示并关闭无关的 Web 路由穷举预期。

---

## 11. 知识库扩展

按 [knowledge/knowledge.go](file:///Users/leo/Desktop/ARTEX/knowledge/knowledge.go#L21-L29) 现有 `Entry` 结构新增：
- `knowledge/data/mastg.json`（OWASP MASTG 测试用例）
- `knowledge/data/masvs.json`（OWASP MASVS 控制项 L1/L2/R）

由 `scripts/knowledge/build.py` 生成（带 `license`/`retrieved_at`），并同步更新三处：
1. `knowledge/knowledge.go:16` `//go:embed` 追加两个文件；
2. `knowledge/knowledge.go:73` `Load()` 的 source 列表追加 `"mastg", "masvs"`；
3. `agent/knowledge_tool.go:16-18` 工具描述追加 `mastg`/`masvs`，否则模型不会调用。

---

## 12. 分阶段里程碑

- **Phase 0（当前阶段，设计 + 独立包骨架）**：本 v2 设计文档 + `revlab/` 独立包（领域模型、Host 能力路由、全平台武器库目录、单元测试）+ `go test -race ./revlab/...` 全绿，主栈零修改。
- **Phase 1（宿主守护 + 实时投屏 + 样本上传）**：实现 `cmd/revlab-hostd/`（macOS ARM64 + Windows amd64 交叉编译，自动探测 IDA 9.5 / MuMu / AVD / x64dbg / 雷电 / Frida）+ `server/revlab_routes.go` + 模拟器实时投屏 SSE & Take over/Hand back + 任务样本上传 + `:8788` CA 部署。
- **Phase 2（双平面 MCP 工具链 + 调用图）**：上线 `Dockerfile.mcp-revlab-static` + `revlab-hostd` Remote HTTP/SSE MCP（IDA/Ghidra/Frida/Unicorn/x64dbg）+ 调用图可视化（`@xyflow/react` 小图 + `@antv/g6` 大图）+ 分层审批规则。
- **Phase 3（自动编排 + 知识库 + 三端桌面打包）**：落地 1+6 Skills、逆向任务模板、MASTG/MASVS 知识库；构建 `revlab/desktop/` Tauri v2 壳，产出 macOS `.dmg` 与 Windows `.msi` 安装包。

---

## 附录 A — 真实接线点清单 (Wiring Points，已逐行核对)

与上游 `main` 产生接触的**全部 6 处轻量锚点**（均 additive，其余全部为全新独立文件/目录）：

| # | 原生位置 | 改动内容 | 阶段 |
| --- | --- | --- | --- |
| **A1** | [server/server.go](file:///Users/leo/Desktop/ARTEX/server/server.go) (`apiRoutes()` + 初始化/关闭) | `s.initRevlab()`、`s.registerRevlabRoutes(mux)`、`s.closeRevlab()`（共 3 行），其余全部在 `server/revlab_routes.go` | Phase 1 |
| **A2** | [knowledge/knowledge.go](file:///Users/leo/Desktop/ARTEX/knowledge/knowledge.go#L16) & [L73](file:///Users/leo/Desktop/ARTEX/knowledge/knowledge.go#L73) | `//go:embed` 与 `Load()` 列表追加 `mastg`、`masvs`（共 2 行） | Phase 3 |
| **A3** | [agent/knowledge_tool.go](file:///Users/leo/Desktop/ARTEX/agent/knowledge_tool.go#L16-L18) | 工具 description 与 `source` 参数说明补充 `mastg`、`masvs`（2 行） | Phase 3 |
| **A4** | [web/src/navigation/sidebar/sidebar-items.ts](file:///Users/leo/Desktop/ARTEX/web/src/navigation/sidebar/sidebar-items.ts#L93) | 侧边栏追加 1 项 `RevLab`（同 `Browser` 模式） | Phase 1 |
| **A5** | `web/src/app/(main)/function/tasks/detail/` | 任务详情页挂载「调用图」与「模拟器画面」Tab（薄入口，组件本体在 `components/revlab/`） | Phase 1/2 |
| **A6** | [server/task_templates.go](file:///Users/leo/Desktop/ARTEX/server/task_templates.go) | 追加内置逆向任务模板（可选，也可由 `revlab` 启动时 seed） | Phase 3 |

零修改复用的原生模块：
- **SSE 投屏协议**：复刻 [server/sharedbrowser_api.go](file:///Users/leo/Desktop/ARTEX/server/sharedbrowser_api.go#L147)（`text/event-stream` + 20s `: ping` + `SetWriteDeadline(time.Time{})`）；
- **证据绑定**：直调 `evidence/store.go` `Record()` / `Bind()`；
- **审批门禁**：直走 [intercept/intercept.go](file:///Users/leo/Desktop/ARTEX/intercept/intercept.go#L446-L454) `ExecuteExtraTool` 拦截 + 按工具前缀预置 `allow`/`ask` 规则；
- **权限**：统一 `perm.Authenticated`（`server/perm/perm.go:14`）；
- **Remote MCP**：通过 MCP 管理页注册 `revlab-hostd`（HTTP/SSE）和 `revlab-static`（stdio 容器），后端零代码侵入；
- **桌面壳**：`revlab/desktop/` 完全独立于 `web/`。

---

## 附录 B — Planner vs Worker 协作决策模型（示例工作流）

**核心架构对齐**：ARTEX 的编排是**双角色协作**而非单一循环：
- **`Planner`**（[agent/planner.go](file:///Users/leo/Desktop/ARTEX/agent/planner.go#L24-L28)）：事件驱动，读探索图与资产图，判断目标是否达成，向 frontier 派发 `intent`。它**不直接调 Frida/IDA**，而是加载 `revlab-hybrid-orchestrator` skill 决定“下一轮派什么 intent”。
- **`Worker`**（[agent/worker.go](file:///Users/leo/Desktop/ARTEX/agent/worker.go)）：认领 `intent`，解锁对应执行 skill（`revlab-mobile-static` / `revlab-native-re` / `revlab-dynamic-debug` 等）调用 `revlab-static` / `revlab-hostd` 工具，把结果写回 `fact`、`finding`、`assets` 和 `revlab_callgraph`。

### B1. 示例：`输入 = samples/app.apk，目标 = 绕过客户端 VIP 校验（授权测试）`

1. **Goal 分解**：归一为可验证完成谓词 →「产出经动态验证、能让 VIP 校验恒通过的方案（Frida 脚本或重签 patch）与证据链」。
2. **Round 1（Planner → Worker `revlab-mobile-static`）**：
   - APKiD 查壳 + apktool/aapt2 拆包 + 资产入库(`assets.type='app'`)；
   - 回写 `fact`：「加壳 + ollvm 混淆 + 含 `libcheck.so`」。
3. **Round 2（Planner 识别 `is_packed` → 派脱壳 intent 给 Worker `revlab-unpack-traffic`）**：
   - `SelectHost` 路由到在线 macOS 节点的 MuMuPlayer Pro；
   - 操作员提供任务内 dexdump Frida 脚本 → `revlab_frida_run(device_id, target, task_id, script_rel_path, timeout_sec)` 触发 `intercept` 审批 → 批准后执行并回存真实 DEX；当前没有专用 dexdump MCP 工具。
4. **Round 3（Planner → Worker `revlab-mobile-static`）**：
   - `rea`(JADX) 分析真实 DEX，定位混淆方法 `a.b.c.d()` 调用 `native` 方法 `Java_a_b_check`，静态逻辑不可读 → 回写 `fact`：「静态受阻，涉及 `libcheck.so`」。
5. **Round 4（Planner 见静态受阻 → 并行派动态确认 + Native 反编译）**：
   - Worker A（`revlab-dynamic-debug`）：Frida 17 trace + uiautomator2 点 VIP 入口，确认运行时命中 `a.b.c.d() -> Java_a_b_check`，命中边回写调用图高亮；
   - Worker B（`revlab-native-re`）：路由到本机 **IDA Pro 9.5**（`idalib`/`ida-mcp`）反编译 `Java_a_b_check`，确认是离线设备 ID HMAC 比对。
6. **Round 5（Planner → Worker `revlab-emulate`）**：
   - Unicorn 2.1.4 片段模拟 `Java_a_b_check`，验证返回值语义（1=VIP, 0=非）。
7. **Round 6（Planner → Worker `revlab-dynamic-debug` + `revlab-unpack-traffic`）**：
   - Frida hook 强制返回 1（过审批）→ uiautomator2 进 VIP 页截图验证解锁 → 产出 Frida 脚本 + patch 重签 APK → `:8788` 抓包滤噪后 `evidence.Bind` → 按 `MASVS-RESILIENCE` 归类出报告。
8. **收敛**：Planner 验证完成谓词满足，结束任务。

---

## 附录 C — 当前 21 个工具契约与验收（10 hostd + 8 static + 3 原生）

### C1. hostd：10 个工具

hostd 样本参数为 `task_id` + `rel_path`，不要与静态沙箱的 `path` 混用。

| 工具 | 参数 |
| --- | --- |
| `revlab_host_probe` | 可选 `refresh` |
| `revlab_static_triage` | `task_id`, `rel_path` |
| `revlab_ida_analyze` | `task_id`, `rel_path`，可选任务内 `script`；需 `REVLAB_IDA_PATH` |
| `revlab_ghidra_analyze` | `task_id`, `rel_path` |
| `revlab_deobf_run` | `task_id`, `rel_path`，可选 `engine=auto/r2/yara/sandbox_hint` |
| `revlab_emulate_unicorn` | `task_id`, `rel_path`，可选字符串 `offset`, `stop`, `vectors`；vectors 是 JSON 数组字符串 |
| `revlab_device_read` | `action=list/packages/top_activity/logcat`；非 list 需 `device_id` |
| `revlab_device_exec` | `device_id`, `action=install/launch/forward`；按 action 分别传 `task_id`+`rel_path`、`package`+可选 `activity`、`local`+`remote` |
| `revlab_frida_run` | `device_id`, `target`, `task_id`, `script_rel_path`，可选 `timeout_sec=1..60` |
| `revlab_dbg_exec` | `task_id`, `rel_path`, `commands`（1–20 条 LLDB 命令） |

### C2. revlab-static：8 个工具

| 工具 | 必填 | 可选 |
| --- | --- | --- |
| `revlab_static_apk_triage` | `path` | `run_external_tools`, `max_entries`, `scan_secrets` |
| `revlab_static_ios_triage` | `path` | `run_external_tools`, `scan_secrets` |
| `revlab_static_binary_info` | `path` | `max_symbols`, `scan_crypto` |
| `revlab_static_callgraph` | `path` | `package_filter`, `max_nodes`, `max_edges`, `include_external` |
| `revlab_static_deobf_mba` | `expression` | `bit_width`, `variables`, `candidates`, `verify_truth_table` |
| `revlab_static_deobf_dex_js` | `path` | `mode`, `tool`, `timeout` |
| `revlab_static_deobf_symbolic` | `path`, `function_addr` | `engine`, `max_blocks`, `check_opaque_predicates` |
| `revlab_static_unpack_framework` | `path` | `framework`, `metadata_path`, `max_symbols` |

只有三个仓库脚本模板可供 Skills 引用：`revlab/scripts/ida/batch_export_callgraph.py`、`revlab/scripts/frida/method_trace_callgraph.js`、`revlab/scripts/emulate/unicorn_arm64_template.py`。其他脚本必须显式作为任务文件提供。

### C3. ARTEX 原生调用图：3 个工具

这三个工具使用 RevLab `target_id`，不使用 hostd 的 `task_id` + `rel_path`，也不使用静态沙箱的文件 `path`。它们经 `hostTools` 暴露但默认绑定 `auto`；要让本 Skill 闭环生效，还须在 ARTEX 工具管理中把三个工具显式绑定给 `planner` 和对应 RevLab Worker Agent，不能只依赖 `mcps:` frontmatter。

| 工具 | 参数 | 闭环职责 |
| --- | --- | --- |
| `revlab_callgraph_analyze_static` | `target_id` | 生成/读取初始五层静态骨架、行为热点与候选功能链路 |
| `revlab_callgraph_upsert` | `target_id`, `nodes`, `edges`, `flows` | 实时写回中文语义、五层分类、十类行为、进程域、静态/动态证据、伪代码和 `FeatureFlow` 功能切片 |
| `revlab_callgraph_paths` | `target_id`, `from`, `to`, `max_depth`, `limit` | 有界验证真实入口到关键行为 Sink 的完整路径 |

`revlab_callgraph_analyze_static` 与 `revlab_callgraph_upsert` 在无数据库兼容模式还接受可选整数 `task_id`；正常任务只需表内参数。`nodes` 的语义字段为 `semantic_name`, `summary`, `layer`, `behavior`, `process_zone`, `static_evidence`, `pseudocode`, `trace_samples`；upsert 边使用真实 `source`, `target`, `kind`。`flows` 元素遵循原生 `FeatureFlow` schema：`id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，其中 `title` 必填；Skills 不得臆造额外工具或元素字段。

### C4. 快速验收

```bash
# 静态 MCP：协议、路径隔离、畸形/超大输入、子进程输出与超时
python3 -m unittest discover -s revlab/mcp-static -v

# 静态 MCP 工具目录
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | python3 revlab/mcp-static/server.py

# Shell 脚本语法
bash -n scripts/sync-upstream.sh scripts/build-revlab-desktop.sh

# hostd 鉴权与真实工具目录（token 由操作员安全注入）
curl -fsS -H "Authorization: Bearer $REVLAB_HOSTD_TOKEN" \
  http://127.0.0.1:9100/health
curl -fsS -H "Authorization: Bearer $REVLAB_HOSTD_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  http://127.0.0.1:9100/mcp
```

桌面端另检查：Unix `config.json` 权限为 `0600`；页面可读取带鉴权的健康状态；记录 sidecar PID 后关闭主窗口，确认该 PID 退出并被回收。具备 Rust 工具链时运行 `cd revlab/desktop/src-tauri && cargo fmt --check && cargo check`。

---

## Sources
- OWASP MASTG / MASVS: https://mas.owasp.org
- ARTEX Task-scoped MCP 规范: [docs/MCP-CONTAINERS.md](file:///Users/leo/Desktop/ARTEX/docs/MCP-CONTAINERS.md)
- ARTEX Ghidra Sidecar 模式: [docker-compose.ghidra.yml](file:///Users/leo/Desktop/ARTEX/docker-compose.ghidra.yml) · [agent/tools_ghidra.go](file:///Users/leo/Desktop/ARTEX/agent/tools_ghidra.go)
- ARTEX Shared Browser SSE 模式: [server/sharedbrowser_api.go](file:///Users/leo/Desktop/ARTEX/server/sharedbrowser_api.go)
- Tauri v2 Sidecar 托管模式: https://v2.tauri.app/develop/sidecar/
