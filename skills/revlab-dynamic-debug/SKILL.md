---
name: revlab-dynamic-debug
description: "Dynamic instrumentation and bounded debugging via revlab-hostd. Covers Android device discovery, package/activity/logcat reads, approved APK install/launch/port-forward, Frida 17 task-script execution, LLDB batch inspection, device-center input/stream APIs, anti-debug diagnosis, and human Take-over collaboration."
mcps: revlab-hostd
---

# revlab-dynamic-debug (动态调试、Frida 17 追踪与抗对抗自愈)

本 Skill 通过 `revlab-hostd` 驱动在线宿主机（macOS / Windows / Linux）上的模拟器、USB 真机与原生调试器，完成运行时 Hook、调用图回写、UI 自动化触发与反调试自愈。

**审批与安全红线**：
- `revlab_device_read` 是只读工具：`action=list` 时可省略 `device_id`；`packages`、`top_activity`、`logcat` 必须传 `device_id`。截图、输入和投屏走设备中心 REST API，不是该 MCP 工具的 action。
- `revlab_device_exec`、`revlab_frida_run`、`revlab_dbg_exec` 均按变更操作经 **`intercept` 人工审批**。当前没有专用模拟器启停、内存写入或补丁 MCP 工具，审批拒绝时立即停手并回报 Planner，绝不尝试绕过。
- 仅操作授权目标应用与受控测试设备；hostd 样本使用 `task_id` + `rel_path`，Frida 脚本使用 `task_id` + `script_rel_path`。

---

## 0. 动态证据与五层调用图实时回写（必须）

1. 从 `target_id` 和 Planner 的静态骨架开始；先调 `revlab_callgraph_summary(target_id)` 检查已有图，仅当尚未建图时才调 `revlab_callgraph_analyze_static`（`target_id`；无数据库兼容模式可额外 `task_id`）。动态任务必须针对指定入口、候选桥接边和行为 Sink，不做无目标全进程追踪。
2. 每确认一个运行时函数语义、跨层边、脱敏入参/返回值或完整功能链路，立即调 `revlab_callgraph_upsert`（`target_id`, `nodes`, `edges`, `flows`；无数据库兼容模式可额外 `task_id`），不得等 Frida/LLDB 会话结束。原始命中 REST 回写不能替代这次语义与 `FeatureFlow` 回写。
3. `nodes` 保留静态骨架稳定 `id`，更新中文 `semantic_name`、中文 `summary`、`layer`、`behavior`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。`trace_samples` 记录时间窗、设备/模拟环境、命中次数及脱敏参数/返回值；密钥、令牌、隐私数据不得原文入库。`behavior` 仅用 `memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`。
4. 动态边使用真实 `source`, `target`, `kind` 并附运行时证据；运行时新类、反射目标和 Native 地址要关联静态位点或明确标为仅动态发现。完整链路写原生 `FeatureFlow` 结构的 `flows`（字段为 `id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，`title` 必填），串联真实入口、已命中边和 Sink。
5. 每个关键场景结束调 `revlab_callgraph_paths`（`target_id`, `from`, `to`, `max_depth`, `limit`）验证入口到 Sink；无路径时检查未命中分支和缺失桥接边，继续取证或如实报告阻塞，不把单次函数命中等同于完整链路。

## 1. 多端设备与模拟器管理

先调用 `revlab_host_probe({"refresh":true})` 与 `revlab_device_read({"action":"list"})`，优先复用已启动的健康设备。当前 MCP 只能安装、启动已装应用和转发端口，不能创建/启停模拟器：

- 安装：`revlab_device_exec` 传 `device_id`, `action="install"`, `task_id`, `rel_path`；
- 启动：传 `device_id`, `action="launch"`, `package`，可选 `activity`；
- 转发：传 `device_id`, `action="forward"`, `local`, `remote`（如 `tcp:8788`）。
- **macOS (`darwin/arm64`)**：首选 **MuMuPlayer Pro**（ARM64 原生、可写 rootfs、预装/易推系统 CA 与 `frida-server`），次选本机 **Android AVD**；iOS 动态仅在接入越狱 USB 真机（`pymobiledevice3`）或 Corellium 时启用。
- **Windows (`windows/amd64`)**：Android 首选 **雷电模拟器 (`dnconsole`)** / **MuMu 12 (`MuMuManager`)**，次选 AVD；Windows PE 动态调试使用 **`x64dbg`** 或无头 **`WinDbg` / `CDB`**。
- **Linux**：使用 `redroid` 容器化 Android 或连接本地设备。

**启动前健康检查**：
1. 确认设备 ABI（`arm64-v8a` vs `x86_64`）与目标 APK 的 `lib/` 匹配（含纯 ARM64 `.so` 的样本必须跑 ARM64 模拟器或带转译的 MuMu/雷电）。
2. 确认宿主 Frida 版本（如本机 `reverse315` 为 **Frida 17.9.11**）与设备端 `frida-server` 主版本一致；`revlab-hostd` 已支持**自动检查并拉起设备端 `frida-server`**（通过 ARTEX Server `POST /api/revlab/devices/{id}/frida/ensure`，代理至 hostd `POST /v1/devices/{id}/frida/ensure`，幂等且支持可选 `auto_download`），无需每次手动 `adb shell` 启动后再做动态分析。

---

## 2. Frida 17 Hook 与调用图回写规范

**一键动态追踪与自动回写（ARTEX Server + `revlab-hostd`）**：
- `revlab-hostd` 已原生支持**自动启动 `frida-server`** 与**一键动态追踪**（`POST /v1/devices/{id}/frida/ensure`、`POST /v1/devices/{id}/frida/trace`）。
- 通过 ARTEX Server 调用 `POST /api/revlab/targets/{id}/dynamic-trace`（支持空 `{}` 零配置，或传 `host_id`、`device_id`、`package`、`duration_sec`、`launch_if_stopped`）即可全自动完成：自动选取已绑定或在线 Android 设备 → 自动识别包名 → 从目标调用图优先抽取最多 64 个高价值节点（`entry`/`bridge`/`sink`/`native`/`app`）→ 确保 `frida-server` 就绪并在进程未运行时拉起应用 → 执行有界采样追踪 → **自动回写节点 `hit_count` 与脱敏 `trace_samples` 到目标调用图**（刷新调用图并勾选「仅看动态命中」立即可见）。
- 如需自定义深度 Hook 脚本，仍使用下方 MCP 入口：

当前唯一 Frida MCP 入口是：

```json
{
  "device_id": "<在线设备 ID>",
  "target": "<已运行的授权包名或 PID>",
  "task_id": "<任务 ID>",
  "script_rel_path": "work/frida/method_trace_callgraph.js",
  "timeout_sec": 15
}
```

将它作为 `revlab_frida_run` 的参数。`timeout_sec` 有效自定义范围为 1–60；包名目标使用 `frida -D <device_id> -N <package> -l <script> -q`，数字 PID 目标使用 `-p <pid>`，因此是 **attach 已运行进程**，不是 spawn，也不会自动调用脚本的 RPC 配置函数。

本机 Mach-O/ELF 的只读 Native Frida 跟踪走 ARTEX Server `POST /api/revlab/targets/{id}/runtime-observations/native-frida`，由 hostd `POST /v1/native/frida/trace` 执行；请求必须选择当前目标图中的节点并明确 `setup_consent`。Server 要求运行中可执行文件 SHA-256 与当前 Target 完全一致。`POST .../{observation_id}/native-restore` 是显式确认后的“重启并再次跟踪”恢复操作，保存旧/新进程实例和恢复跟踪结果；它不是通用进程修改或 spawn 接口。iOS 真机、Windows CDB 实机和未配置的 Unidbg 仍按实际能力显示 `not_run` 或 `unsupported`，不得用这些 Native 结果代替。

- **方法与 Native 导出追踪**：复制仓库模板 `revlab/scripts/frida/method_trace_callgraph.js` 到上述任务路径，在运行前编辑 `config.targetClasses`（精确 Java 类名数组）和 `config.targetExports`（`{"module":"...","name":"..."}` 项）。模板不支持方法正则、`module+offset` 或自动捕获 `RegisterNatives`，需要这些能力时必须自行扩展任务脚本。
- 模板事件字段是 `src_id`、`dst_id`、`kind`、`sample_args`、`timestamp_ms`。按 `POST /api/revlab/targets/{id}/callgraph/hits` 的真实请求契约回写，不要把事件字段改名。
- 动态发现的新类、反射目标或运行时 URL/端点，写入 `record_fact` 与 `assets(type='endpoint')` 反哺静态阶段。
- **精细 Stalker 指令追踪**：仓库未提供 Stalker 模板；如需采集，必须在任务脚本中自行实现短窗口 `follow`/`unfollow`/`flush` 和模块范围限制，再经同一个 `revlab_frida_run` 审批执行，严禁全进程常开。

---

## 3. 反调试 / 反 Frida / 反模拟器 / 签名校验自愈阶梯

遇到 App 启动即闪退、`Process terminated`、Frida 注入断连、提示“检测到调试/Root/非官方版本”时，**严禁直接宣判失败**，必须按以下 4 级阶梯自愈并逐级记录诊断：

### Level 1：快速诊断（30 秒内定位死因）
- 抓取崩溃窗口 `adb logcat -b crash,main`（查 `SIGSEGV`/`SIGABRT`/`SIGTRAP`/`SIGKILL`、退出码与崩溃堆栈）及进程退出前最后加载的 `.so`（hook `android_dlopen_ext` / `dlopen` 打印加载序）；
- 判断对抗类型：Java 层检测（抛异常/弹 Toast/调 `System.exit`）vs Native `.init_array`/`JNI_OnLoad` 检测（`dlopen` 后秒退）vs 后台检测线程（启动几秒后被杀）。

### Level 2：标准隐匿与综合绕过（零改包）
- 可由操作员将设备端 `frida-server` 重命名为随机短名并换用**非默认端口**（避开 `27042`/`27043`）；当前 MCP 没有设备 provisioning 工具，不能宣称由 Agent 自动完成。
- 仓库没有现成反检测模板。确有需要时，在任务目录编写最小 Frida 脚本，针对已确认的 `openat`/`strstr`/`fgets`/`readlink` 检测点或 Java 检测调用做拦截，再通过 `revlab_frida_run` 审批执行。
- 当前工具仅 attach 已运行进程；若必须 spawn 早注入，应明确列为环境能力缺口并交由操作员处理，不得虚构 MCP 参数或脚本路径。

### Level 3：精准对抗定位与早时机拦截
- 若 Level 2 仍崩溃，检查崩溃前最后加载的 `.so`：
  - Hook `pthread_create` 打印后台巡检线程入口偏移（`module+offset`），结合 `revlab-native-re` 确认其为纯反调试线程后，临时 `Interceptor.replace` 该检测函数返回 `0`（仅作用于授权测试会话）；
  - 若存在**内联 `svc #0` 系统调用**（绕过了 libc `openat`/`kill`）或 `.init_array` 早期检测，向 Planner 回报精确 `.so` 名与检测点偏移，由 `revlab-native-re` 定位指令偏移后转 `revlab-unpack-traffic` 做受审批的最小字节 Patch 重签。

### Level 4：脱离设备对抗（换轨离线模拟）
- 若内核级检测或强自校验导致真机/模拟器修复成本超过 2 轮，且任务核心逻辑位于特定 `.so` 函数，立即记录已获取的入参/上下文信息，建议 Planner 切换 `revlab_emulate_unicorn` 做有界离线模拟。Unicorn 结果标记为 `execution_plane=emulated`，不是设备证据；Unidbg 当前只有配置后的固定自检，没有通用目标执行路由，不能宣称可以跑通目标。

---

## 4. 设备中心走屏与人工 Take-over 协作

当前 MCP 不提供 `uiautomator2`、UI XML dump 或截图 action。自动走屏应使用 ARTEX Server 的设备中心 API：

- `GET /api/revlab/devices` 获取 `id` + `host_id`；
- `POST /api/revlab/devices/{id}/input` 传 `host_id` 及 `action=tap/swipe/text/keyevent`（也兼容 `kind=key`）和对应坐标、文本或 `keycode`；
- `GET /api/revlab/devices/{id}/stream?host_id=<host_id>` 读取 SSE 画面；`revlab_device_read(action="top_activity")` 核对当前 Activity。

一旦屏幕出现**短信/图形验证码、滑块人机验证、第三方 OAuth、实名或支付确认**：
1. 立即停止输入循环并说明需要人工完成的操作；
2. 调 `POST /api/revlab/devices/{id}/control`，body 为 `{"host_id":"...","action":"take","lease_seconds":600,"reason":"..."}`，让操作员 Take over；
3. 操作员完成后以 `action=release` 交回控制权。禁止重启目标 App，直接用 `revlab_frida_run` attach 当前进程续跑。

---

## 5. 原生调试器真实边界

- **LLDB**：调用 `revlab_dbg_exec`，参数为 `task_id`、`rel_path`、`commands`（1–20 条字符串）。实现固定使用 `lldb --batch --no-lldbinit`，禁止 script/shell 类命令；整个工具按变更操作审批，没有单独的内存写入工具。
- **Windows PE**：`revlab_dbg_exec` 的既有批量入口仍调用 LLDB；hostd 另有受控 LLDB/CDB 会话协议，但只有实际检测到对应后端时才声明能力。当前没有 x64dbg 专用工具，Windows CDB 实机验收仍为 `not_run`；不要虚构调试器调用或用模拟会话代替实机结果。
