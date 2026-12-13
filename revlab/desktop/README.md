# ARTEX RevLab Desktop

ARTEX RevLab 的跨平台桌面控制壳，基于 **Tauri v2**。应用启动时托管内嵌的 `revlab-hostd` sidecar，在本机探测 IDA Pro、Ghidra、Frida、Android 模拟器和 USB 设备，并跳转到 ARTEX Server 的 RevLab 工作台。

- macOS ARM64：`.app` 与 `.dmg`
- Windows x64：NSIS 安装包 `.exe` 与 MSI 安装包 `.msi`
- 默认 ARTEX Server：`http://127.0.0.1:8787`
- 默认 hostd：`http://127.0.0.1:9100`，仅监听回环地址
- 工作台路径：`/function/revlab`

## 目录与运行方式

```text
revlab/desktop/
├── index.html                       # 启动与控制面板（无前端框架依赖）
├── package.json                     # UI 同步与 Tauri 构建命令
└── src-tauri/
    ├── binaries/                    # 按 Rust target 命名的 hostd sidecar
    ├── capabilities/default.json    # 最小前端权限（主窗口与托盘，不向前端开放 shell:*）
    ├── src/lib.rs                   # 配置持久化、hostd 生命周期与 IPC
    └── tauri.conf.json              # externalBin 与安装包配置
```

控制面板每 4 秒调用一次 `get_hostd_status`。点击托盘“显示/隐藏主窗口”只会切换窗口可见性，不会停止 hostd；**关闭主窗口或从托盘选择“退出”都会停止并回收桌面端托管的 hostd**，避免残留孤儿/僵尸进程。

## 1. 准备构建环境

所有构建都需要：

- Go，版本不低于仓库 `go.mod` 声明的版本。
- Node.js 20+ 与 npm。
- Rust/Cargo，版本不低于 `src-tauri/Cargo.toml` 中的 `rust-version`。
- Tauri v2 对应平台的系统依赖。

macOS ARM64 还需要 Xcode Command Line Tools；Windows x64 还需要 Visual Studio Build Tools 的 **Desktop development with C++**、MSVC x64 工具链和 WebView2 Runtime。Rust 目标分别为：

```bash
rustup target add aarch64-apple-darwin
rustup target add x86_64-pc-windows-msvc
```

> Go sidecar 可以从 macOS 或 Windows 交叉编译到两个目标；Tauri 安装包不做跨系统构建。`.app`/`.dmg` 请在 macOS ARM64 上构建，Windows `.exe`/`.msi` 请在 Windows x64 上构建。

## 2. 准备内嵌 revlab-hostd sidecar

在仓库根目录执行：

```bash
# 同时生成 macOS ARM64 和 Windows x64 sidecar（默认行为）
./scripts/build-revlab-desktop.sh --all

# 只生成当前交付所需目标
./scripts/build-revlab-desktop.sh --mac
./scripts/build-revlab-desktop.sh --win
```

生成文件必须保持以下名称，Tauri 会按当前 Rust target 自动选择：

```text
revlab/desktop/src-tauri/binaries/revlab-hostd-aarch64-apple-darwin
revlab/desktop/src-tauri/binaries/revlab-hostd-x86_64-pc-windows-msvc.exe
```

这些产物已被 `revlab/desktop/.gitignore` 排除，不应提交到 Git。`src-tauri/tauri.conf.json` 中的 `bundle.externalBin` 为 `binaries/revlab-hostd`，与 Rust 端 `shell().sidecar("revlab-hostd")` 及 capability 中的 sidecar 名称对应。

sidecar 使用 `CGO_ENABLED=0`、`-trimpath` 构建，不依赖目标机器上的 Go。桌面端启动时会传入：

```text
--listen 127.0.0.1:9100
--token <桌面端自动生成并持久化的随机令牌>
--workspace-root <桌面端应用数据目录>/workspace
```

## 3. 构建安装包

### 一键构建

```bash
# macOS ARM64：准备 mac sidecar，并构建 .app/.dmg
./scripts/build-revlab-desktop.sh --mac --bundle

# Windows x64（在 Git Bash 等 Bash 环境）：准备 win sidecar，并构建 .exe/.msi
./scripts/build-revlab-desktop.sh --win --bundle

# 准备两个 sidecar，并只构建“当前系统”对应的原生安装包
./scripts/build-revlab-desktop.sh --all --bundle
```

`--bundle` 会根据当前系统自动选择 `npm run build:mac` 或 `npm run build:win`。如果当前系统与显式指定的唯一目标不一致，脚本会停止，而不会尝试不受支持的 Tauri 跨系统安装包构建。

### 分步构建

```bash
cd revlab/desktop

# 有 package-lock.json 时用 npm ci；首次无锁文件时用 npm install
npm install

npm run build:mac   # 仅 macOS ARM64
npm run build:win   # 仅 Windows x64
```

安装包输出目录：

```text
# macOS
revlab/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/macos/
revlab/desktop/src-tauri/target/aarch64-apple-darwin/release/bundle/dmg/

# Windows
revlab/desktop/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/nsis/
revlab/desktop/src-tauri/target/x86_64-pc-windows-msvc/release/bundle/msi/
```

开发调试可执行 `npm run dev`。`sync:ui` 会把 `index.html` 复制到 `dist/`，Tauri 再从 `dist/` 加载页面。

## 4. Server URL 与本地配置

在控制面板修改 ARTEX Server URL 后点击“保存配置”，或直接进入工作台（会自动保存）。Rust 端会校验并规范化 URL，然后写入 Tauri 应用配置目录下的 `config.json`：

- macOS 通常为 `~/Library/Application Support/io.artex.revlab/config.json`
- Windows 通常为 `%APPDATA%\\io.artex.revlab\\config.json`

配置包含 `server_url`、`hostd_listen`、`hostd_token`、`hostd_register_url`、`hostd_register_token` 和 `hostd_endpoint`。令牌在首次启动时随机生成并通过环境变量 `REVLAB_HOSTD_TOKEN`（及 `REVLAB_REGISTER_TOKEN`）注入 sidecar（不暴露在命令行参数中），同时注入 `REVLAB_PARENT_PID` 看门狗以防桌面端异常退出后残留孤儿进程。监听 `0.0.0.0:<port>` 时默认通告 `http://host.docker.internal:<port>`。Unix 下配置文件采用 `0600` 临时文件 + `sync_all` + 原子 `rename` 写入，遇到损坏配置会先备份为 `.corrupt.<ts>` 而不是静默覆盖原有配对令牌。令牌不会显示在页面，也不会通过 `get_hostd_status` IPC 返回给 WebView。工作目录可用环境变量 `ARTEX_REVLAB_WORKSPACE_ROOT` 覆盖。

`get_hostd_status` 由 Rust 端请求 `http://127.0.0.1:<port>/health`，并始终附加 `Authorization: Bearer <hostd_token>`；若 `/health` 未返回鉴权后的 `host`/`probe` 信息，则通过 `/v1/probe` 验证并在收到 `401`/`403` 或非受管响应时诚实标记 `healthy=false` 并报告端口冲突/Token 不匹配错误。因此 `index.html` 兼容启用 token 的 hostd，且不需要在 JavaScript 中保存或拼接令牌。

控制面板与 Rust 端的 IPC 命令如下：

| IPC 命令 | 用途 |
| --- | --- |
| `get_server_url` | 读取已持久化的 Server URL |
| `set_server_url` | 校验、规范化并保存 Server URL |
| `get_hostd_status` | 获取进程、健康状态、IDA/Ghidra/Frida/设备摘要和日志 |
| `restart_hostd` | 停止并重新启动内嵌 hostd，然后返回最新状态 |
| `open_artex_ui` | 在当前主窗口打开 `/function/revlab` |

## 5. 多主机联合逆向

推荐由一台 ARTEX Server 统一调度，多台 macOS/Windows 主机分别运行 hostd。IDA Pro、Ghidra、Frida、模拟器和设备驱动安装在各自执行主机上，不要求集中在 Server 上。

1. **统一 Server 地址**：每台桌面端填写同一个、网络可达的 ARTEX Server URL。跨机器或跨网络时使用 HTTPS，或通过 WireGuard/Tailscale 等私网连接，不要直接把 hostd 暴露到公网。
2. **准备各节点 sidecar/独立 hostd**：桌面端内嵌 hostd 默认绑定 `127.0.0.1:9100`，适合本机执行。需要让 Server 主动访问远程 hostd 时，应在该主机运行独立 `revlab-hostd`，绑定私网/VPN 地址，并为每台主机使用独立的高熵 token 和 workspace。
3. **注册节点**：将各节点的 `http://<私网IP>:9100` endpoint 与 token 配置到 ARTEX Server 的 RevLab 主机注册/心跳配置中。独立 hostd 可通过 `--host-id`、`--host-name` 设置稳定节点身份，并用 `--register-url` 指向 Server 的**完整 RevLab 主机心跳 URL**（不是 Server 首页），启动后立即注册并每 30 秒上报一次。当前桌面壳的内嵌启动仅传 `--listen`、`--token`、`--workspace-root`；需要自动心跳注册时，请改用下方的独立 hostd 启动方式。
4. **核对能力**：在各桌面端确认 hostd 在线，并检查 IDA Pro、Ghidra、Frida 和设备摘要；在 RevLab 工作台刷新主机列表，确认每个节点的 OS/Arch、工具和在线设备正确。
5. **联合执行**：按任务目标选择或固定主机。例如 macOS 节点承担 iOS/macOS 与 ARM64 分析，Windows 节点承担 PE、x64dbg/WinDbg、雷电/MuMu 操作；Server 根据在线状态、平台亲和度、必需工具和设备状态路由。

独立 hostd 的基础启动参数与桌面端一致：

```bash
revlab-hostd \
  --listen 10.8.0.12:9100 \
  --token '<为该节点生成的独立高熵令牌>' \
  --workspace-root '/srv/artex-revlab/workspace' \
  --host-id 'mac-re-01' \
  --host-name 'macOS ARM64 RE Node' \
  --register-url '<ARTEX Server 的完整 RevLab 主机心跳 URL>'
```

远程部署时应同时使用主机防火墙限制来源，仅允许 ARTEX Server 所在私网地址访问 `9100`；不要在命令历史、日志或截图中泄露 token。

## 6. 21 个工具契约与 runner profile（10 hostd + 8 static + 3 原生）

### 6.1 `revlab-static` → `artex-runner` profile

仓库内置 `revlab/mcp-static/mcp-profiles.revlab.json`，profile 名为 `revlab-static`，镜像为 `artex-mcp-revlab-static:local`，命令为 `/usr/local/bin/python3`，参数为 `/opt/revlab/mcp-static/server.py`，`memory_mib=2048`，并设置 `XDG_CACHE_HOME=/workspace/.revlab-cache`。入口与 `Dockerfile.mcp-revlab-static` 的实际 `CMD` 一致。

在 runner 使用的同一个 Docker engine 构建镜像，再按顺序叠加 Compose：

```bash
docker compose -f docker-compose.yml -f docker-compose.revlab.yml \
  --profile build-only build artex-mcp-revlab-static

docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.revlab.yml up -d

docker compose -f docker-compose.yml -f docker-compose.desktop.yml \
  -f docker-compose.revlab.yml config >/dev/null
```

`docker-compose.revlab.yml` 已把 profile 只读挂载到 `/etc/artex/mcp-profiles.revlab.json`，并设置 `ARTEX_MCP_PROFILES_FILE`。**当前 runner 源码不读取 `ARTEX_SANDBOX_MCP_PROFILES`**，不要用它替代实际变量。加载器没有文件 owner/mode 检查，runner 默认 root 可读取该 bind mount；macOS Docker Desktop/Colima 与 Linux 使用同一配置。文件缺失或 JSON/schema 非法会阻止 runner 启动，修改后需重建 runner。

在 MCP 管理页注册 stdio server `revlab-static`，表单命令和参数分别填上述绝对命令与 server 路径，并绑定 Agent；沙箱执行时同名 runner profile 为权威配置，表单不会覆盖它。

### 6.2 hostd：10 个工具

hostd 通过 `POST /mcp` 暴露以下 10 个工具。样本路径使用 `task_id` + `rel_path`；Frida 脚本使用 `task_id` + `script_rel_path`：

| 工具 | 参数（必填见实现/schema；条件参数见说明） |
| --- | --- |
| `revlab_host_probe` | 可选 `refresh` |
| `revlab_static_triage` | `task_id`, `rel_path` |
| `revlab_ida_analyze` | `task_id`, `rel_path`；可选任务内 `script` |
| `revlab_ghidra_analyze` | `task_id`, `rel_path` |
| `revlab_deobf_run` | `task_id`, `rel_path`；可选 `engine=auto/r2/yara/sandbox_hint` |
| `revlab_emulate_unicorn` | `task_id`, `rel_path`；可选字符串 `offset`, `stop`, `vectors`（JSON 数组字符串） |
| `revlab_device_read` | `action=list/packages/top_activity/logcat`；除 `list` 外需 `device_id` |
| `revlab_device_exec` | `device_id`, `action=install/launch/forward`；install 需 `task_id`+`rel_path`，launch 需 `package`（可选 `activity`），forward 需 `local`+`remote` |
| `revlab_frida_run` | `device_id`, `target`, `task_id`, `script_rel_path`；可选 `timeout_sec=1..60` |
| `revlab_dbg_exec` | `task_id`, `rel_path`, `commands`（1–20 条 LLDB 命令） |

### 6.3 `revlab-static`：8 个工具

`revlab-static` stdio 沙箱暴露以下 8 个只读工具，路径参数统一为工作区相对 `path`，不要改成 `task_id`/`rel_path`：

| 工具 | 必填参数 | 可选参数 |
| --- | --- | --- |
| `revlab_static_apk_triage` | `path` | `run_external_tools`, `max_entries`, `scan_secrets` |
| `revlab_static_ios_triage` | `path` | `run_external_tools`, `scan_secrets` |
| `revlab_static_binary_info` | `path` | `max_symbols`, `scan_crypto` |
| `revlab_static_callgraph` | `path` | `package_filter`, `max_nodes`, `max_edges`, `include_external` |
| `revlab_static_deobf_mba` | `expression` | `bit_width`, `variables`, `candidates`, `verify_truth_table` |
| `revlab_static_deobf_dex_js` | `path` | `mode`, `tool`, `timeout` |
| `revlab_static_deobf_symbolic` | `path`, `function_addr` | `engine`, `max_blocks`, `check_opaque_predicates` |
| `revlab_static_unpack_framework` | `path` | `framework`, `metadata_path`, `max_symbols` |

### 6.4 ARTEX 原生调用图：3 个工具

原生工具使用 RevLab `target_id`，不要传 hostd 的 `task_id`/`rel_path` 或静态沙箱 `path`。三个工具经 `hostTools` 暴露但默认绑定 `auto`；需在 ARTEX 工具管理中显式绑定 `planner` 与对应 RevLab Worker Agent，`mcps:` frontmatter 不负责原生工具授权：

| 工具 | 参数 | 用途 |
| --- | --- | --- |
| `revlab_callgraph_analyze_static` | `target_id` | 获取 `entry → app → bridge → native → sink` 五层静态骨架与行为热点 |
| `revlab_callgraph_upsert` | `target_id`, `nodes`, `edges`, `flows` | 即时回写函数语义、跨层边、伪代码、动态样本和 `FeatureFlow` 功能切片 |
| `revlab_callgraph_paths` | `target_id`, `from`, `to`, `max_depth`, `limit` | 有界验证入口到关键行为 Sink 的完整路径 |

节点写中文 `semantic_name`、`summary`，并填 `layer=entry|app|bridge|native|sink`、`behavior=memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。upsert 边字段为 `source`, `target`, `kind`；`FeatureFlow` 字段为 `id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，其中 `title` 必填。每确认一项语义、边、伪代码或动态入参/返回值就立即 upsert；完整功能链路写 `flows`，收尾用 paths 复验。动态样本必须脱敏，未验证假设不得写成图中事实。analyze/upsert 在无数据库兼容模式还接受可选整数 `task_id`，正常任务无需传。

仓库只提供三个可直接引用的脚本模板：`revlab/scripts/ida/batch_export_callgraph.py`、`revlab/scripts/frida/method_trace_callgraph.js`、`revlab/scripts/emulate/unicorn_arm64_template.py`。其他 Frida/脱壳/SSL 脚本必须作为任务产物单独提供，不能引用不存在的内置路径。

## 7. 设备中心 API

### ARTEX Server（使用 ARTEX 登录会话）

| API | 请求要点 |
| --- | --- |
| `GET /api/revlab/devices` | 返回聚合设备，后续操作同时需要 `id` 与 `host_id` |
| `POST /api/revlab/devices/{id}/control` | JSON `host_id`, `action=take/release/start/stop/screenshot`；可选 `lease_seconds`, `reason` |
| `POST /api/revlab/devices/{id}/input` | JSON `host_id`, `action=tap/swipe/text/keyevent` 及坐标/`text`/`keycode`；兼容 `kind=key` |
| `POST /api/revlab/devices/{id}/proxy` | JSON `host_id`, `enable`；Server 固定转发到 hostd 的 `127.0.0.1:8788` 设置/清理 |
| `GET /api/revlab/devices/{id}/stream?host_id=<host_id>` | ARTEX 会话鉴权的 SSE 画面流 |

### hostd 直连（使用 `Authorization: Bearer <hostd_token>`）

- `GET /health`：健康与探测快照；桌面端始终带 Bearer token。
- `GET /v1/probe`、`GET /v1/devices`：重新探测/列出在线设备。
- `POST /v1/devices/{id}/input`：`action=tap/swipe/text/keyevent`，坐标使用 `x`, `y`, `x2`, `y2`，另可传 `duration_ms`, `text`, `keycode`。
- `GET /v1/devices/{id}/screenshot`：PNG；`GET /v1/devices/{id}/stream?interval_ms=100..5000`：SSE。
- `POST /v1/devices/{id}/proxy`：`action=set/clear`，set 可传 `host`+`port` 或 `proxy`。
- `POST /v1/workspace/sync`：`task_id`, `rel_path`, `content_base64`，可选 `sha256`。
- `POST /mcp`、`DELETE /mcp`：Streamable HTTP MCP。

设备中心没有 `/api/revlab/devices/{id}/control` 的 `agent` action；人工接管用 `take`，交回用 `release`。

## 8. 环境变量与快速验收

- `ARTEX_MCP_ALLOW_LOCAL=1`：设置在 **ARTEX Server/runner** 环境，允许 Remote HTTP MCP 连接本机/私网 hostd；`docker-compose.revlab.yml` 默认已为 `artex` 服务设置。它不是桌面端开关，也不应暴露到不可信任务 profile。
- `ARTEX_MCP_PROFILES_FILE`：设置在 **artex-runner** 环境，RevLab overlay 默认指向 `/etc/artex/mcp-profiles.revlab.json`；当前源码没有 `ARTEX_SANDBOX_MCP_PROFILES` 读取逻辑。
- `REVLAB_IDA_PATH`：设置在运行 hostd 的操作系统环境，指向操作员已授权的 `idat`/`idat64` 可执行文件。未设置时 `revlab_ida_analyze` 返回 `unconfigured`；修改后重启 hostd。桌面开发模式可先执行 `REVLAB_IDA_PATH=/path/to/idat npm run dev`。
- `ARTEX_REVLAB_WORKSPACE_ROOT`：可选，覆盖桌面端 hostd 工作目录。

在仓库根目录执行静态沙箱与契约冒烟检查：

```bash
python3 -m unittest discover -s revlab/mcp-static -v
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  | python3 revlab/mcp-static/server.py
bash -n scripts/sync-upstream.sh scripts/build-revlab-desktop.sh
```

hostd 已启动时，用实际 token 验证鉴权和工具目录（不要把 token 写入文档或 shell 历史）：

```bash
curl -fsS -H "Authorization: Bearer $REVLAB_HOSTD_TOKEN" \
  http://127.0.0.1:9100/health
curl -fsS -H "Authorization: Bearer $REVLAB_HOSTD_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  http://127.0.0.1:9100/mcp
```

桌面端验收：确认控制面板显示健康状态与设备；Unix 检查 `config.json` 为 `0600`；记录 hostd PID 后关闭主窗口，确认该 PID 已退出且被回收。安装了 Rust 工具链时，再在 `revlab/desktop/src-tauri` 执行 `cargo fmt --check && cargo check`。

## 9. 常见问题

- **提示无法加载 sidecar**：先运行构建脚本，并核对 target 后缀、`.exe` 后缀和 `externalBin` 配置完全一致。
- **hostd 进程存在但不健康**：展开“主机详情、工具清单与 hostd 日志”，检查端口占用、token、workspace 权限和最近日志，然后点击“重启本机 hostd”。
- **未探测到 IDA/Ghidra/Frida**：确认工具可在该主机独立运行；Ghidra 可通过 `GHIDRA_INSTALL_DIR` 指向安装目录。修改安装路径或 Python 环境后重启 hostd 以重新探测。
- **看不到模拟器/USB 设备**：确认 ADB 路径、模拟器 CLI、USB 授权和驱动正常；Android 设备需在设备上允许调试授权。
- **工作台无法打开**：先确认 Server URL 可访问且 ARTEX Web UI 提供 `/function/revlab`，再保存 URL 重试。
