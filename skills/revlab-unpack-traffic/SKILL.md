---
name: revlab-unpack-traffic
description: "Framework symbol reconstruction, task-script-based unpacking and TLS capture, MITM traffic forensics, and patch verification via revlab-static and revlab-hostd. Covers the real static unpack-framework and Frida tools, Flutter/Unity analysis, ARTEX :8788 proxy and CA deployment, Protobuf recovery, evidence.Bind traffic filtering, and operator-assisted repack-resign verification."
mcps: revlab-static, revlab-hostd
---

# revlab-unpack-traffic (脱壳还原、全协议抓包绑证与补丁验证)

本 Skill 负责三大闭环任务：**（1）脱壳与跨端框架还原**；**（2）`:8788` 录制代理 + 非 HTTP/BoringSSL 明文抓包与滤噪绑证**；**（3）Smali / Native 补丁重签与实测验证**。

**审批与安全红线**：
- `revlab_static_unpack_framework` 是只读工具，参数为 `path`，可选 `framework=auto/flutter/unity`, `metadata_path`, `max_symbols`；静态沙箱不要传 `task_id`/`rel_path`。
- 当前没有专用 dexdump、iOS dump、UPX 解压或补丁 MCP 工具。内存/SSL 脚本通过 `revlab_frida_run`（`device_id`, `target`, `task_id`, `script_rel_path`, 可选 `timeout_sec`）执行；安装通过 `revlab_device_exec`（`device_id`, `action="install"`, `task_id`, `rel_path`）执行，均经 ARTEX **`intercept` 审批**。
- 仅操作授权目标，绝不伪造 `traffic_id` 或抓包引号；外部工具只在临时目录产出时，不得宣称产物已回存任务目录。

---

## 0. 还原产物、流量与五层调用图实时回写（必须）

1. 以 `target_id` 和静态骨架为输入；先调 `revlab_callgraph_summary(target_id)` 检查已有图，仅当尚未建图时才调 `revlab_callgraph_analyze_static`（`target_id`；无数据库兼容模式可额外 `task_id`）。脱壳/框架符号产物必须回流静态分析，再补原骨架缺失节点，不能把产物路径当作闭环终点；还原出的通信协议/Protobuf 结构通过 `revlab_struct_upsert(target_id, ...)` 沉淀。
2. 每确认一个还原函数、跨层映射、业务端点、明文协议字段或完整功能链路，立即调 `revlab_callgraph_upsert`（`target_id`, `nodes`, `edges`, `flows`；无数据库兼容模式可额外 `task_id`）。重点补齐 `entry → app → bridge → native → network/storage sink` 的真实证据。
3. `nodes` 保留稳定 `id`，写中文 `semantic_name`、中文 `summary`、`layer`、`behavior`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。`behavior` 仅用 `memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`；流量样本须脱敏并保留真实时间窗/来源，不能把未绑定或无关流量写成证据。
4. `edges` 使用真实 `source`, `target`, `kind`，还原符号与原始 Stub 的映射必须有静态或动态依据。完整链路写原生 `FeatureFlow` 结构的 `flows`（字段为 `id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，`title` 必填），关联入口、还原节点、行为 Sink 与已核验流量/trace 证据。
5. 调 `revlab_callgraph_paths`（`target_id`, `from`, `to`, `max_depth`, `limit`）验证入口到关键 Sink；随后再按 DoD 做反编译可读性或动态场景验收，缺路径或缺证据都不得报完成。

## 1. 脱壳与跨端框架还原

产出干净文件后**必须回存至任务目录 `work/unpacked/`**，并校验可读性（供 Planner 回流 Phase 1/2 复扫）：

| 保护 / 框架类型 | 工具与模板 | 实操要点与验收标准 |
| --- | --- | --- |
| **Android 加固壳 (Jiagu/乐固/爱加密等)** | 任务内 Frida 脚本 + `revlab_frida_run` | 仓库没有 dexdump 模板或专用工具；由操作员提供/审核任务脚本，attach 已运行目标并回存 DEX。验收：对实际存在的 `.dex` 跑 `jadx` / `rea`，确认业务主包名类与方法完整可读。 |
| **iOS FairPlay (`cryptid=1`)** | `frida-ios-dump`（操作员辅助，越狱机） | 当前未注册 iOS dump MCP 工具；操作员回存解密 Mach-O/IPA 后，验收 `cryptid == 0` 且可被 IDA/Ghidra 正常反编译。 |
| **Flutter AOT (`libapp.so` / `App.framework`)** | `revlab_static_unpack_framework` | 传 `path=".../libapp.so"`, `framework="flutter"`。工具内部调用 Blutter 并返回符号样本/脚本预览；临时输出不会自动回存，完整产物需操作员导出。 |
| **Unity IL2CPP (`libil2cpp.so` + `global-metadata.dat`)** | `revlab_static_unpack_framework` | 传 `path=".../libil2cpp.so"`, `framework="unity"`, `metadata_path=".../global-metadata.dat"`；返回元数据与 `ScriptMethod` 样本，不自动交付 `dump.cs`/`DummyDll/`。 |
| **ELF / PE / Mach-O UPX 壳** | `revlab_static_triage` + 操作员 `upx -d` | hostd 的 `revlab_static_triage(task_id, rel_path)` 只做 `upx -t` 检测；当前 MCP 不解压。操作员脱壳回存后再检查节表、导入表与熵值。 |

---

## 2. `:8788` 录制代理与分层 CA 部署

ARTEX 内置 `:8788` MITM 代理，CA 证书位于 **`data/traffic/_ca/mitmproxy-ca-cert.pem`**。

1. **代理地址配置**：
   - 本机 **MuMuPlayer Pro / 雷电**：通过宿主机桥接 IP 或 `adb reverse tcp:8788 tcp:8788` + `settings put global http_proxy 127.0.0.1:8788`；
   - **Android AVD**：设备内指向 `10.0.2.2:8788`（或同样走 `adb reverse` 指向 `127.0.0.1:8788`）。
2. **CA 证书分层安装（按系统版本选择，严禁对 Android 14+ 只读 `/system` 盲推）**：
   - **层级 A（MuMuPlayer Pro / 雷电 / 可写 Root 镜像，Android ≤ 13）**：计算 `openssl x509 -inform PEM -subject_hash_old -in mitmproxy-ca-cert.pem | head -1` 得到 `<hash>.0`，推送到 `/system/etc/security/cacerts/<hash>.0`（权限 `0644`）。
   - **层级 B（Android 14+ APEX Conscrypt 只读系统）**：使用 Magisk 系统证书模块将 `<hash>.0` 挂入 `/apex/com.android.conscrypt/cacerts`，或使用 tmpfs 绑定挂载更新信任库。
   - **层级 C（无法写系统 CA 或存在 SSL Pinning）**：仓库未提供 SSL unpin/capture 模板；由操作员审核任务内 Frida 脚本后，通过 `revlab_frida_run` 注入，针对已确认的 TrustManager / OkHttp3 / Conscrypt / BoringSSL 校验点处理。
3. **清理习惯**：动态抓包结束后记得还原设备全局代理（`settings put global http_proxy :0`），避免残留代理污染后续任务。

---

## 3. 非 HTTP / Flutter BoringSSL 明文抓包与 Protobuf 还原

当 App 使用 **Flutter Dart HTTP（绕过系统代理 + 自带 BoringSSL）**、**Cronet/QUIC**、**gRPC**、**WebSocket**、**mTLS** 或 **自定义加密 TCP 协议**，导致 `:8788` 代理抓不到包或仅见 TLS 握手失败时，**自动切换内核级/TLS 函数层抓包**：

1. **编写并注入任务内 TLS 脚本**：
   - 当前没有内置 SSL 脚本；根据静态定位结果在任务目录实现针对 `libflutter.so` BoringSSL、`OkHttp3`/`TrustManagerImpl` 或 `SSL_write`/`SSL_read` 的最小 Hook，再以 `revlab_frida_run` 的 `script_rel_path` 引用。
   - 记录 `tx`/`rx`、字节长度、hex + UTF-8 预览和时间戳；不得声称工具自动支持特征扫描、全库覆盖或明文抓取，必须以真实脚本输出为证。
2. **自定义二进制 / Protobuf 协议还原**：
   - 捕获到非文本载荷时，检查头部魔数（HTTP/2 帧头、gRPC 5 字节前缀 `0x00 + uint32_len`、gzip `1f 8b`、zlib `78 9c` 或 Protobuf wire format）；
   - 对 Protobuf 载荷做 wire-type 解析（`protoc --decode_raw` 或脚本解析 field tag/wire type），并结合 Phase 1/2 反编译出的 Protobuf 生成类（`GeneratedMessageLite` / `.proto` descriptor 字符串）还原完整字段名与结构，存入 `work/traffic/`。

---

## 4. 流量滤噪与严谨绑证 (`evidence.Bind` / `bind_finding_traffic`)

`:8788` 是全局录制代理，包含系统心跳、其他任务与无关 SDK 请求。**绑证前必须先滤噪，严禁把无关流量或伪造 ID 写入 Finding**：

1. **双条件强过滤**：
   - **时间窗过滤**：严格限定在本次目标 App 触发动作的 `[start_ts, end_ts]` 区间内；
   - **域名白名单过滤**：仅保留 Phase 1 静态提取 + 动态发现的业务域名（剔除 `googleapis.com`、`apple.com`、`umeng`、`crashlytics` 等噪音）。
2. **真实取证与绑证（遵循 `skills/finding-evidence`）**：
   - 使用 `traffic_search` + `traffic_get` 查验真实 `traffic_id` 与完整请求/响应体；
   - 使用 `bind_finding_traffic`（角色 `baseline` / `proof` / `verification` / `supporting`）绑定已验证的 `traffic_id`，`update_finding_report` 的 `evidence_quotes` 必须逐字摘自绑定响应体；
   - 非 HTTP 协议（如 Frida `SSL_write` 捕获的二进制明文）：保存脱敏后的完整抓包日志到 `work/traffic/`，通过 `record_fact(confidence=observed, source=tool_output)` 记录原样输出片段作为非 HTTP 证据。

---

## 5. Smali / Native Patch 重签与实测验证

当任务目标要求产出**离线免 Frida 的 Patch 方案**或绕过难以运行时拦截的内联检测时执行。当前没有 apktool 回编、zipalign、apksigner 或字节补丁 MCP 工具，这些步骤由操作员/受控任务脚本完成；只有最终 APK 安装可直接使用经审批的 `revlab_device_exec`：

1. **最小改动原则**：
   - **Java/Smali 层**：`apktool d` 解包 → 仅修改目标方法最小指令（如强制 `const/4 v0, 0x1` + `return v0`）→ 保持资源不变（必要时 `--no-res` 或保留原 `AndroidManifest.xml`）；
   - **Native `.so` 层**：仅 patch 精确偏移处的单条/少数指令（如 ARM64 `MOV W0, #1; RET` = `20 00 80 52 C0 03 5F D6` 或 `NOP` = `1F 20 03 D5`），同步记录原始字节与修改后字节以便可逆审计。
2. **对齐与重签**：
   - `apktool b` 回编 → **`zipalign -p -f -v 4`** 对齐（确保 Android 11+ `resources.arsc` 与 `.so` 页对齐）→ **`apksigner sign`**（同时启用 v1 + v2 + v3 签名）→ `apksigner verify --verbose` 确认签名有效；
   - 将产物保存至 `work/patched/<name>-patched-signed.apk` 并记录 SHA256。
3. **动态验收（DoD 闭环）**：
   - 经审批安装到模拟器并启动（不挂载 Frida），检查是否触发重签自校验（若触发，结合原包签名哈希回补签名校验绕过）；
   - 走通目标路径，通过截图 + `logcat` / 抓包证明目标状态已达成，再向 Planner 汇报完成。
