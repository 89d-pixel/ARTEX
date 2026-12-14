---
name: revlab-emulate
description: "Offline ARM64 snippet emulation through revlab_emulate_unicorn, plus clearly marked operator-assisted Unidbg/Qiling workflows. Invoke to evaluate isolated native snippets, reproduce signing or crypto functions without a real device, and perform mandatory multi-vector differential verification against device captures or re-implemented algorithms."
mcps: revlab-static, revlab-hostd
---

# revlab-emulate (离线模拟执行与多组输入对拍)

本 Skill 负责在**无需真机/模拟器**的情况下，通过 **`Unidbg`**、**`Unicorn`** 与 **`Qiling`** 直接跑通加密、签名、校验、字符串解密等原生函数，并完成硬性的**多组输入对拍验证**。全部工具属 `read_only` 平面（离线执行不触碰外部目标或设备状态）。

**适用场景**：
- 目标 `.so` 存在强 OLLVM / 自研 VMP 混淆，DoD 需要快速复现签名/加密输出（工程速通）；
- 目标具备强内核反调试 / 内联 `svc` 检测 / 反模拟器，动态调试成本过高；
- 静态还原算法后，需要客观基准（Oracle）做逐字节对拍验证。

---

## 0. 模拟证据与五层调用图实时回写（必须）

1. 以 `target_id` 和静态骨架中的精确函数节点为输入；先调 `revlab_callgraph_summary(target_id)` 检查已有图，仅当尚未建图时才调 `revlab_callgraph_analyze_static`（`target_id`；无数据库兼容模式可额外 `task_id`）。模拟入口、停止点和依赖必须对应真实节点/偏移，还原的入参/输出结构通过 `revlab_struct_upsert(target_id, ...)` 记录。
2. 每确认一个函数的输入/返回语义、算法行为或一组对拍结果，立即调 `revlab_callgraph_upsert`（`target_id`, `nodes`, `edges`, `flows`；无数据库兼容模式可额外 `task_id`），不等全部向量跑完才更新已确认结论。
3. `nodes` 保留稳定 `id`，写中文 `semantic_name`、中文 `summary`、`layer`、`behavior`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。`trace_samples` 必须标注为 Unicorn/Unidbg/Qiling 模拟证据，记录入口/停止偏移、固定环境、脱敏向量与输出，不冒充真机命中；`behavior` 仅用 `memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`。
4. 仅回写真实观察到的调用边（`source`, `target`, `kind`）；纯孤立片段没有跨层观察时，不虚构 Bridge 边。多组对拍确认完整功能语义后，写原生 `FeatureFlow` 结构的 `flows`（字段为 `id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，`title` 必填），关联已有入口、算法节点、Sink 和对拍证据。
5. 调 `revlab_callgraph_paths`（`target_id`, `from`, `to`, `max_depth`, `limit`）检查功能链路；模拟只证明所覆盖片段，路径存在不能替代未覆盖分支的真机/动态验证。

## 1. 引擎选型决策树

| 场景特征 | 首选引擎 | 当前可执行边界 |
| --- | --- | --- |
| Android `.so`（含大量 JNI 回调、`Context`/签名/`SharedPreferences`、`libc`/syscall） | **`Unidbg`** | 当前未注册 Unidbg MCP 工具；只能由操作员在受控离线环境辅助执行，不得虚构 hostd 调用 |
| 孤立纯算法 ARM64 原始机器码片段（无或极少外部依赖） | **`Unicorn`** | 可直接调用 hostd 的 `revlab_emulate_unicorn`，模板为 `revlab/scripts/emulate/unicorn_arm64_template.py` |
| 完整 Linux ELF / Windows PE 或依赖伪 OS 的片段 | **`Qiling`** | `INSTALL_HEAVY=1` 仅安装依赖；当前没有 Qiling MCP 工具，需操作员辅助，不能声称由 `revlab-static` 自动执行 |

`revlab_emulate_unicorn` 的准确参数为 `task_id`, `rel_path`, `offset`, `stop`, `vectors`。后三者都是字符串；`vectors` 必须是 **JSON 数组字符串**，例如：

```json
{
  "task_id": "<任务 ID>",
  "rel_path": "work/emulate/sign-arm64.bin",
  "offset": "0x0",
  "stop": "0",
  "vectors": "[{\"x0\":0,\"x1\":4096},{\"x0\":1,\"x1\":8192}]"
}
```

---

## 2. Unidbg Android `.so` 补环境实战流程（操作员辅助）

当前 hostd/static MCP 均未暴露 Unidbg 工具。以下仅作为操作员离线补环境指南，产物和日志回存任务目录后再由 Agent 验证，不能写成一次 MCP 调用。目标是以最小桩代码跑通目标 `Java_*` 或 `RegisterNatives` 指向的 native 函数。

1. **初始化最小骨架**：
   - 按目标 ABI 选择 `AndroidEmulatorBuilder.for64Bit()`（ARM64 优先）或 `for32Bit()`，后端选 `DynarmicFactory`（高速）或 `Unicorn2Factory`（需指令级 trace 时）。
   - 加载主 APK（提供资源与签名证书上下文，或手工注入 Phase 1 提取的真实包名与证书 SHA-256）及目标 `.so`（若依赖其他 `.so` 如 `libc++_shared.so`，按 `DT_NEEDED` 顺序先行加载）。
   - 若 `.so` 在 `JNI_OnLoad` 中动态注册，先调用 `dm.callJNI_OnLoad(emulator)`。
2. **日志驱动增量补桩（严禁瞎猜）**：
   - 打开 `AbstractJni` 未实现调用日志与 `IOResolver`（文件打开日志）；
   - 每运行一次看首条 `UnsupportedOperationException` 或 `open` 失败路径，只补当前缺失的那一项：
     - **常见 JNI 补桩**：`getPackageName()`、`getPackageManager().getPackageInfo(pkg, 64)`（返回真实签名字节）、`getApplicationContext()`、系统属性 `android.os.Build.*`、时间戳 `System.currentTimeMillis()`（**对拍时务必固定时间戳/随机数**！）；
     - **常见文件补桩 (`IOResolver`)**：`/proc/self/cmdline`（返回目标包名）、`/proc/self/status`（`TracerPid:\t0`）、`/system/build.prop`、`/data/app/.../base.apk`（映射到任务目录原 APK）。
   - 遇到仅用于反调试/风控上报的无关 JNI 调用，返回无害默认值并记录日志；遇到参与密钥派生的字段（如签名、设备 ID、盐值），必须填入与对拍样本完全一致的真实值。
3. **追踪辅助（可选，供 `revlab-deobfuscate-vm`）**：
   - 若同时需要还原算法，开启 `emulator.traceCode(begin, end)` / `traceRead` / `traceWrite` 输出到 `work/traces/`，交 `Triton`/`Miasm` 提纯。

---

## 3. Unicorn 孤立函数片段模拟规范

仓库模板 **`revlab/scripts/emulate/unicorn_arm64_template.py`** 的实际能力与限制：

- 输入是原始 ARM64 机器码文件或已提取的 ELF 代码切片，**不会解析/映射完整 ELF 的 `PT_LOAD` 段**，也不支持 x64；
- 固定映射代码区 `0x400000` 和 1 MiB 栈区 `0x800000`，以代码区末尾作为返回哨兵；
- 输入寄存器仅支持 `x0`–`x3`，输出也只返回 `x0`–`x3`；`offset`/`stop` 是相对该代码区的偏移；
- 每次执行上限 10,000 条指令、2 秒，hostd 外层另有 20 秒命令超时。

完整 `.so`、堆分配、GOT/PLT 或 libc/JNI stub 都需要先派生任务脚本并自行提取代码切片；这些扩展不属于当前 MCP 的内置能力。依赖大量 JNI/Android 框架函数时，应转为操作员辅助的 Unidbg 路线，不要在 Unicorn 里重造 ART。

---

## 4. Qiling 伪 OS 模拟规范（操作员辅助）

- 沙箱镜像可通过 `INSTALL_HEAVY=1` 安装 Qiling，但 `server.py` 没有注册对应 MCP 工具；不得把依赖存在等同于可调用能力。
- 如操作员在受控离线环境使用 Qiling，应固定随机源与时间源，保存命令、rootfs/样本哈希和多组输出，再交由 Agent 做差分验证。

---

## 5. 多组输入对拍验证规范 (Definition of Done 硬门槛)

任何“算法/签名/协议还原”任务，在向 Planner 汇报达成前**必须完成多组输入对拍**：

1. **向量集要求（至少 3 组，推荐 5 组）**：
   - **Vector 1（真实抓取样本）**：来自真实抓包或 Frida 捕获的线上/模拟器真实入参与真实出参；
   - **Vector 2（标准业务变体）**：改变核心业务字段（如不同 UID / URL / Body），验证非固定硬编码输出；
   - **Vector 3（边界与特殊输入）**：空串 `""`、超长载荷（> 块大小如 > 64/128 字节，测多块分组填充与迭代）、含非 ASCII UTF-8 / 特殊符号字节。
2. **双轨逐字节校验**：
   - 若有真机/模拟器 Frida 捕获：复现脚本输出 == 模拟引擎（Unidbg/Unicorn）输出 == Frida 真机输出；
   - 若纯离线环境：独立语言复现脚本（Python）输出 == Unidbg/Unicorn 真实二进制执行输出（所有向量 100% 逐字节匹配）。
   - **确定性控制**：算法依赖时间戳/Nonce/设备 ID 时，所有向量必须显式传入相同的时间戳/Nonce/设备 ID。
3. **留痕与回写 (`record_fact`)**：
   - 将可独立运行的复现脚本与对拍向量 JSON 保存在任务目录 `work/verify/`；
   - 执行对拍并记录原始命令行输出（含 `PASS 5/5`、每组输入哈希与输出值）至 `record_fact(confidence=observed, source=tool_output)`；
   - 若存在任意 1 组不匹配，**严禁报成功**，必须输出 hex diff 与中间轮次状态定位差异（如字节序、PKCS7 填充、自定义 Base64 码表或魔改初始向量 IV）。
