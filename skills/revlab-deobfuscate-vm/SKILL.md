---
name: revlab-deobfuscate-vm
description: "Tiered L1/L2/L3 deobfuscation playbook using the real revlab-static and revlab-hostd MCP contracts. Provides DEX/JS deobfuscation attempts, safe MBA simplification with optional Z3 proof, angr CFG/dispatcher triage, IDA/Ghidra routing, and explicitly operator-assisted VM/VMP recovery workflows."
mcps: revlab-static, revlab-hostd
---

# revlab-deobfuscate-vm (L1/L2/L3 解混淆与解 VM 混淆)

本 Skill 专攻静态分析受阻的各类代码混淆与虚拟化保护，按 **L1 → L2 → L3** 分级选用工具链，并将干净产物或等价 IR/算法回存任务目录。默认在 `read_only` 离线平面完成（仅在需要采动态 trace 时协作 `revlab-dynamic-debug`）。

**核心原则**：
- 先定级、再选型、最后做**可读性或等价性验收**；绝不靠肉眼硬猜 OLLVM/MBA/VMP 逻辑。
- 仅限授权样本；静态沙箱传 `path`，hostd 传 `task_id` + `rel_path`，不得混用。

**可直接调用的工具**：
- `revlab_static_deobf_mba`：`expression` 必填，可选 `bit_width`, `variables`, `candidates`, `verify_truth_table`；安全解析表达式并做真值表采样，安装 Z3 时可做等价证明。
- `revlab_static_deobf_dex_js`：`path` 必填，可选 `mode=auto/dex/js`, `tool=auto/simplify/webcrack/synchrony`, `timeout`；结果是有界诊断和预览，不会自动把干净产物写回任务目录。
- `revlab_static_deobf_symbolic`：`path`, `function_addr` 必填，可选 `engine=auto/angr/triton/miasm`, `max_blocks`, `check_opaque_predicates`；当前实际实现仅在 angr 可用时返回 CFG 块、边和 dispatcher 候选，不会自动求解状态表或生成补丁。
- `revlab_deobf_run`：hostd 参数 `task_id`, `rel_path`, `engine=auto/r2/yara/sandbox_hint`，用于初扫和路由，不是通用反虚拟化入口。
- `revlab_ida_analyze`：hostd 参数 `task_id`, `rel_path`, 可选任务内 `script`，依赖 `REVLAB_IDA_PATH`。

---

## 0. 解混淆结果与五层调用图实时回写（必须）

1. 以 `target_id` 和静态骨架为输入；先调 `revlab_callgraph_summary(target_id)` 检查已有图，仅当尚未建图时才调 `revlab_callgraph_analyze_static`（`target_id`；无数据库兼容模式可额外 `task_id`）。只处理骨架中与目标功能链路相关的混淆节点和边，还原出的字节码/指令头结构调用 `revlab_struct_upsert(target_id, ...)` 沉淀。
2. 每恢复一个函数语义、一条真实控制流/VM Handler 边或一段可读伪代码，立即调 `revlab_callgraph_upsert`（`target_id`, `nodes`, `edges`, `flows`；无数据库兼容模式可额外 `task_id`）。工具只返回诊断或预览时，不得写成已还原事实。
3. `nodes` 保留稳定 `id`，写中文 `semantic_name`、中文 `summary`、`layer`、`behavior`、`process_zone`、`static_evidence`、`pseudocode`、`trace_samples`。`static_evidence` 同时保留化简前后位点/摘要和等价性验证方法；`behavior` 仅用 `memory|process|hook|network|crypto|storage|ipc|device|ui_render|kernel_driver`。
4. 恢复边使用真实 `source`, `target`, `kind`，与原始静态边、动态边区分。功能链路经可读性或等价性验收后，立即写原生 `FeatureFlow` 结构的 `flows`（字段为 `id`, `title`, `summary`, `category`, `entry_node_id`, `sink_node_ids`, `node_ids`, `steps`，`title` 必填），不能用未验证的 dispatcher 候选拼链路。
5. 调 `revlab_callgraph_paths`（`target_id`, `from`, `to`, `max_depth`, `limit`）复验入口到 Sink；若仍经过未解混淆分发器，明确保留阻塞节点并交回 Planner，不宣称闭环完成。

## 1. 混淆快速定级矩阵

| 等级 | 识别特征 | 目标产物 |
| --- | --- | --- |
| **L1 符号 / 字符串 / AST** | ProGuard/R8 短名、DEX 集中字符串解密方法 + 反射、.NET/Unity Mono 混淆、WebView/Electron JS 控制流/字符串数组混淆 | 明文字符串、可读 Java/C#/JS 源码 |
| **L2 控制流 & 算术 (OLLVM/MBA)** | 超大 `switch(state_var)` 状态分发器（CFF）、恒真/恒假垃圾分支（BCF）、指令替换（SUB）、冗长 `(x ^ y) + 2*(x & y)` 类 MBA 表达式 | 恢复干净 CFG 与可读 Hex-Rays 伪代码 |
| **L3 虚拟化 (VM / VMP)** | VMProtect 3.x (`.vmp0`/`.vmp1`)、移动端 ARM64 自研 Native VMP（统一解释器循环 + 字节码表 + Handler 分发表）、JS-VMP | 还原后的核心算法 IR/伪代码，或转 `Unidbg` 等价黑盒执行 |

---

## 2. L1 解混淆剧本 (DEX / .NET / JS)

1. **Android DEX 字符串加密与反射 (`jadx --deobf` + `Simplify`)**：
   - JADX 符号清洗可经 `rea` 完成；随后调用 `revlab_static_deobf_dex_js`，传 `path`、`mode="dex"`、可选 `tool="simplify"` 与 `timeout`。
   - 当前实现只返回外部工具状态、输出是否存在及大小，临时目录随后清理；**不会回存干净 DEX**。需要复扫时，由操作员将实际产物放入 `work/deobf/`，不得仅凭 `output_exists=true` 宣称产物已交付。
   - 若 Simplify 因复杂上下文失败，记录解密函数签名，转 `revlab-dynamic-debug` 用任务内 Frida 脚本采集明文映射表。
2. **.NET / Unity Mono (`de4dot`)**：
   - 当前两个 MCP 服务均未注册 de4dot 工具；只能由操作员在受控环境运行并回存产物，不得编造工具名。
3. **JS / Hybrid WebView / Electron (`webcrack` + `synchrony`)**：
   - 调用 `revlab_static_deobf_dex_js`，传 `path`、`mode="js"` 和可选 `tool="webcrack"` 或 `"synchrony"`。当前返回启发式结果、命令诊断与最多 8 KiB 的 `deobfuscated_preview`，不会自动写入 `work/deobf/`。

---

## 3. L2 去 OLLVM 与 MBA 化简剧本

按**成本从低到高**依次推进，每步检查反编译可读性，达标即停：

1. **第一步：本机 IDA 批处理**：
   - 将 `revlab/scripts/ida/batch_export_callgraph.py` 同步到任务目录后传给 `revlab_ida_analyze(script=...)`。模板会导出 JNI 入口伪代码；goomba 是否自动生效取决于本机 IDA 配置，当前没有独立 goomba 或 ida-mcp 注册工具。
2. **第二步：IDA `d810-ng`（操作员辅助）**：
   - 当前 MCP 不提供 d810-ng 参数或工具。需要其规则集时由操作员在本机 IDA 执行并导出伪代码，再对比基本块与控制流变化。
3. **第三步：沙箱 CFG 分诊与 MBA 验证**：
   - 调 `revlab_static_deobf_symbolic` 获取 angr CFG、块度和 dispatcher 候选；`check_opaque_predicates` 目前只是回显请求标志，不代表已求解谓词。Triton/Miasm 当前也只返回可用性诊断。
   - 对提取出的位运算表达式调 `revlab_static_deobf_mba`；只有返回 `verification_method="z3_smt_unsat_proof"` 才能声称 Z3 证明等价。
   - 状态转移求解、二进制补丁与 `work/deobf/` 产物写出均需另外的任务脚本/操作员流程，当前 MCP 不会自动完成。
4. **第四步：深度 MBA 合成化简 (`msynth`)**：
   - `revlab_static_deobf_mba` 仅报告 msynth 是否可导入，并未调用其合成引擎。需要 msynth 时由操作员执行，再用上述 Z3 证明路径验收。

---

## 4. L3 VM / VMP 反虚拟化与工程速通决策

当前 MCP 没有 NoVmp、VTIL、Stalker、Unidbg、Triton trace 提纯或 LLVM IR 提升工具。下述路线是操作员/任务脚本的工程指南，不得包装成现成 MCP 调用。面对虚拟化保护，**开工前必须先核对任务 DoD**，严禁盲目陷入漫长的手工 VM 逆向：

### 路线 B（工程速通 — 默认首选，适用于签名/加密算法复现与协议还原）
- 若目标仅需**复现输入到输出的变换**或**验证校验结果**，不要求源码级去壳：
  - 立刻停止静态反虚拟化，记录入口函数偏移、参数类型与依赖环境，建议 Planner 转派 **`revlab-emulate`** 使用 **`Unidbg`**（Android `.so` 补 JNI/syscall 环境）或 `Unicorn`/`Qiling` 直接黑盒跑通并做多组输入对拍。

### 路线 A（结构化反虚拟化 — 适用于必须还原算法/去除 VMP 保护的任务）
1. **前置条件：干净镜像**：若样本同时加壳或有反 dump，先确认已 dump 完整内存镜像（IAT 已修复 / 加密段已解密）。
2. **识别 VM 边界**：定位 `VMEnter`（保存全寄存器/压入字节码指针）、主循环 `VMDispatcher`、`VMExit` 与虚拟栈/虚拟寄存器布局。
3. **x64 VMProtect 3.x (Windows PE)**：
   - 路由至具备工具的 Windows / Linux 宿主机，使用 **`NoVmp` + `VTIL`**：
     - 给定虚拟化入口 RVA，执行 `NoVmp` 静态提升 VM Handler 至 VTIL IR；
     - 应用 VTIL 优化流水线（死代码消除 DCE、栈帧折叠、常量传播、符号化简）输出可读 CFG / 重编译镜像；
     - 导入 IDA 9.5 复核还原出的真实逻辑。
4. **ARM64 / 自研 Native VMP（Android `.so` / iOS Mach-O / 定制保护）**：
   - **Step 1 采 Trace**：协作 `revlab-dynamic-debug`（Frida Stalker）或 `revlab-emulate`（Unidbg 指令回调）采集目标函数从 `VMEnter` 到 `VMExit` 的完整指令执行流与内存读写快照（存入 `work/traces/`）；
   - **Step 2 污点与符号提纯 (`Triton` / `Miasm`)**：标记目标函数输入字节为污点源，用 `Triton` 或 `Miasm` 沿 trace 重放并剔除所有 VM 调度开销（取指、解码、虚拟栈搬运、花指令），仅保留输入到输出的真实数据依赖切片；
   - **Step 3 提升优化**：将提纯后的符号表达式提升为 **LLVM IR**（借助 `Triton` LLVM 后端 + `opt -O3`），折叠常量与死代码，还原核心算术/密码逻辑。

---

## 5. 验收门槛与回写要求

任何解混淆/反虚拟化步骤完成前，必须通过以下两项检验之一，并以 `record_fact(confidence=observed, source=tool_output)` 留痕：
1. **可读性验收**：去混淆产物经 IDA 9.5 / Ghidra / JADX 重新反编译，明确给出基本块缩减前后对比与可读的核心伪代码片段；
2. **语义等价验收**：使用 `Z3` 等价性验证或 `Unicorn`/`Unidbg` 对原始二进制与去混淆后二进制执行至少 3 组相同输入，确认输出完全一致。
