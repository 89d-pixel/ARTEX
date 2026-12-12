# ARTEX RevLab 2.0 商业级逆向分析工作台架构规格

> 状态：正式落地架构规格（对应 `REQUIREMENTS.md` R01–R24）。
> 核心定位：**以研究线为上下文主轴、以静动融合主题调用图为主画布、以代码/结构体/流量/时间轴四维联动为证据底座、以受控 AI 代理为持续重构与验证执行者的商业级逆向 IDE。**

---

## 1. 现网欠债清零（P0）

1. **活动研究线统一（R05/R15）**
   - 在 `web/src/app/(main)/function/revlab/page.tsx` 提升 `activeLineId` 为项目级受控状态，透传给 `ProjectResearchPanel`、`ProjectCodeReader`、`CallGraphView`、`NodeAIWorkbench`、`LocatorWorkbench`，彻底消除 `research?.lines[0]?.id` 导致的跨研究线串台。
2. **增量事件同步与统一时间轴（R13）**
   - 服务端新增 `GET /api/revlab/targets/{id}/events/stream`（SSE，带单调递增 `seq` 与 `Last-Event-ID` 断点续传）及 `GET /api/revlab/targets/{id}/timeline?since_seq=...`（缺口回补）。
   - 前端 `call-graph.tsx` 默认走 SSE 增量事件流（2 秒内可见），仅在旧版服务端返回 404 时降级轮询。
3. **Spawn 冷启动只读观测**
   - `revlab/hostd/frida_auto.go` 支持 `mode: "attach" | "spawn"`，覆盖 `.init_array` / `Application.attachBaseContext` / `JNI_OnLoad` 等早期自我保护阶段。

---

## 2. 核心引擎层（`revlab/callgraph/`）

| 文件 | 职责 | 关键导出类型/函数 |
|---|---|---|
| `topic.go` | 一份图底座 + 4 种主题视角投影 (`feature-trace` / `decision-flow` / `protection-map` / `security-audit`)；非互斥证据状态 (`static_fact`, `dynamic_verified`, `inferred`, `conflict`, `human_reviewed`)；边粒度隔离 (`module`/`class`/`function`/`branch`)；显式断链/截断锚点 (`GapAnchor`) | `TopicLens`, `EvidenceFlags`, `EdgeGranularity`, `GapAnchor`, `TopicProjection`, `ProjectTopicGraph()` |
| `locator.go` | 多模态自动定位：行为/覆盖率差分 (`ComputeActionDiff` 计算 `T \ B` 降噪排序)、发包调用栈回溯 (`CorrelatePacketBacktrace`)、内存/硬件读写观测映射 (`ApplyWatchpointHits`)、动→静脱壳/Dump 回流 (`IngestRuntimeDump`) | `TraceCapture`, `DiffCandidate`, `PacketBacktrace`, `WatchpointHit`, `RuntimeDumpSpec` |
| `structs.go` | ReClass 风格内存结构体与协议检查器：字段偏移定义、原始字节流解码与类型推导（`int32`/`float32`/`ptr`/`cstring`/`protobuf`/`tlv`）、C 头文件与 Python `ctypes` 导出、伪代码偏移注释 | `StructDef`, `StructField`, `DecodedField`, `DecodeHexBytes()`, `ExportCHeader()`, `ExportPythonStruct()` |
| `adapters.go` | 多引擎符号适配器（Unity IL2CPP `script.json`、Unreal `UObject`/`ServerRPC` SDK JSON、Lua/JS VM 符号）与外部工具桥接（IDA/Ghidra/JADX 符号与书签双向导出/导入及冲突预览） | `ImportUnityIL2CPP()`, `ImportUnrealSDK()`, `ImportScriptVM()`, `ExportToolBridge()`, `PreviewToolBridgeImport()` |
| `diff.go` | 版本基线冻结、跨版本图谱差异（`added`/`removed`/`changed`/`migrated`）与证据失效检测 (`InvalidateEvidence`) | `GraphBaseline`, `GraphDiffResult`, `FreezeBaseline()`, `DiffAgainstBaseline()`, `InvalidateEvidence()` |

---

## 3. 持久化扩展（`revlab/store/`）

新增迁移 `revlab/store/migrations/0005_workbench_extensions.sql` 与 `revlab/store/workbench.go`（同时支持 PostgreSQL 与无库内存回退）：
- `revlab_struct_defs`：每个目标的结构体/协议布局定义。
- `revlab_verification_plans`：受控验证计划、审批记录、试验结果、恢复校验状态与双端裁决结论。
- `revlab_baselines`：冻结基线快照（图拓扑、已审符号、证据哈希、目标 SHA-256）。
- `revlab_timeline_events`：带单调 `seq` 的统一时间轴事件表。
- `revlab_target_policies`：目标资产授权等级（`read_only` / `authorized_test`）与模型出域脱敏策略（`allow_external` / `redacted_only` / `local_only`）。

---

## 4. 宿主机工具扩展（`revlab/hostd/`）

1. **`frida_auto.go`**：`FridaTraceRequest` 增加 `Mode`（`attach` 默认 / `spawn` 冷启动）与 `DiffPhase`（`baseline` / `triggered`）。
2. **`unicorn_boundary.go`**：`POST /v1/emulate/boundary` — 离线单函数边界推演（在独立 Python Unicorn 沙箱中执行受限指令步数与超时保护的边界值测试，检测非法内存访问/除零/异常，不接触真实进程）。
3. **`capability_matrix.go`**：`GET /v1/capabilities` — 返回当前宿主机 `OS × Format × Arch × Tool × VerifiedStatus` 真实能力矩阵。

---

## 5. 服务端 REST & SSE API 契约（`server/`）

统一前缀 `/api/revlab`，由 `server/revlab_routes.go` 注册：

| 类别 | 方法与路径 | 说明 |
|---|---|---|
| **增量同步 & 时间轴** | `GET /api/revlab/targets/{id}/events/stream` | SSE 增量事件流（支持 `Last-Event-ID` 续传） |
| | `GET /api/revlab/targets/{id}/timeline` | 统一时间轴查询（`since_seq`, `limit`, `kind`） |
| **主题图与定位** | `GET /api/revlab/callgraph/{targetId}/topic` | 按 `lens` 返回主题投影、非互斥证据与断链锚点 |
| | `POST /api/revlab/targets/{id}/locate/diff` | 行为/覆盖率差分定位 (`baseline` vs `triggered`) |
| | `POST /api/revlab/targets/{id}/locate/packet-backtrace` | 发包调用栈回溯并写入图谱与时间轴 |
| | `POST /api/revlab/targets/{id}/locate/watchpoint` | 内存读写观测映射回函数节点 |
| | `POST /api/revlab/targets/{id}/ingest-dump` | 运行时脱壳/内存 Dump 回流静态图 |
| **结构体与协议** | `GET/POST /api/revlab/targets/{id}/structs` | 列出 / 保存结构体定义 |
| | `DELETE /api/revlab/targets/{id}/structs/{structId}` | 删除结构体定义 |
| | `POST /api/revlab/targets/{id}/structs/decode` | 按结构体定义解码 Hex/字节并导出 C/Python |
| **多引擎与工具桥** | `POST /api/revlab/targets/{id}/adapters/import` | 导入 Unity IL2CPP / Unreal SDK / Lua-JS 元数据 |
| | `GET/POST /api/revlab/targets/{id}/bridge/sync` | IDA/Ghidra/JADX 双向符号与书签同步（含冲突预览） |
| **搜索、能力与安全策略** | `GET /api/revlab/targets/{id}/search` | 全局符号/节点/结构体/研究/证据检索 |
| | `GET /api/revlab/capabilities` | 聚合全宿主机能力矩阵 |
| | `GET/PUT /api/revlab/targets/{id}/policy` | 资产授权模式与模型出域脱敏策略 |
| | `POST /api/revlab/targets/{id}/ai-context` | 节点 AI 上下文检查器（冻结范围、脱敏统计、防提示注入数据隔离封装） |
| **受控验证引擎** | `GET/POST /api/revlab/targets/{id}/verifications` | 列出 / 创建受控验证测试矩阵 |
| | `POST /api/revlab/targets/{id}/verifications/{planId}/approve` | 显式审批门禁与审计留痕 |
| | `POST /api/revlab/targets/{id}/verifications/{planId}/run` | 执行离线边界推演或对照评估，输出调用栈归因双端裁决 |
| **基线、回归与多受众报告** | `GET/POST /api/revlab/targets/{id}/baselines` | 列出 / 冻结版本基线 |
| | `POST /api/revlab/targets/{id}/regression` | 与指定基线对比差异并标记失效证据 |
| | `GET /api/revlab/targets/{id}/export-report` | 按 `audience=rd\|security\|executive\|ci` 导出 Markdown / JSON / 脱敏报告 / SARIF 2.1.0 |
| | `GET /api/revlab/playbooks` | 内置商业级逆向 Playbook 模板目录 |

---

## 6. 前端商业级逆向 IDE（`web/src/components/revlab/`）

1. **5 套预设布局 + 现场恢复**（`page.tsx`）：研究模式 / 阅读模式 / 观测模式 / 对比模式 / 聚焦模式；支持「跟随选择 / 锁定对象」、快捷键（`⌘/Ctrl+K` 全局搜索、`Alt+←/→` 导航历史）与按 `(project, target, line)` 持久化现场。
2. **主题调用图升级**（`call-graph.tsx`）：4 视角 Lens 切换、非互斥证据徽章、显式断链节点、SSE 增量同步、点击节点打开右侧节点 AI 工坊。
3. **新增专业组件**：
   - `node-ai-workbench.tsx`：研究线主对话+节点锚点+升级分支、6 类节点动作、AI 上下文检查器（含防样本提示注入提示）、受控验证测试矩阵与审批执行面板。
   - `struct-inspector.tsx`：ReClass 内存结构体与协议检查器（字段表 + 实时 Hex 解码 + C/Python 导出）。
   - `locator-workbench.tsx`：多模态定位台（差分定位、发包回溯、Watchpoint、动→静 Dump 回流、Unity/UE/Lua 导入、IDA/Ghidra/JADX 桥接）。
   - `unified-timeline.tsx`：统一时间轴回放、Playbook 模板中心、OS×格式×工具能力矩阵与出域脱敏策略设置。
   - `global-search-dialog.tsx`：跨符号/节点/结构体/研究/证据全局检索面板。
   - 升级 `project-report.tsx`：版本基线冻结、回归差异、失效证据告警与 4 受众格式导出（含 SARIF 2.1.0）。
4. **5 语言 i18n 对齐**：同步更新 `zh-CN`、`en`、`ja`、`ko`、`zh-TW`（视仓库实际语言字典文件保持 100% 键对齐）。
