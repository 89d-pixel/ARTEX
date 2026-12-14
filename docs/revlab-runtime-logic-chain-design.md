# RevLab 运行时全链路逻辑设计

状态：设计交付，未实现、未执行设备验证、未构建或发布。
目标文件：docs/revlab-runtime-logic-chain-design.md。
源码基线：本轮 /Users/leo/Desktop/ARTEX 工作树，HEAD 为 37ac9628；包含已有未提交修改与未跟踪实现，不能把 HEAD 或 3.1.0 安装包当作当前源码。
本次实际操作范围：阅读源码、创建本文、检查本文；文中接口、迁移、测试和脚本均为后续实施项，除明确标注的现有能力外不得视为已存在。

## 1. 产品决策、交付边界与总体架构

### 1.1 主线与默认选择

产品主线为：项目与样本导入 → 全样本或研究线运行 → 静态定位 → 绑定设备并采集基线 → 动态观测 → 实验预览与确认 → 有界执行 → 前后证据对照 → 自动测试及操作员复核 → 逻辑重建与代码版本 → 恢复复测 → 报告或重建工程导出。

默认选择如下：

1. 使用现有 RevLab 项目、Target、研究线、analysis run 和独立 task；不建立另一套分析项目模型。
2. 运行时实验放在运行详情区域，图节点和代码符号提供入口；不增加一个割裂的顶层 Frida 页面。
3. Server 到 hostd 使用新增 REST 适配层，共用 toolFridaRun 的执行核心；不新增 handler 专用 MCP 会话客户端。
4. 动态观测继续使用现有 Frida trace，组件采集使用现有运行时快照，重建使用 Code Recovery，事件展示使用现有 timeline/SSE。
5. 执行事实、效果验证、恢复结果、代码版本和安装版本分别记录。exit 0、窗口到时、截图、代码保存、APK 安装均不能相互替代。
6. 所有会改变设备状态的提交先存记录再执行；未知结果先对账，不自动重跑。
7. 首轮可执行修改以用户确认的新建自有调试 App 为验收对象，包含本地模拟客户端授权状态、返回分支和计分状态；不是仅做只读面板。
8. 首轮受控执行入口绑定测试夹具清单中的包、构建摘要、目标和脚本。其他样本复用观测、证据、人工实验归档、研究和版本模型。
9. 本文不提供用于任意目标的授权绕过脚本、自动 Smali/Native 破解补丁转换或自主进攻执行链。通用脚本可归档、预览；未经夹具注册的脚本不通过新首轮自动执行入口执行。
10. 持久 APK 阶段落实自有源码/重建测试工程的显式源码变更、构建、签名、安装和回退。任意二进制补丁自动生成不作为已设计能力，不能在交付声明中省略这个边界。

首轮最小可用闭环由 P0、P1、P2 组成，分别可运行和验收。P3 是持久自有版本与工程导出，P4 是平台适配；不要求一次完成所有平台。

### 1.2 架构与数据流

    Web 工作区 / AI 工具适配器
      → RuntimeScope 与预览/审批服务
      → ExperimentService / ObservationService / RestorationService
      → 已有 callHostd + workspace/upload
      → hostd REST 运行注册表
      → 共享 Frida 执行核心 / 既有 trace / snapshot / app-action
      → 逐次观测、执行日志、附件与追加事件
      → 调用图投影、研究台账、Code Recovery、综合报告

新增服务负责作用域、状态、对账和证据，不再实现另一套注入、跟踪或反编译引擎。
hostd 运行注册表是受控进程生命周期和持久结果查询，不是一个可执行任意 shell 的任务平台。
浏览器不访问 hostd token，不直连设备执行接口；Server 继续使用已有端点、私网访问及鉴权限制。

## 2. 真实源码能力、缺口与发布差异

以下为本轮核对的 path:line 锚点。插入位置以函数名为稳定锚点，行号用于定位当前工作树。

| 源码锚点 | 当前实际行为 | 缺口及决定 |
|---|---|---|
| revlab/docs/REVLAB-DESIGN.md:415 | 授权 VIP 校验示例描述静态、动态、修改、验证及补丁路径 | 工作流示例不等于实现；不把示例第六轮当作现有自动补丁引擎 |
| revlab/docs/REVLAB-DESIGN.md:333 | revlab_frida_run 等 mutating 工具推荐走 intercept 人工审批 | 新 REST 必须有服务端审批记录；工具注解本身不等于 handler 已执行审批 |
| revlab/docs/REVLAB-DESIGN.md:337 | 明确没有专用补丁重签等 MCP 工具 | 工具名称、目录和宿主安装状态不能替代可调用 API |
| revlab/docs/REVLAB-DESIGN.md:453 | Frida 契约是 device_id/target/task_id/script_rel_path/timeout_sec | 新旧适配器共用核心并保持输出语义 |
| server/revlab_callgraph.go:1263 | revlabAnalyzeStatic 读取样本及静态缓存 | 保留按样本 SHA 的缓存，记录新增 extractor 版本后才能作兼容性判断 |
| server/revlab_callgraph.go:1317 | 调 callgraph.ExtractStaticSkeleton | 静态骨架不等于完整 JADX/IDA 反编译 |
| revlab/callgraph/static_extract.go:93 | ExtractStaticSkeleton 静态入口 | 保留现有格式处理，缺少源码显示为缺口 |
| revlab/hostd/mcp_http.go:990 / :1135 / :1279 | toolIDAAnalyze、toolGhidraAnalyze、toolNeverDAnalyze | 复用其任务路径、工具发现、输出；能力缺失明确显示 unsupported/unconfigured |
| revlab/hostd/mcp_http.go:739 / :891 | decompilerCacheManifest、decompilerCacheDir | 缓存来源与样本摘要、引擎/版本/选项对应，不跨样本套用 |
| revlab/mcp-static/server.py:1368 | apktool 用于静态 manifest decode | 没有据此获得 APK build/sign/install 事务 |
| revlab/callgraph/adapters.go:821 / :1119 | ExportToolBridge、PreviewToolBridgeImport | JADX/IDA/Ghidra 符号桥可复用，不声称存在独立 hostd JADX 执行函数 |
| server/revlab_workbench.go:827 / :863 | revlabBridgeExport、revlabBridgeImport | 保持节点身份与注释映射；引擎导出先预览再合并 |
| server/revlab_code.go:378 / :505 / :788 | 代码树、代码内容、符号映射 | 语义名称不替代原始符号、地址和证据 |
| server/revlab_automation.go:438 | revlabTargetDynamicTrace 同步完成跟踪 | 缺少 project/run/branch 的完整逐次记录 |
| server/revlab_automation.go:599 / :667 | 累计命中回写及 dynamic_trace 时间线 | 总命中数不能证明某次实验；新增 observation provenance |
| server/revlab_automation.go:1004 / :1736 | 命中映射、调用关系、摘要样本生成 | 复用映射和脱敏，新增调用事件身份与幂等投影 |
| revlab/hostd/frida_auto.go:276 / :291 | handleDeviceFridaTrace 只支持 attach | Server 当前接受 spawn 的分支不能当作 hostd 已支持 spawn |
| revlab/hostd/frida_auto.go:330 / :355 / :415 | 确保 Frida、可启动应用、可能前台激活 | 观测准备阶段也可能改变设备；预览不得调用这些动作 |
| revlab/hostd/mcp_http.go:1860 | toolFridaRun 运行任务内 Frida 文件 | 无供 UI 调用的持久执行身份、状态查询、停止和恢复证明 |
| revlab/hostd/mcp_http.go:1893 / :1897 | 默认 15 秒，使用 -N 或 -p attach | 不会 spawn/launch；当前非法时长可能回落默认，统一改为严格拒绝 |
| revlab/hostd/mcp_http.go:1909 | 返回 exit_code、timed_out、截断输出 | 执行结果不等于行为验证；无原值/实验值的结构化证明 |
| revlab/hostd/devices.go:94 / :104 / :107 | 已注册快照、ensure、trace 等设备路由 | 新执行路由插入此注册函数，不创建独立无鉴权 mux |
| server/revlab_devices.go:499 | callHostd 发送 REST 请求 | 复用；新调用不使用 revlabHostdSyncTool 作为 MCP 客户端 |
| server/revlab_hostd_sync.go:625 / :638 | actool.CoreTool 的自动文件同步包装器 | 仅为 LLM 工具包装，不是 handler JSON-RPC 客户端 |
| server/revlab_hostd_sync.go:506 / :736 | 受限上传及 missing-artifact 后的包装器重试 | 可复用上传；不能复制“再调用一次工具”的行为进入实验未知结果处理 |
| revlab/hostd/devices.go:1047 / :1110 / :1123 | 上传校验 SHA，最后 rename 写入 | 当前可覆盖目标路径；实验命名空间需要 no-replace 约束，单靠旧接口不保证不可变 |
| server/revlab_runtime_snapshots.go:51 / :57 | GET/POST 注册函数；runtimeScope 接收快照请求 | 提取通用 scope，保留快照专有字段 |
| server/revlab_routes.go:323 | 主路由只有旧 GET-only 注册 | 删除该行，改调 registerRevlabRuntimeSnapshots，避免重复 GET panic |
| server/revlab_runtime_snapshots.go:133 / :267 / :302 | 基线匹配、完整性下载、组件 Target 归档 | 复用；增强进程与安装身份，不虚构匿名内存/私有文件采集 |
| revlab/hostd/runtime_snapshot.go:273 / :372 | 单一可调试主进程、安装文件映射采集 | 要求 run-as 调试访问；私有数据、匿名映射及目录外动态组件仍是缺口 |
| server/revlab_analysis_runs.go:105 / :453 | analysis_run_v1 与独立 task 绑定 | 实验直接归属既有 run/task，不为每次点击创建新的分析任务 |
| server/revlab_analysis_runs.go:430 / :596 | 动态等待及 hasRuntimeReview | 用精确观测/review 作为新运行完成依据，累计图命中仅作历史摘要 |
| web/src/components/revlab/call-graph.tsx:4850 / :7059 | 节点详情和整图动态跟踪 | 增加所选节点及当前运行动作，不默认跟踪的节点就是所选节点 |
| web/src/components/revlab/analysis-run-panel.tsx:163 | 挂接 RuntimeHistoryPanel | 不能简单替换为缺 props 的 RuntimeSnapshotPanel |
| web/src/components/revlab/runtime-snapshot-panel.tsx:127 / :133 | 需要 value/onChange/disabled/onWriting | 用 RuntimeSnapshotSection 包装及提升写入状态 |
| web/src/components/revlab/runtime-history-panel.tsx:15 | 归档快照浏览 | 保留旧 hostd/只读场景历史能力 |
| web/src/components/revlab/device-screen.tsx:592 / :816 | 控制租约；截图仅本地下载 | 需新增服务端截图附件归档；本地下载不是实验记录 |
| web/src/components/revlab/device-center.tsx:883 | 安装已有样本 | 安装反馈不等于安装身份复核及自动验收 |
| server/revlab_code_recovery.go:54 / :88 / :329 | 注释、代码版本路由、不可变文件发布 | 缺少结构化实验引用、版本父链、恢复版本、工程导出 |
| server/revlab_verification.go:391 / :405 | 模拟边界执行或评价提交的 trials | 并不是通用 Android 设备测试动作驱动 |
| revlab/hostd/devices.go:935 / :1669 | 单 APK 安装；launch/stop/debug_info | 不支持完整 split 安装事务或 APK/数据回滚 |
| server/revlab_sync.go:358 / :388 / :466 | 事件持久化、timeline、SSE | 复用展示与续读，新增稳定来源事件 ID 和作用域过滤 |

### 2.1 3.1.0 发布基线不能替代新功能验收

docs/revlab-3.1.0-release.md:13 明确未启用运行时采集 POST，sidecar 复用 3.0.2；:18 说明本轮未重跑全套测试，:23 不声称原生按钮或真机完整流程通过。
dist/revlab-3.1.0/manifest.json:8 记录旧 hostd 来源，:40 说明发行范围；源头摘要与安装后摘要需要区分签名前后阶段，不能只看版本标签。
dist/revlab-3.1.0/task-state-check.json:2 的 tasks 为空，:5 已说明未独立验证历史任务暂停。
dist/revlab-3.1.0/startup-check.json 和 shutdown-check.json 证明当次基础启停，不能证明修改、验证、恢复。
发行目录包含 App、ZIP、服务端二进制、镜像构建/部署日志、manifest/source-manifest/artifacts、启停检查和 before-app.zip。
docs/revlab-3.1.0-release.md:36 说明 ZIP 不包含数据库或服务镜像；:38 记录原 App 与镜像的回退资源。

## 3. 信息架构、选择状态和样本模型

### 3.1 统一工作区状态

在 web/src/app/(main)/function/revlab/page.tsx 现有项目工作区状态附近新增 RuntimeSessionContext 的提供者，复用 activeLineId、当前项目和 Target。
上下文保存 projectId、targetId、targetSHA、lineId、mode、selectedRunId、selectedExperimentId 及绑定草稿；服务端结果仍为事实来源。
AnalysisRunPanel 增加显式“设为当前运行”。查看其他历史运行不切换写入归属；没有选择运行则修改入口不可用。
URL 可保存 run_id、experiment_id 以支持深链接；不能在 localStorage 保存审批许可或宿主 token。
项目、样本或运行切换时递增 scopeEpoch，撤销旧请求订阅，清除草稿确认和预览。已在服务端执行的任务不因此停止。
全样本与专项研究线使用同一个 Target 静态基线，但拥有不同 run/task；研究线事实经复核后进入项目级汇总。

| 工作区 | 入口与新展示 | 复用组件/状态 |
|---|---|---|
| 概览 | 当前运行、缺口、待验证/待恢复实验、下一步入口 | project-overview、analysis-outcome-panel、AnalysisRunPanel |
| 代码与符号 | 观测当前符号、实验预览、证据侧栏、版本对比 | project-code-reader、CodeRecoveryPanel |
| 调用图 | 节点右键和抽屉提供观测/准备实验/验证/恢复 | NodeInspectorPanel，共用 action dispatcher |
| 实时投屏 | 当前 scope、进程、自动动作状态、归档截图、人工接管 | DeviceScreen 与控制租约 |
| 研究线 | 观察事实、推断、冲突、缺口、实验引用 | ProjectResearch 与现有 evidence ledger |
| AI 任务 | 生成假设、计划和重建草稿；显示待人工确认 | 既有任务入口、Planner/Worker |
| 综合报告 | 实验和恢复覆盖、未验证部分、代码版本来源 | project-report 与服务端报告门槛 |
| 设备中心 | 安装夹具、启动目标、读取进程、当前安装与占用 | DeviceCenter、device-app-picker |
| 宿主机 | 能力协议、构建身份、未对账执行 | host-selector、capabilities |
| 武器库 | 工具存在/接口支持/适配支持/验收完成四层状态 | toolkit-panel |
| 环境体检 | Frida/bridge/ABI、调试访问、协议及测试驱动 | environment-doctor |

运行时详情内部结构固定为：绑定与基线、实验草稿、执行、前后对照、验证、恢复、历史。
不复制项目/研究线选择器，也不允许图节点菜单自行选择另一台默认设备。

### 3.2 Target、组件和安装集合

每个可追溯输入是 Target，以文件 SHA、格式、平台和来源描述；项目对象角色沿用 primary/component/version/companion。
首轮支持单 APK 的完整设备链；DEX/JAR/SO 支持归档、代码阅读与现有可用静态能力，不能直接当可安装 App。
APK 内组件保留 parent_target_id、容器内路径、组件 SHA、ABI 和提取来源。运行时组件继续复用 runtimeComponent 的同项目/同 run/task 隔离。
split APK 后续引入 InstallationSet：base + 有序 split 清单、每项 SHA/ABI/配置、包名、versionCode、证书集合和安装集合摘要；不把 ZIP SHA 当设备当前包 SHA。
InstallationSet 未实现时，UI 阻止“完整安装/恢复 split 包”，不能只安装 base.apk 冒充完整验收。
IPA/Mach-O/ELF/PE 继续复用现有 Target/静态骨架及代码模型；动态执行、附着权限和恢复证据由平台适配器分别声明。

### 3.3 静态分析、反编译与映射

revlabAnalyzeStatic 只负责现有静态骨架；IDA/Ghidra/NeverD 调现有工具入口。JADX 复用现有配置的 REA/JADX 分析和 bridge 导出/导入，不臆造 toolJADXAnalyze。
apktool 当前静态 decode 仅提供包结构/manifest，不作为持久重打包服务。
所有引擎结果记录 input_sha、tool、tool_version、options_digest、artifact_sha、node_id、原始符号、文件/行或 module+RVA。
重命名保留 SymbolMappingRecord 的原名、语义名、来源和 reviewed；点击仍按稳定 node_id 定位。
反编译缓存命中必须匹配完整输入摘要及适用引擎清单；新增 extractor_version 后，旧无版本缓存显示 legacy，而非声称新版本已重新分析。
静态边、实际调用边、AI 推断边分别有 provenance。语义标签与函数名相似不能成为 fact，也不能自动生成实验执行目标。

## 4. 用户旅程：操作、接口、执行、存储与反馈

| 步骤 | 用户在哪里操作 / 前端状态 | API → 服务端 | hostd / 设备 | 存储与反馈 |
|---|---|---|---|---|
| 1 导入并选择 | 项目、样本上传/设备导入，选择全样本或研究线 | 现有项目/样本接口；analysis-runs → revlabAnalysisRuns | 导入来源可为现有 pull-apk | Target、ProjectObject、analysis_run_v1；显示样本摘要与作用域 |
| 2 建立运行 | AnalysisRunPanel 创建/选定 run | prepareAnalysisRun 校验本地文件、分配独立 task | 不自动进行设备修改 | run/task 绑定持久化；inventory 未完成禁用实验 |
| 3 静态定位 | 调用图或代码选择真实节点 | analyze-static、code/tree、code/file、bridge | 按需调用已配置静态引擎 | 静态图、原文和符号映射；显示缓存、工具、缺口 |
| 4 绑定预检 | RuntimeSnapshotSection 选择 host/device/package/branch | runtime/preflight → resolveRuntimeScope、进程身份服务 | 只读检查在线、已安装包、PID、调试访问、ABI、版本 | 返回能力与阻塞项；不在预览时调用 ensure/launch |
| 5 启动与基线 | 设备中心明确启动；运行详情采集 baseline | 现有 app-action；runtime-snapshots → captureRuntimeSnapshot | 现有 launch、run-as 安装映射采集 | 快照实体、任务附件、组件 Target；采集范围和缺失项可见 |
| 6 动态观测 | 节点“观测”或运行详情选择观测点 | runtime-observations → 复用 trace 服务 | attach；经确认的 setup 才可 ensure；无静默选设备 | 独立 observation 与命中事件；图按本次观测覆盖层显示 |
| 7 预览实验 | 节点菜单/运行详情选择 return_override 或 script | runtime-experiments/preview | 不执行设备操作 | 固定 spec、脚本 SHA、影响清单；展示目标/时限/恢复方式 |
| 8 确认并执行 | 预览页明确确认后 execute | 审批 grant、CAS、绑定锁、任务 worker | 上传并校验脚本，调用共用核心，保存执行日志 | 202 + experiment/execution ID；真实 preparing/running/collecting 状态 |
| 9 观察执行 | 实验详情与投屏；允许停止/接管 | GET 状态、stop、证据归档 | 有界运行、输出/结束原因、受控 UI 动作 | 退出码、timed_out、输出、断连及对账态分别展示 |
| 10 前后对照 | 对照页选择基线与本次观测 | 同 scope 的 observation/snapshot/evidence | 采集新鲜画面、日志、组件和调用事件 | 原值/基线值/实验值分列；同 scope 才可比较 |
| 11 复核 | 自动测试摘要 + 操作员 verified/rejected | reviews → 追加不可变 review | 不因点 verified 自动重新执行脚本 | 人工身份、说明、证据清单；自动与人工结果分开 |
| 12 重建 | 研究线“记录事实/推断”，代码页“引用实验” | 现有研究接口、Code Recovery 扩展 | 无设备副作用 | 反编译原文、重建代码、推断、缺失、diff、不可变引用 |
| 13 恢复 | 实验恢复页分别选择停止/禁用/重启/复测 | stop、availability、restorations | 只停止本执行器；必要时指定包 stop→launch；新基线 | 不改变原执行历史；恢复证明不齐则 pending/unknown |
| 14 版本与导出 | 代码版本/报告；后续安装版本页 | recovery restore/export；package version 服务 | 持久版本仅在独立安装事务中变化 | 历史新建版本、不覆盖；清单注明验证范围和缺口 |

## 5. 通用作用域、预检与确认

### 5.1 Scope 类型与检查顺序

新增 server/revlab_runtime_scope.go，定义 RuntimeScopeInput、ResolvedRuntimeScope、RuntimeScopeAccess。
RuntimeScopeInput 字段为 project_id、run_id、host_id、device_id、package、branch；target_id 来自路径。
ResolvedRuntimeScope 增加 target_sha256、task_id、analysis_mode、research_line_id、项目绑定版本和安装/进程身份。
runtimeSnapshotRequest 提供 Scope() 适配；phase、baseline_id、consent 仍是快照专有字段。实验、观测、恢复各有自身请求类型。
不修改 analysis-runs 已有线上的 JSON 字段约定：body 使用 analysis_mode/research_line_id，列表查询使用 mode/line_id；不要因命名相近误判或重写兼容性。

检查顺序：认证 → 项目包含目标 → run 属于项目/目标且样本 SHA 匹配 → inventory 已完成 → 独立 task 身份及绑定 → feature 研究线 → 写操作的现有设备绑定 → 精确 host/device/package → 安装与进程身份。
请求中的 task_id、操作者和“已验证”字段不能作为可信输入；由服务端解析。
历史读取与设备写入分开：历史不要求设备在线，也不以当前新设备绑定覆盖旧记录；仍校验项目/目标/run 的访问权限。
普通运行已取消/失败后禁止新实验执行，但允许对其已有实验停止、对账、恢复和读取。这些清理权限不得受普通 write 禁用规则阻塞。
目标/项目删除需阻止仍有活动或未对账实验；现有删除阻塞展示增加相关引用，不能删除记录后丢失清理入口。
branch 只表示研究分支；它不是设备隔离边界、不是签名身份、不是锁分片。

### 5.2 预检契约

新增 POST /api/revlab/targets/{id}/runtime/preflight，请求 {scope, node_ids, operation_kind}。
返回 {resolved_scope, capabilities, installation, process, checks, executable, blockers}。
process 包含 pid、uid、process_instance（启动标记和宿主启动 epoch）、package；不能仅按可复用 PID 判定同一实例。
installation 包含包名、版本、证书指纹、base_apk_sha256、后续 installation_set_sha256。身份读取是新增能力，复用现有包路径/拉取/摘要代码，不假定 debug_info 已返回所有字段。
只支持已运行进程；UI 显示“先启动目标”，启动走独立 app-action。PID 或安装版本改变使预览失效。
缺少 runtime_experiments_v1 能力时，新入口禁用但历史仍可读；不能只检查 hostd Version 字符串，因为 revlab/hostd/types.go:20 当前为固定 0.1.0。
新增能力响应带协议版本、构建 revision、支持 kind/limits、运行查询与停止能力。旧 hostd 缺失字段视为不支持。

### 5.3 审批和预览

预览内容包含规范化 scope、目标身份、node/source 定位、脚本全文与 SHA、超时、setup 动作、预计影响、已知未知项、恢复计划和基线引用。
预览有效期默认 10 分钟；任何脚本、参数、节点、包/进程、安装 SHA、设备、时限或恢复动作变化都必须重新预览。
新增 POST /runtime-experiments/{id}/approvals，interactive actor 对 preview_sha256 确认，生成服务端 approval_id；不能仅凭客户端 consent=true 认定审批完成。
approval 绑定 actor、scope_digest、spec_digest、script_sha、允许动作、过期时间和单次 execution；重试读取同一执行不再次消耗许可。
Worker 不能自行签发 approval；通过 intercept 的 mutating 请求还必须引用适用于当前 spec 的许可。
REST 复用认证与明确的操作员确认服务，不绕过审批直接调用旧 MCP 工具。MCP 注解继续保留，但不声称注解可自动保护 REST handler。

## 6. 实验与观测接口契约

### 6.1 基本路由与错误

B 表示 /api/revlab/targets/{target_id}/runtime-experiments。
所有 GET 使用显式 project_id/run_id 查询；所有写操作使用 body.scope，不接受同字段 query/body 双来源。
未知字段、重复 scope 查询参数、尾随 JSON 和控制字符拒绝；响应带 schema_version=1、revision 和 no-store。
所有自定义 ID 由服务端生成，客户端只提供幂等键和已存在资源的引用。

| 方法与路径 | 请求核心 | 响应 / 副作用 |
|---|---|---|
| POST B/preview | scope、kind、fixture_manifest_id、node_ids、operation、baseline_observation_id、timeout_sec | 201 {experiment,preview,script,impact,restore_plan}；存草稿，不运行 |
| POST B/{id}/approvals | scope、expected_revision、preview_sha256、consent | 201 {approval_id,expires_at,revision}；记录人工确认 |
| POST B/{id}/execute | scope、expected_revision、approval_id、preview_sha256、idempotency_key | 202 {experiment_id,execution_id,state,revision,status_path} |
| GET B | project_id、run_id、cursor、limit | 200 {experiments,next_cursor}，默认 50、最大 100 |
| GET B/{id} | project_id、run_id | 200 {experiment,execution,observations,reviews,restorations,latest_event_no} |
| GET B/{id}/events | project_id、run_id、after_event_no、limit | 按事件号增量查询，首轮不另造输出 WebSocket |
| POST B/{id}/stop | scope、expected_revision、idempotency_key | 202 {operation_id,state}，仅请求停止 |
| POST B/{id}/reconcile | scope、expected_revision、action、note、evidence_ids | 返回对账记录；action=query_hostd/reject/start_verification，不重新 execute |
| POST B/{id}/reviews | scope、expected_revision、verdict、note、evidence_ids | 201 {review,revision}；不可变追加 |
| POST B/{id}/restorations | scope、expected_revision、idempotency_key、action、consent | 202 {restoration_id,state}；stop_check/restart_and_verify |
| PATCH B/{id}/availability | scope、expected_revision、enabled | 200 状态；影响后续执行许可，不假装停止当前进程 |
| GET B/{id}/export | project_id、run_id、event_no | ZIP，固定事件水位及证据清单摘要，不运行设备 |
| POST /targets/{id}/runtime-observations | scope、node_ids、purpose、experiment_id、duration_sec、setup_consent | 202 {observation_id,state,status_path} |
| GET /targets/{id}/runtime-observations/{observation_id} | project_id、run_id | 逐次命中、调用/缺口、附件和状态 |
| POST B/{id}/evidence | scope、kind、purpose、observation_id、capture_options | 202 {capture_id}；受控的新鲜截图/有界日志采集 |
| GET B/{id}/evidence/{evidence_id} | project_id、run_id | 认证后的固定附件；不接受任意路径 |
| POST B/{id}/tests | scope、expected_revision、suite_id、phase、idempotency_key | 202 {test_run_id,state}；受支持夹具测试计划 |
| GET B/{id}/tests/{test_run_id} | project_id、run_id | 自动断言、步骤、附件、清理和恢复结果 |

错误 envelope 为 {error:{code,message,retryable,experiment_id?,active_experiment_id?,current_revision?}}。
400 输入错误；403 无操作权限；404 不可见或不存在资源；409 scope/摘要/并发/CAS 冲突；413 超限；422 操作不支持；501 hostd 协议能力不足；502/503 上游或服务故障。
宿主 401/403 映射为配置类错误，不能把浏览器用户登出，沿用 revlabRelay 的原则。
HTTP 成功仅表示该 API 的请求语义成功，不自动产生 verified。

### 6.2 规范化请求示例

以下 ID 与摘要为示例占位，实际值由服务端返回；不是可直接针对外部应用执行的脚本。

    {
      "scope": {
        "project_id": "project-fixture",
        "run_id": "run-fixture",
        "host_id": "host-lab",
        "device_id": "device-lab",
        "package": "io.artex.revlab.fixture",
        "branch": "entitlement-display"
      },
      "kind": "return_override",
      "fixture_manifest_id": "fixture-build-id",
      "node_ids": ["registered-fixture-node"],
      "operation": {
        "target_key": "local_display_branch",
        "return_type": "boolean",
        "value": true
      },
      "baseline_observation_id": "obs-baseline",
      "timeout_sec": 15
    }

script 模式的 operation 使用 {script_artifact_id,script_sha256,parameters}；artifact 必须属于该 scope，执行时还要匹配夹具注册清单。
未经注册的自定义脚本仍可保存/阅读/导出为草稿，响应 executable=false 和明确 blockers；不把归档成功描述为可执行。
预览返回 canonical_target、source_locator、spec_sha256、script_sha256、process_identity、effects、unknown_effects 和 restore_plan。
execute 不再接收脚本文本或参数；只能执行已经审批的固定版本。一次新执行需要新实验身份；首轮不在原实验上增加“重跑”歧义。

### 6.3 快照复用与 phase

主路由删除旧 GET-only 后调用 registerRevlabRuntimeSnapshots；必须新增主 mux 注册测试，不能只直接测试 handler。
快照继续使用 baseline/authenticated；authenticated 表示正常人工登录之后的采集，不是“修改成功”。
before/after/recovery 是 observation.purpose，与登录阶段分开。实验引用快照，不把 experiment_after 强塞进旧 phase 枚举。
RuntimeCapture 新增可选 schema_version、process_identity、installation；新采集能力要求这些字段，旧归档仍允许显示 identity_unknown。
复用 downloadRuntime 的全批完整性校验与 runtimeComponent 归档。无新增安装映射组件是合法结果，不推断没有登录变化。
采集浏览器截止时间调整到 210 秒，覆盖现有服务端 3 分钟预算和 hostd 90 秒；网络失败刷新历史并明确结果可能未知，不立即自动重采。
首轮快照主接口保持兼容同步响应；自动测试通过提取后的服务函数调用，避免服务器回环 HTTP。

## 7. 共享执行核心、类型限制与 REST 对账

### 7.1 为什么选 REST

当前 revlabHostdSyncTool 不是 handler 客户端。使用 /mcp 需要 initialize、Mcp-Session-Id、MCP-Protocol-Version、会话复用及 404 重建、超时鉴权、isError 和 content JSON 解包。
本方案不走这条新客户端路径，复用 callHostd。新执行接口返回类型化 JSON，避免把 content[0].text 当成无需验证的执行结果。
现有 MCP 路由保持原协议；MCP 与 REST 只在传输适配不同，共享校验和执行函数，测试强制对等。
对于历史 MCP 结果导入，记录会话错误/isError/非 JSON content 为证据缺口；不会为此从 handler 自动 initialize 并重放旧修改。

### 7.2 hostd 改动和运行契约

新增 revlab/hostd/frida_run.go：FridaRunRequest、FridaRunResult、validateFridaRun、runFridaScript。
在 mcp_http.go:1860 将 CLI 校验、准备与运行提取出来；toolFridaRun 只解析旧参数并调用共享核心，再包装 MCP 返回值。
新增 revlab/hostd/frida_runs.go：运行注册表、按绑定互斥、日志、状态查询、停止和启动恢复；在 devices.go:94 注册以下路由：

| 路由 | 输入 | 结果 |
|---|---|---|
| POST /v1/devices/{id}/frida/run | execution_id、experiment_id、task_id、package、process_identity、script_rel_path、script_sha256、timeout_sec、approved_spec_sha256、fixture_manifest_id | 202 接受；相同 execution+摘要返回同一记录；冲突 409 |
| GET /v1/devices/{id}/frida/runs/{executionID} | executionID 与受信 Server 鉴权 | 包含状态、进程、脚本摘要、输出和最近日志序号 |
| POST /v1/devices/{id}/frida/runs/{executionID}/stop | 同 execution 身份、操作 ID | 请求取消；完成/分离证据通过 GET 返回 |

host_id 来自 hostd 配置，device_id 来自路由；重复字段不一致直接拒绝。
REST 不执行调用者提供的任意命令或工具名；脚本路径由 Server 创建，仍受任务目录限制及摘要核验。
旧 MCP 数字 PID 目标在共享核心中解析为规范化 package/process identity，无法确定归属时拒绝，避免绕过同包锁。
旧 MCP 仍返回现有 exit_code、timed_out、frida_started、frida_server_pid、stdout、stderr；新增身份字段为兼容扩展。
旧 MCP 调用也进入相同绑定锁和运行管理，取消与截止沿用上下文，不能通过另一种传输并发修改同一包。

### 7.3 时限与输出

默认脚本窗口 15 秒，允许 1–60 秒；显式 0、负数、61 或非整数拒绝，只有省略才使用默认。
准备阶段最多 90 秒，脚本运行最多 60 秒，停止收尾最多 10 秒；总预算 160 秒，服务端监控预算 180 秒。
POST/GET/stop 控制请求采用短请求预算；设备执行不被浏览器 30 秒超时直接取消。超时预算分别记录，不能把上传超时显示为脚本已经执行。
stdout 最多 16384 字节，stderr 最多 4096 字节，截断为完整 UTF-8 边界并记录原始计数/截断标志；不允许先无界内存收集再截断。
为 ToolExecRequest 增加可选输出限额，Frida 核心启用；其他工具行为保持兼容。CommandRunner 测试替身遵循相同契约。
输出实时采样允许追加有界片段；尚未提供流式输出时 UI 显示“输出待执行器返回”，不得伪造实时日志。

FridaRunResult 固定字段：
execution_id、experiment_id、state、started_at、finished_at、duration_ms、preparation_ms、exit_code（未知为 null）、timed_out、termination_reason、stdout、stderr、stdout_truncated、stderr_truncated、script_sha256、process_identity、detach_status、host_epoch、error。
timed_out=true 是窗口终止事实：可能有有效观测，也可能没有挂上目标；不是自动失败，也不是自动验证成功。
exit 0 只说明执行器退出；不证明方法命中、界面改变、恢复完成或重建语义正确。

### 7.4 return_override 目标校验

首轮只解析夹具清单内的目标，不接受自由定位任意应用函数的执行请求。校验器是修改契约的一部分，不能直接复用较宽松的 trace sanitizer。

| 对象 | 严格规则 | 首轮拒绝 |
|---|---|---|
| Java 类 | 完整二进制类名，逐段解析标识符，与注册清单和真实节点对应 | 正则、通配符、空段、控制字符、NUL、脚本表达式 |
| Java 方法 | 单个真实方法名及清单中精确重载签名，返回类型已知 | 构造器、类初始化器、歧义重载、缺失签名、语义别名替代原名 |
| Native 模块 | 模块 basename、ABI、SHA 与本次安装身份相符 | 路径、未知模块、版本不符 |
| Native 符号/RVA | 二选一；符号来自清单；RVA 解析为无溢出十六进制整数，校验可执行区间 | 绝对进程地址、符号与 RVA 同时输入、越界、未解析地址 |
| 返回值 | boolean 或 int32，与清单声明匹配；int32 严格范围且拒绝小数 | pointer、object、string、array、float、int64、struct、void |
| 模板数据 | json.Marshal 序列化为数据，固定模板及版本，禁止拼接 JS | 用户 JS 片段、注释闭合符 */、反引号、${、控制字符 |

这些转义拒绝规则针对结构化选择器/模板字段；不能声称扫描几个字符就证明完整自定义脚本安全。
自定义 script 的可执行版本必须与夹具注册的代码摘要匹配，修改任何字节使原许可失效。
后续参数变更、方法替换和 Native 变更需要各自 effect/restore 适配器和独立验收；本文不提供面向任意目标的通用修改模板。

## 8. 数据、幂等、互斥、事件与故障状态

### 8.1 持久化记录

现有 analysis run 和 snapshot 继续使用各自 entity kind。新增实验记录使用专门事务表，避免 UpsertEntities 的最后写入覆盖充当 CAS。
迁移放 revlab/store/migrations/0008_runtime_experiments.sql；不改 db/migrations。实施前若已有同号新迁移，顺延编号并保持连续测试。
新增 revlab/store/runtime_experiments.go，提供 SQL 与内存存储对等实现。

| 记录 | 必需字段 / 约束 |
|---|---|
| Experiment | id、schema_version、完整 resolved_scope、sample_sha、installation、process_identity、kind、canonical_target、spec_sha、script_sha/path、baseline_observation_id、preview/approval、enabled、四类状态、revision、创建更新时间 |
| Execution | execution_id、experiment_id、host_epoch、dispatch_started_at、accepted_at、deadline、started/finished、结果字段、原始错误分类；一个实验最多一个 execution |
| Observation | observation_id、scope、experiment_id（可空）、case_id、purpose、process/installation、起止时间、node_ids、invocations、summary、warnings、missing、evidence_refs |
| Review | review_id、experiment_id、event_watermark、actor、verdict、note、evidence_manifest_sha、created_at；追加不可覆盖 |
| Restoration | restoration_id、experiment_id、请求动作、清理步骤、前后进程身份、恢复观测/测试、state、unknown_effects、操作者 |
| TestRun | test_run_id、suite_id/version、phase、scope、steps、assertions、artifacts、cleanup、automated_verdict；不写人工 verdict |
| Artifact | artifact_id、scope、kind、相对路径、SHA、size、mime、created_at、redaction_version、truncated、capture_source |
| BindingLock | host_id+device_id+package 唯一、owner_experiment_id、acquired_at、state；没有靠 TTL 强制释放的未知执行 |
| Event | experiment_id、event_no、source_event_id、actor、kind、payload、created_at、timeline_delivery 状态；事件号唯一 |

SQL 最少三张实验表：revlab_runtime_experiments（规范化记录投影与唯一键）、revlab_runtime_experiment_events（追加事件及 outbox 标记）、revlab_runtime_binding_locks。
Observation/Artifact/TestRun/Review/Restoration 是带独立 ID 的记录及事件载荷；大输出存文件，不把附件塞进事件 JSON。
同一事务完成 expected_revision 校验、投影更新、事件追加及绑定锁变更。状态可变，原始 spec/脚本/历史事件不可变。
为 timeline 增加可空 source_event_id 唯一约束及幂等写方法；事件投影失败可补发，补发不触发设备操作。

### 8.2 文件与摘要

Server：data/tasks/<task_id>/revlab/runtime-experiments/<experiment_id>/。
包含 spec.json、script.js、observations/、evidence/、exports/；执行事实以数据库追加事件为主，导出的 manifest 是固定水位快照。
hostd：WorkspaceRoot/<task_id>/revlab/runtime-experiments/<experiment_id>/，保存上传脚本和 hostd 执行 journal；执行前 fsync 开始记录，结果先持久化再返回。
服务端生成路径、使用固定目录及受限打开；拒绝 symlink、绝对路径、父目录、任意下载路径和实验外覆盖。
现有 upload 的 rename 会覆盖文件：对实验命名空间新增 no-replace 模式；相同内容存在可返回已存在，不同内容 409。
Server 必须核对 upload 返回的 task_id、rel_path、sha256、size；不能只看 HTTP 200。执行前 hostd 再验脚本字节摘要。
凭据仅用于服务端 header；不放 UI、脚本模板或 export。输出归档前脱敏，清单摘要明确对应脱敏后内容。
脚本真实字节 SHA 与预览/执行/export 一致；脱敏输出不冒称未经处理的原始输出。

### 8.3 限制与保留

脚本 64 KiB；preview body 96 KiB；普通控制请求 16 KiB；单事件载荷 32 KiB；单次观测最多 64 个目标。
stdout/stderr 为 16 KiB/4 KiB；历史每页 50，最大 100；事件分页最大 200。
单附件 32 MiB，单实验附件合计 128 MiB，单导出 128 MiB；超限明确拒绝或让操作者选择附件，不能静默截断一个完整报告。
活跃和待对账记录不自动删除。首轮不做后台自动清理；显式删除先检查活动/恢复/引用，审计保留。
时间统一存 UTC RFC3339，界面按本地时区显示；调用顺序依赖 invocation 序号，不依赖两台机器时钟恰好同步。

### 8.4 状态机

    lifecycle:
    draft → ready → queued → preparing → running → collecting → finished
                        ↘ failed（证明未执行或明确执行故障）
                        ↘ reconciliation_required（执行事实无法确定）
    reconciliation_required → finished（取回匹配结果）
    reconciliation_required → closed_unresolved（人工收尾；原执行仍为 unknown）

    execution:
    not_started / running / completed / timed_out / cancelled / failed / unknown

    verification:
    unverified / verified / rejected
    automated_verdict:
    not_run / passed / failed / inconclusive

    recovery:
    not_required / pending / stopping / restarting / collecting / verified / failed / unknown

enabled 是独立管理字段，不是运行状态。停用只禁止未来启动；当前执行仍需 stop。
finished 且 unverified 是合法状态。timed_out 且 verified 也可以合法，但必须有匹配证据和人工 review。
closed_unresolved 永远保留 execution=unknown 和人工收尾说明，不能改写成“当时没有执行”。

### 8.5 幂等与同绑定互斥

幂等键只存摘要，唯一域为 project_id+run_id+action+key_digest，并绑定 request_digest。
同键同请求返回原资源；同键不同请求 409；不同键撞同一活动绑定返回 409 和 active_experiment_id。
绑定锁按 host_id+device_id+package；不同 project/run/branch 也互斥。停止、恢复、未知结果均保留占用。
服务端事务与 hostd 注册表双层限制，防止 REST 与旧 MCP 并发；多项目 UI 的禁用只是提示，不能代替锁。
hostd 相同 execution_id+摘要返回持久记录，不重复启动；ID 相同摘要不同 409。
先记录 dispatch_started，再发送执行请求；浏览器刷新或提交结果丢失后只能 GET 原身份，不自动换幂等键重试。
同设备 UI 自动动作使用现有控制租约并加“测试占用”检查；不同包可以各自观测，但不能同时抢同一设备输入。

### 8.6 逐项故障与对账动作

| 情况 | 状态判断 | 可执行的收尾 |
|---|---|---|
| 服务端输入/权限/摘要错误，未发送 | failed/not_started | 修正后创建新草稿，不展示已修改 |
| 上传失败且尚未发送执行 | failed/not_started | 可按同摘要重传文件；不能误记为脚本已运行 |
| 上传成功，执行请求尚未发送 | preparing/not_started | 保留记录，可明确取消；启动仍需有效许可 |
| dispatch 后网络超时/HTTP 5xx/连接中断 | reconciliation_required/unknown | 查询同 execution_id journal；禁止自动再次 POST execute |
| HTTP 2xx 但非 JSON、缺字段、错 scope/脚本 SHA | reconciliation_required/unknown | 保存协议错误，查询记录和独立证据 |
| hostd 状态查询 404 或 epoch 改变 | reconciliation_required/unknown | 不能据此证明没执行；检查旧进程并人工恢复 |
| MCP session 404、isError、content 非 JSON 的历史结果 | imported evidence incomplete | 新 REST 无 session 重建；不重放旧工具调用 |
| hostd 返回明确 timed_out 与匹配结果 | finished/timed_out，通常 unverified | 展示窗口结束和实际证据，独立 review/恢复 |
| 明确非零退出 | finished 或 failed，execution=failed | 保留已观察效果；不能推断目标未改变 |
| Server 重启发现 dispatch 未终结 | reconciliation_required | 先恢复锁和记录，再只读查询；不自动 replay |
| Stop 受理但分离未确认 | recovery=pending/unknown | 新鲜进程检查，必要时显式重启目标并复测 |
| 操作员选择 rejected | verification=rejected | 不自动释放仍可能活动的锁；继续恢复或人工收尾 |

对账 action=query_hostd 不修改设备；rejected 需要说明；start_verification 创建独立只读观测并关联原实验。
独立验证只证明当前状态，不篡改原执行事实。成功恢复可以结束占用，但原 unknown 保持。
所有恢复与接管按钮必须在普通 run 已取消时仍能访问；失败后不把用户困在禁用的运行面板。

## 9. 前后展示、证据、验证和恢复证明

### 9.1 前后对照界面

对照页固定展示：scope/安装/进程身份条、基线与实验观测、调用链、脚本和执行事实、UI/组件/日志/流量证据、自动测试、人工复核、恢复。
仅比较相同项目/目标/run/host/device/package/branch 和可解释安装版本的记录；不同进程可比较行为，但必须明确进程已经更换。
原值栏区分 observed_original、baseline_observed、expected 和 missing。没有在本次调用观察到的原值不能填成“修改前真实值”。
每次调用使用 invocation_id、线程和序号；调用栈/JNI 来源与置信度保留。采样路径不是完整调用链，缺失边用缺口标记。
script_sha、执行器状态、timed_out、exit_code、输出和截断标记始终可见；不折叠为一个绿色成功灯。
截图注明来源、时间和新鲜度；旧 SSE 帧不能当实验完成后的截图。组件差异为安装文件映射差异，不是完整内存差异。

### 9.2 证据采集与归属

新增 server/revlab_runtime_evidence.go，复用设备截图/输入传输；hostd 新增受限证据采集适配层，不能让请求传任意 shell。
截图使用实时采集，返回图片摘要、尺寸、采集时间、device/process 与 observation；已有 saveScreenshot 保留本地下载，并新增“归档到当前实验”。
logcat 采用有界时窗和目标进程/夹具标签过滤，存提取范围、过滤条件、截断和摘要；不能收集整个设备日志后不分归属混用。
流量通过现有代理/evidence 能力引用已捕获记录，要求时间窗、域名、任务及可用调用归属；只有时间相近时标为候选证据。
首轮夹具不依赖外网。需要流量测试时使用测试 APK 内的本地 loopback fixture 服务与固定端点，不新增真实外部目标依赖。
人工上传的截图/日志标为 operator_import，不能伪装成 hostd 自动采集。
一份证据明确区分 static_fact、runtime_observation、ai_inference、operator_conclusion；UI 和报告按来源展示。

### 9.3 review 与完成谓词

verified 要求：执行身份可核对、目标确有匹配观测、预先声明的行为断言有证据、操作者填写结论、证据集合固定。
自动 passed 不自动写 verified；人工 verified 不隐藏自动 failed。两者冲突显示 review_conflict，不能进入正式报告“已验证”汇总。
只出现界面变化时结论限于界面行为；不能据此宣称服务端授权变化或算法整体还原。
rejected 保存原因和证据；复核更正追加 supersedes_review_id，旧 review 不删除。
hasRuntimeReview 改读精确 run 的观测与 review；旧任务级累计 hit totals 只能显示历史参考，不能为新实验过关。
逻辑重建的语义正确性另有验证状态；一次 return_override 实验通过不自动证明重建代码等价。

### 9.4 恢复动作与可证明结果

| 用户动作 | 实际调用 | 成功证明 / 限制 |
|---|---|---|
| 停止实验 | 新 stop → hostd 取消本执行器 | 本执行器已结束；分离未知则继续显示待恢复 |
| 分离 | 共享核心记录会话释放/进程退出事实 | CLI 退出不自动证明所有效果撤销；没有分离证据就 unknown |
| 重启目标 | 复用 /devices/{id}/app-action 的 stop、debug_info、launch | 旧进程不再存在，新 process_instance 不同，原安装身份相符 |
| 禁用实验 | availability=false | 阻止未来执行；不会自动终止当前会话 |
| 恢复代码版本 | 新建 Code Recovery 版本，引用历史内容 | 审计链和内容摘要；不改变设备 |
| 重新基线与复测 | 现有快照服务 + 独立 observation + recovery cases | 原行为、原值和约定 UI 状态重新成立 |
| 恢复安装版本 | P3 的安装事务恢复已备份自有包 | 当前安装 SHA/证书匹配且恢复测试通过，不保证应用数据恢复 |

只针对本实验拥有的执行器和包操作；不默认杀 Frida server、模拟器或其他任务。
临时纯进程改动通常随目标进程结束而失效，但自定义脚本可能改文件/数据/远端状态；恢复计划必须列 effects 和 unknown_effects。
首轮注册脚本限定进程内效果和夹具可重置状态。未知持久影响不能用“重启成功”消除。
恢复预算默认 120 秒；失败收集已有证据、保留锁、停止自动动作并等待人工接管。明确人工收尾才能 closed_unresolved。
停止投屏、关闭页面、AbortController、暂停 analysis run 均不等于停止实验。
服务退出时先停止接收新执行、请求停止所有自有执行器、持久化终态/未知状态，再关闭 hostd；不能先断服务再把状态统一写 cancelled。

## 10. 自有调试 App 与两个端到端场景

### 10.1 工程、身份与确定性

新增 revlab/fixtures/android-runtime-lab/，applicationId 为 io.artex.revlab.fixture；测试 APK 为 io.artex.revlab.fixture.test。
采用 Java Activity/业务层、小型 JNI C 库和 instrumentation 测试；固定调试构建，不依赖账号、支付、排行榜或商业后端。
Activity：MainActivity（选择/重置）、EntitlementActivity（模拟授权状态）、ScoreActivity（计分）、DiagnosticsActivity（构建/进程/观测状态）。
Java 方法：FixtureEntitlement.currentState()、FixtureBranch.resultCode(int)、FixtureScore.applyEvent(int,int)、FixtureState.reset(seed)。
Native 方法：FixtureNative.scoreDelta(int)，通过 JNI 连接到 libfixturelogic.so；ABI 为 arm64-v8a、x86_64。
状态：mockSignedIn=false、localEntitlement=false、score=0、eventSeq=0、固定 seed；每次测试执行前记录 reset_generation。
模拟登录由操作员/明确测试动作进入，只改变夹具本地状态；baseline/authenticated 不表示真实商业账号登录。
固定资源 ID 对应登录、计算、加分、重置、当前状态和事件序号；避免依赖不同设备屏幕坐标。
build manifest 固定源码摘要、依赖锁、SDK/NDK/JDK/Gradle 实际版本、APK/测试 APK SHA、ABI、签名证书和模板清单。
构建只走工程自带固定 Gradle wrapper 和锁定依赖；版本锁在 P0 夹具工程建立时随可重复构建记录一起提交，不把本文当作工具链已安装证明。
新增 scripts/build-revlab-runtime-fixture.sh：后续调用工程的 assembleDebug/assembleDebugAndroidTest，生成 manifest；不接收用户 shell 片段。
安装使用现有 install 接口先安装主 APK 再安装测试 APK；预检版本/摘要后才运行用例。重置通过夹具专用测试动作，不对任意包执行清数据。

### 10.2 场景 A：模拟客户端授权展示状态

| 环节 | 固定操作和证据 | 验收 |
|---|---|---|
| 定位 | 选择 entitlement 研究线；从 Activity 到 currentState 对应真实节点和代码 | node_id、方法签名和反编译原文可互跳 |
| 基线 | 重置；保持 localEntitlement=false；点击检查；采集返回 false、UI 状态及 baseline | 对应 invocation 的输入/返回、截图和 scope 一致 |
| 登录后快照 | 正常使用夹具模拟登录；采集 authenticated，引用同绑定 baseline | 可以没有新增组件；不能虚构动态模块 |
| 预览 | 选择清单中 local_display_branch 的固定测试返回值操作 | 展示测试目标、类型、原基线、脚本 SHA、时限和重启/重置计划 |
| 执行 | 明确确认，attach 已运行进程；再次点击检查 | 持久化执行状态、输出、exit_code、timed_out、真实命中 |
| 对照 | 比较检查调用与 UI 的测试展示状态 | 只证明该客户端测试分支变化，不推断外部授权 |
| 验证 | 自动断言 + 操作员查看证据并 verified | 两个结论独立；缺证据不可签收 |
| 重建 | 保存分支解释、推断、未覆盖情况和实验固定引用 | 原文/重建/diff 同屏，标为重建而非完整原始源码 |
| 恢复 | stop、检查分离、必要时重启目标、reset，重新点击检查 | 新进程、false 返回和原 UI 状态均成立；新基线可查询 |

此场景不提供可移植到真实 VIP/支付系统的绕过脚本。验证的是自有模拟状态与平台证据/恢复能力。

### 10.3 场景 B：本地游戏状态与计分

计分基线：初始 0，每次固定 add 操作经 Java→JNI→Java 更新 +10，连续三次为 30。
受控实验只针对夹具注册的计分观测点和限定整数测试结果；测试目标是平台能正确展示影响、记录证据并恢复，不连接联网游戏。

| 环节 | 固定操作和证据 | 验收 |
|---|---|---|
| 定位 | score 研究线选择 applyEvent 及 scoreDelta JNI 桥 | Java/Native 对应与模块 SHA 明确 |
| 基线 | reset 后执行三次 add | 状态序列 0→10→20→30，事件序号与调用输入输出一致 |
| 实验 | 预览固定夹具实验或已注册脚本，确认后运行同一三次动作 | 记录真实实验状态序列，不仅记录最终截图 |
| 对照 | 展示每次输入、返回、状态变化、调用方/JNI、脚本 SHA | 顺序由 invocation/eventSeq 确定，不凭日志时间猜测 |
| 复核 | 自动断言测试期望；操作员 verified/rejected | 超时或 exit 0 均不能替代断言 |
| 重建 | 写局部算法和状态机；引用三次调用及差异 | 对溢出、负值等未测试输入明确 pending |
| 恢复 | 停止/重启/reset，再跑三次 add | 再次得到 30 且实验不再生效，恢复记录独立 |

额外异常用例：断连、零命中、脚本异常、错误 ABI、错误模块 SHA、操作员接管、未知结果人工收尾。
com.xt.launcher 作为独立项目/样本附加回归，只补充导入、代码、观测和归属隔离；不替代夹具上述修改和恢复门槛。

## 11. 研究台账、Code Recovery 与重建工程

### 11.1 从实验到知识

实验不直接改写已有事实。操作者选择“记录观察事实”时创建 fact，正文限定实际观察，引用 observation_id/review_id/证据清单。
AI 对因果、算法或未命中分支的解释保存为 hypothesis；冲突保存为 conflict；缺失工作保存为 todo。
verified 的含义受 review.claim_scope 限定；例如“测试 UI 显示变化”不能扩写成“服务端授权成立”。
研究线合入项目报告使用现有台账门槛；全样本汇总保留各 run 和 line 的来源，不复用其他运行的复核。

### 11.2 代码版本和恢复

扩展 recoveryNotes/recoveryManifest，增加 experiment_refs、observation_refs、parent_version_id、restored_from_version_id、evidence_manifest_sha。
experiment_refs 至少包含 experiment_id、execution_id、event_watermark、script_sha256、review_id 和 review verdict；保存时服务端验证 scope 与摘要。
引用是固定事件水位，不是动态读取“该实验最新状态”；后续更正作为新 review/代码版本展示。
保留 recoveryReadSource 的原始 workspace/pseudocode 读取、source_sha256 冲突检查、recoveryVersion.persist 的不可覆盖发布。
代码页同时展示原文、重建文本、证据、推断、缺失、版本父链与 RecoveryDiff；不得把注释后的摘要当原始反编译内容。
新增 POST /targets/{id}/code/recovery/{version}/restore，body 为 project_id、expected_current_version_id、source_sha256、note、idempotency_key。
restore 以旧 recovered 内容创建新版本，parent 指向当前版本，restored_from 指向选定历史；不覆盖历史，不写设备，不改变样本。
若当前反编译 source_sha 已变化，返回 409，要求显式重建迁移；不能静默套用旧源码版本。
同 scope 的版本创建/restore 新增小型版本索引和 CAS/幂等记录，文件发布成功但索引未完成时先对账，不能重复创建不同“恢复”结果。

### 11.3 导出格式与可编译边界

首轮单版本 ZIP 沿用 recovery export，增加 evidence-index.json、版本父链、实验清单和 completeness。
实验 ZIP 固定包含 manifest.json、spec.json、script.js、events.jsonl、observations/、reviews.json、restorations.json、evidence/ 及 checksums.json。
manifest 记录 schema_version、scope、样本/安装/脚本/版本摘要、事件水位、证据来源、脱敏、截断、未知和未覆盖内容；导出再验摘要。
P3 新增 POST /targets/{id}/code/recovery/project-exports，请求 project_id、version_ids、template_id、idempotency_key。
响应 export_id、artifact、build_status、missing；不在 GET 导出时隐式启动构建。
自有夹具支持的工程模板包含 src、资源、固定构建文件、依赖锁、测试、README 和 reconstruction-manifest.json。
工程构建状态为 not_run/compiled/failed；只有对该导出树 SHA 的实际构建与测试通过才标“可编译”，缺失函数显式 TODO。
交付名称统一为“重建代码/重建工程”；编译优化、混淆、缺失符号/注释和有限观测决定它不是完整原始源码。
不承诺对任意 APK 还原一个可编译的完整原工程。

## 12. 持久 APK 版本分期与回退

### 12.1 临时实验不能自动升级为持久补丁

临时实验、源码重建版本、APK 构建版本、当前安装版本是四种对象；各自有摘要、状态和验证记录。
已验证实验只能作为候选变更的证据引用，不能自动转换成 Smali/Native 二进制补丁。
任意目标的 Smali/Native 破解补丁生成未在本文提供实施方案；本阶段支持自有源码/重建夹具工程的显式 source diff。
实施者不得将该边界标为“通用 patch 已完成”；后续产品界面不可提供一个实际落到任意命令的伪补丁按钮。

### 12.2 能力复用与新增落点

| 环节 | 复用 | 必须新增 / 默认行为 |
|---|---|---|
| 原包备份 | pull-apk、downloadHostdFile、摘要校验 | BackupManifest：包/版本/证书/安装集合/文件摘要及备份成功状态；没有备份禁止安装候选 |
| 变更生成 | Code Recovery 原文、重建与 diff | 仅自有源码 source_patch_manifest，人工确认变更与实验引用；无通用二进制转换器 |
| 构建/重打包 | 现有静态工具仅作读取 | revlab/hostd/package_build.go：受限固定工程任务、工具链清单与构建结果；不能假定已有 apktool build API |
| zipalign | 无已确认的专用路由 | 构建适配器显式发现、检查版本、执行并验证；不存在则 blocked |
| 签名 | apksigner 探测 | package_sign.go：受限签名配置引用、证书指纹、签后验证；私钥不进浏览器/manifest |
| 安装 | handleDeviceInstall 单 APK | package_versions.go 安装事务、已安装身份查询、候选/原版引用 |
| 自动测试 | 新首轮三段测试与设备控制 | 安装后的独立 suite，不复用临时实验 passed |
| 回退 | 旧 APK 安装、app stop/launch | rollback transaction、兼容检查、重装后身份与恢复用例；不声称恢复应用数据 |

新增 server/revlab_package_versions.go、revlab/hostd/package_versions.go、package_build.go、package_sign.go、web/src/components/revlab/package-version-panel.tsx。
这些文件全部属于后续 P3；当前仓库不因存在工具探测就已具备其行为。

### 12.3 后续接口和状态

基路径 P=/api/revlab/targets/{id}/package-versions。
POST P/candidates：{scope,source_version_ids,source_patch_artifact_id,build_profile_id,expected_original_installation_sha,idempotency_key} → 201 candidate。
POST P/{version}/build：审批后的固定自有工程构建 → 202 build_id；GET 返回阶段及产物清单。
POST P/{version}/install：{scope,approval_id,expected_installation_sha,backup_id,idempotency_key} → 202 installation_operation_id。
POST P/{version}/verify：独立安装验证 → 202 test_run_id。
POST P/{version}/rollback：{scope,backup_id,expected_installation_sha,approval_id,idempotency_key} → 202 rollback_id。
GET P/{version} 返回源码/实验引用、APK SHA、证书、构建和签名状态；GET 安装操作返回当前安装身份和回滚状态。
hostd 对应只接收服务端受限 artifact/配置引用，不接收任意 shell 或绝对文件路径。

状态为 candidate→building→aligned→signed→ready→installing→installed_unverified→verified；故障进入 failed/rollback_required/rolled_back/rollback_failed。
安装前检查完整备份、签名兼容、版本/ABI、空间和当前安装身份；安装后重新查询 SHA，不以 adb Success 单独判通过。
签名冲突、降级失败或需要卸载时默认停止并人工接管，不自动 uninstall。明确卸载会影响数据，备份 APK 不等于备份应用数据。
首轮 P3 仍只支持单 APK；split 安装、完整拆包回退等到 InstallationSet 和对应测试齐全再启用。
界面同屏显示 target_sample_sha、candidate_apk_sha、current_installation_sha、source_patch_version、signature 和 rollback_state。
持久安装验证失败必须保留失败包和测试记录，再尝试已批准的安全回退；回退失败禁止继续下一版本安装。

## 13. 自动测试、前端状态与安装验收

### 13.1 测试用例模型

TestCase 固定字段：case_id、version、fixture_manifest_sha、preconditions、actions、observations、assertions、timeout_sec、artifact_policy、cleanup。
preconditions：scope、APK/测试 APK SHA、进程状态、reset_generation、初始 UI、控制租约。
actions 首轮仅固定 instrumentation case、显式 app-action 及已有设备输入；不提供任意命令字段。
observations：node_ids、调用序号、UI 状态文本、需要的 snapshot/logcat/screenshot/traffic。
assertions：精确值/状态序列/调用归属、允许误差、缺失时 inconclusive；不能以“截图存在”或“命中大于零”代替全部断言。
单 case 默认 30 秒、最多 60 秒；三段 suite 默认最多 240 秒，恢复阶段单独最多 120 秒；每步都记录 deadline。
失败策略固定：停止后续动作→保存已取得证据→请求停止本执行器→执行已批准恢复→失败则保留占用并人工接管。
人工 take-over 暂停自动输入；恢复自动测试需要显式继续并重新核对初始状态，不从未知 UI 位置盲目接着点。

新增 server/revlab_runtime_tests.go、revlab/hostd/fixture_tests.go。
fixture_tests 只运行清单内 instrumentation case，返回资源 ID 断言及事件记录；这是测试适配器，不是新 Frida 引擎。
新增 web/src/components/revlab/runtime-test-panel.tsx 展示 baseline/experiment/recovery 三组用例及每步证据。

### 13.2 页面状态与操作矩阵

| 状态 | 展示 | 允许 / 禁止 |
|---|---|---|
| empty | 选择运行或创建基线的明确入口 | 没有 scope 不执行 |
| loading | 保留旧内容并标刷新，避免闪成空结果 | 不用旧响应启用提交 |
| draft/ready | 草稿、预览摘要及有效期 | 修改任一绑定/内容清除确认 |
| preparing/running | 实际阶段、执行身份、最近联系、剩余预算 | 可停止/接管；禁止重复 execute |
| waiting | 等待设备、审批或测试动作的具体原因 | 不显示伪造进度 |
| failed | 错误发生阶段、是否确知未执行、已有证据 | 未知执行不能伪装成普通重试按钮 |
| timed_out | “执行窗口结束”，输出与命中事实 | 允许独立复核；不自动绿灯/红灯 |
| disconnected | 设备/hostd 失联与最后状态 | 禁止新同绑定实验 |
| reconciliation_required | 独立警示面板、执行 ID、对账和人工收尾 | 不自动重跑、不与 unverified 混用 |
| unverified | 执行结果已知但尚无人工结论 | 可查看证据、测试、review |
| verified/rejected | 操作者、时间、范围、说明、证据 | 不覆盖历史 review |
| restoring | 停止/重启/重新基线/复测逐步状态 | 不提前释放占用 |
| recovery unknown/failed | 未恢复项和人工接管入口 | 禁止宣称恢复成功 |
| unsupported | 协议/引擎/平台缺失项 | 历史可读，执行禁用 |

RuntimeSnapshotSection 按 target/project/run/task 固定 key，拥有 runtimeDraft、snapshotWriting、experimentWriting；完整传 value/onChange/disabled/onWriting。
在 AnalysisRunPanel.ScopedRuns 内上报写入活动，暂停会覆盖同 run 对象的 15 秒列表轮询与 pause/resume/cancel；实验状态使用独立查询继续更新。
包装组件的 finally/cleanup 必须释放本地写入标志；远端活动由服务端记录决定，不能卸载组件就解除设备锁。
GET/POST 结果使用 scopeEpoch、请求序号和 revision 检查；只取消 fetch 不代表执行取消。
五语言 zh-CN/fr/pt-BR/tr/vi 覆盖按钮、状态、错误、恢复说明和证据来源；Go 原始错误仅作详情，状态机不依赖翻译字符串。

### 13.3 自动化测试与明确文件

| 测试文件 / 套件 | 必测场景 |
|---|---|
| server/revlab_handoff_integration_test.go | 删除旧“POST 必须 404/405”断言，真实主 mux 支持 GET/POST；重复注册不 panic |
| server/revlab_runtime_snapshots_test.go | baseline/authenticated、同分支、跨 scope、坏 manifest、下载 SHA、不可读模块、旧历史兼容 |
| server/revlab_runtime_experiments_test.go（新） | 预览无设备动作、审批摘要失效、越权、同键异请求、409 活动 ID、stop/reconcile/review |
| server/revlab_runtime_scope_test.go（新） | project/target/run/task/line 绑定，取消 run 后仍可清理，旧设备历史可读 |
| revlab/hostd/frida_run_test.go（新） | MCP/REST 核心一致，attach-only，0/61/非整数拒绝，输出边界，进程更换 |
| revlab/hostd/frida_runs_test.go（新） | 双入口并发、日志先于执行、状态查询、停止、断连、重启未知，不重复派发 |
| revlab/store/runtime_experiments_test.go（新） | SQL/内存 CAS、锁原子性、幂等、事件顺序、事务失败、timeline 去重 |
| server/revlab_hostd_sync_test.go | 实验文件不可覆盖、上传返回 SHA/大小核对、重传文件不重放执行 |
| server/revlab_runtime_observations_test.go（新） | 跨 run 不串命中；相同 observation 投影两次不重复计数 |
| server/revlab_code_recovery_test.go | 固定实验引用、父链、restore 新版本、坏引用、source 改变、导出完整性 |
| web/src/components/revlab/runtime-experiments.test.mjs（新） | 请求/响应解析、作用域切换、未知结果、重复点击、CAS、摘要失效 |
| web/src/components/revlab/runtime-snapshots.test.mjs | Section 完整 props、onWriting 清理、采集超时后历史对账 |
| web/src/components/revlab/code-recovery.test.mjs | 原文/推断/缺失分离、历史恢复、跨项目引用拒绝 |
| server/revlab_runtime_tests_test.go（新） | 三段用例、动作前置条件、接管、恢复失败、无证据 inconclusive |
| web/scripts/e2e-revlab-runtime.mjs（新） | 真 Server/DB/浏览器 + 假 hostd，节点→基线→实验→review→代码→恢复 |
| web/scripts/e2e-revlab-workbench.mjs | 保留现有未绑定设备的布局/报告/导航回归，不拿它替代运行时 E2E |

假 hostd 注入：200/exit0/无命中，timed_out/有证据，非零退出/已有副作用证据，HTTP 超时，截断 JSON，错误 SHA，重启/404，重复请求，停止不确认。
对每种异常断言实际执行次数、审计记录、锁保留、UI 状态，而不是只断言 HTTP code。
源码检查、类型检查、i18n、定向 Go race 和相关 Node 测试在实现后运行；本次文档交付未运行这些测试。
前端故障 E2E 允许列出的预期错误响应，不能因测试故意注入 409/502 就把所有 HTTP 错误统一当 suite 自身失败。

### 13.4 真机矩阵与人工签收

最低发布矩阵：一台 Android ARM64 物理测试设备 + 一种 ARM64 模拟器；声明 x86_64 支持还需 x86_64 格子单独通过。
每格记录设备型号、系统 API、ABI、调试状态、Frida 与 Java bridge、hostd build、夹具/测试 APK SHA。
每格执行 baseline/authenticated 快照、return_override 一次、注册 script 一次、操作者 verified/rejected、超时/exit/output 落盘和恢复复测。
至少一个设备完成断连→reconciliation_required→人工收尾，不得只用 mock 冒充真机对账。
零命中、不可读模块、未采集流量都是可记录的结果，但不满足对应行为验证断言。
操作员签收固定 evidence_manifest_sha；浏览器测试通过不能代替真机签收。

## 14. 工作台发布、原 App 安装与回退验收

### 14.1 构建与产物追溯

复用 build.sh:133 的前端生产构建、:232 的服务端构建和 embedui。
复用 scripts/build-revlab-desktop.sh:56 的 sidecar 构建与 :123 的原生打包；新功能必须重建 hostd，不能复制旧 3.0.2 二进制。
发行版本由单一 release manifest 驱动，同步 web/package、desktop/package、Cargo、Tauri 及服务构建标识；hostd 另有协议 feature 与 build revision，不把固定 Version 当完整兼容证明。
默认首轮目标是 macOS ARM64 + 本地管理服务；Windows 桌面发行等其原生安装/退出矩阵通过，不只交叉编译就宣布支持。
禁止在正式验收用 ARTEX_SKIP_FRONTEND=1 混入未知旧资源；确需复用必须验证其源码/产物摘要和本次清单完全一致。
应用标识保持 revlab/desktop/src-tauri/tauri.conf.json:5 的 io.artex.revlab，更新原 App，不生成另一个无法继承配置的应用。
记录签名前/后 hostd 和 App 摘要、服务镜像 ID、源码树摘要、依赖锁及迁移版本；签名变化必须可解释。

### 14.2 新安装验收脚本

新增 scripts/verify-revlab-installed.sh，输入 release_manifest、原 App 路径、服务 origin、测试实例与设备矩阵引用。
脚本只在后续明确部署步骤运行；本次不运行。
流程为：

1. 校验产物清单和摘要，确认 App 内嵌 hostd 与本次新协议一致。
2. 备份原 App、原镜像引用、配置和数据库；保存备份校验结果。仅有 APK 或 App ZIP 不代表备份了用户数据。
3. 在原路径更新 App 和对应服务镜像，保留原卷；安装后复核执行文件、资源和 sidecar 摘要。
4. 正常打开原 App，复用 managed_services.rs:124 的服务所有权/就绪机制；健康就绪预算默认 180 秒，逐步记录失败原因。
5. 验证认证后的主页、RevLab 主路由、快照 GET/POST、实验 preview/execute 能力和 code recovery，不只请求 HTML。
6. 隔离实例运行假 hostd E2E 和真实浏览器套件；测试账户和专用夹具不得混入用户真实项目。
7. 执行明确设备清单上的真机矩阵；缺设备标 not_run，不以空列表通过。
8. 通过原 App 正常退出路径，验证活动实验停止/保留未知记录、任务状态、所属容器、端口和子进程清理，预算默认 60 秒。
9. 预置非终态测试任务和活动/待对账实验验证退出，不能复用 tasks=[] 的空结果证明暂停。
10. 在隔离实例演练一次回退：退出 App，恢复原 App/镜像及兼容数据库状态，再次启动并检查项目、样本、代码版本与历史证据。

清理只匹配当前安装拥有的进程/容器和 configured project 标签，不因名字前缀相近停止其他工作。
关闭失败产生明确非零结果；不能用 kill 后端掩盖正常退出路径错误。
服务和新 hostd 必须同步发布；旧 hostd 不支持新能力时 UI 降级只读并给升级提示，不尝试另一个默认宿主。

### 14.3 发行记录结构与回退

dist/<release>/ 保存：
manifest.json、source-manifest.json、artifacts.json、hostd-origin.json、build-logs/、startup-check.json、route-check.json、mock-hostd-e2e.json、browser-e2e.json、device-matrix.json、shutdown-check.json、rollback-check.json、DELIVERY.md。
每个检查有 passed/failed/not_run、时间、输入产物 SHA、证据路径；不允许缺文件时默认为通过。
数据库采用增量兼容迁移；回退前核对旧服务是否能读取新 schema。不能只退 App 不退不兼容服务，也不自动删除数据卷。
保留新版本产生的实验历史和待对账执行；回退不复活、重跑这些执行。
现有 before-app.zip 和 rollback 镜像仅是 3.1.0 的历史例子，新发行必须创建和校验自己的对应备份。
本机 ad-hoc 签名和 Apple 公证分开标记；ZIP 不含服务镜像/数据库的事实写进 DELIVERY，不能宣称迁移到任何电脑即完整可用。

## 15. 精确实施落点、依赖顺序与扩展

### 15.1 文件修改与插入位置

| 阶段 | 现有锚点 / 新文件 | 修改内容 |
|---|---|---|
| P0 | server/revlab_routes.go:323 | 删除旧 GET-only；在相邻注册区调用 registerRevlabRuntimeSnapshots；不重复注册 |
| P0 | server/revlab_runtime_snapshots.go:57、:152 | Scope() 适配；提取 captureRuntimeSnapshot，保留现有完整性与组件处理 |
| P0 | server/revlab_runtime_scope.go（新） | 统一读取/执行/清理 scope 与绑定检查 |
| P0 | revlab/hostd/runtime_snapshot.go:34、:81、:372 | 增加版本化进程/安装身份；旧归档兼容，新采集严格验证 |
| P0 | server/revlab_automation.go:438、:1004 | 提取有 scope 的观测服务与命中映射，旧 dynamic-trace 保留兼容 |
| P0 | server/revlab_runtime_observations.go（新） | admission、逐次观测、状态查询、调用证据归档 |
| P0 | revlab/store/store.go:1030 及新 observation store helper | 抽出可复用事务保存，观测+投影标记原子提交；防止失败重投重复累计 |
| P0 | web/src/components/revlab/analysis-run-panel.tsx:62、:163、:203 | 新 Section、当前 run 选择、写入状态上报及轮询协调 |
| P0 | runtime-snapshot-section.tsx（新）与 runtime-snapshot-panel.tsx:133 | runtimeDraft 状态、完整 props、生命周期/超时/旧响应处理 |
| P0 | runtime-history-panel.tsx:15 | 保留旧代理的历史读取，不隐藏归档 |
| P0 | revlab/fixtures/android-runtime-lab/（新）、scripts/build-revlab-runtime-fixture.sh（新） | 固定测试 App、instrumentation、JNI 和产物清单 |
| P1 | revlab/hostd/mcp_http.go:1860 | 将执行提取为共同核心，MCP 保留兼容包装 |
| P1 | revlab/hostd/frida_run.go、frida_runs.go（新） | 校验、限额、运行日志、互斥、查询、停止与重启对账 |
| P1 | revlab/hostd/types.go:113、:123 | 可选有界输出参数、统一结果字段；其他工具兼容 |
| P1 | revlab/hostd/devices.go:94、:1047 | 注册 REST；实验命名空间上传 no-replace |
| P1 | server/revlab_hostd_sync.go:506 | 提取可靠上传 helper；不复制 :736 的工具重放路径 |
| P1 | server/revlab_runtime_experiments.go、revlab_runtime_approvals.go、revlab_runtime_restorations.go（新） | 公共 API、worker、审批、停止/恢复与未知结果对账 |
| P1 | revlab/store/runtime_experiments.go、migrations/0008_runtime_experiments.sql（新） | CAS、幂等、追加事件、绑定锁及 timeline 去重 |
| P1 | server/revlab_routes.go:276 | close() 纳入实验停止、日志持久化和未知状态保留 |
| P1 | revlab/hostd/server.go 的 Server 初始化/关闭处 | 注册表初始化、journal 读取、停止新 admission 与清理 |
| P1 | revlab/hostd/capability_matrix.go、server/revlab_workbench.go:1507 | 新协议/构建能力，不凭工具列表合成可执行承诺 |
| P1 | runtime-session-context.tsx、runtime-experiment-panel.tsx、runtime-experiments.ts（新） | 共用上下文、预览执行、历史对账与类型解析 |
| P1 | page.tsx:1541、call-graph.tsx:4850、:7059 | 上下文提供者，节点动作、选定 node 及 run 的观测请求 |
| P1 | api.ts:1209、types.ts:266、:1092 | 新请求/结果/调用证据类型，保留旧跟踪接口兼容 |
| P1 | device-center.tsx:883、device-screen.tsx:592、:816 | 预检/安装身份、接管联动、服务端证据归档 |
| P2 | server/revlab_runtime_evidence.go、revlab_runtime_tests.go、hostd/fixture_tests.go（新） | 附件归档、固定三段测试与失败收尾 |
| P2 | server/revlab_analysis_runs.go:430、:596 | 精确 runtime review 门槛，不用累计命中证明本次实验 |
| P2 | server/revlab_code_recovery.go:54、:88、:230、:329、:408 | 固定实验引用、版本父链、restore 新版本、索引与幂等 |
| P2 | code-recovery-panel.tsx:114、:204；code-recovery.ts | 证据/推断/缺失/历史恢复；保存结构化引用 |
| P2 | server/revlab_sync.go:358、:388、:466 | scope 过滤、来源事件去重、断线续读 |
| P2 | server/revlab_reports.go 与 project-report.tsx 的报告组装处 | 新实验/恢复/版本摘要，保留现有报告门槛，不把未验证结果升级 |
| P2 | 五个 web/src/i18n/locales/{zh-CN,fr,pt-BR,tr,vi}.json | 所有新状态、错误、操作和来源说明 |
| P2 | scripts/verify-revlab-installed.sh、web/scripts/e2e-revlab-runtime.mjs（新） | 新发行安装与运行时自动验收 |
| P3 | server/revlab_package_versions.go、hostd/package_versions.go、package_build.go、package_sign.go（新） | 自有源码候选包、备份、签名、安装、回退，不含通用二进制破解补丁 |
| P3 | server/revlab_reconstruction_exports.go、package-version-panel.tsx（新） | 工程导出、构建记录与安装版本展示 |
| P4 | server/revlab_runtime_tools.go（新），server/revlab_tools.go:36 | AI 工具复用统一服务，不直接产生第二套执行路径 |
| P4 | 对应 repo RevLab SKILL.md | 更新真实接口、证据及审批语义，纠正旧 CLI 描述，不扩大自动执行权限 |

新增文件的插入位置为文件整体；现有文件未列精确行号的项目采用表内函数/结构锚点，实施时在该块内追加，不重排无关模块。
后续实现必须先确认这些锚点仍存在；并发工作树变化需要刷新定位，不覆盖用户已有修改。

### 15.2 分阶段交付门槛

| 阶段 | 依赖 | 可运行交付 | 阶段验收 |
|---|---|---|---|
| P0 基础观测 | 现有运行/样本模型 | 夹具、快照真实主路由、Section、scope、逐次观测 | 主路由/隔离/哈希测试；真实设备正常启动与 baseline/authenticated |
| P1 临时实验 | P0 | 夹具两类实验、预览审批、共享核心、互斥、记录、停止/对账/恢复 | mock 故障矩阵；真机一次 return_override、一次 script、未知结果人工收尾 |
| P2 首轮 MVP | P1 | 前后证据、三段测试、review、研究/代码引用、历史恢复、报告和发行验收 | 浏览器完整链；真机签收与恢复；安装/退出/回退有证据 |
| P3 持久自有版本 | P2 | 源码变更构建、备份签名安装回退、支持模板的重建工程 | 安装身份/签名/降级失败/回滚测试；工程摘要对应的真实构建 |
| P4 平台适配 | 稳定记录/恢复契约 | split、iOS/桌面、模拟执行、流量关联及 AI 服务入口 | 每个适配器独立 capability 与设备/模拟矩阵，不用 mock 冒充全平台完成 |

P0 和 P1 可以独立交付，不等待持久 APK。P2 是首轮产品闭环验收点。
首轮不含任意方法替换、通用 Native 内存写入、任意 Smali/Native patch 自动生成、全样本自动脱壳、任意 APK 可编译源码恢复。
后续必须新增适配器而不是为各平台另建项目/实验/证据数据库或单独“成功”状态。

### 15.3 AI、模拟与平台能力边界

Planner 自动整理证据、产生实验建议和重建草稿；Worker 可运行已经确认的固定测试计划和只读观测。
执行、扩大目标/脚本范围、安装、涉及数据损失的恢复以及人工 verdict 必须保留明确操作员确认。
现有 revlab_frida_run 继续经 intercept；新 revlab_runtime_prepare/read/execute 适配器统一调用服务层，execute 需有效 approval 且标 mutating。
skills/revlab-dynamic-debug/SKILL.md:62 的旧 -n 描述与当前源码 -N/-p 不同，后续更新文档；不能据技能文字宣称 spawn 可用。
Unicorn 复用 mcp_http.go:1599 的 toolEmulateUnicorn 和现有边界验证；结果标 execution_plane=emulated，不算真机证据。
Unidbg 的 toolkit 条目不代表已存在运行路由；新增 adapter 后才可用。
iOS/桌面适配器统一输出 operation/observation/review/restoration，分别声明 attach/spawn/读取/修改/恢复支持及进程身份算法。
后续 spawn 使用显式 versioned mode 和 capability；旧 attach 契约拒绝 spawn，不静默 fallback。
流量重建保留请求来源、时间窗、调用归属与缺口；只有全局代理时间相近的记录不能自动绑定成事实。

## 16. Definition of Done、风险与检查清单对照

### 16.1 首轮 Definition of Done

- 真正通过主 mux 注册 GET/POST 快照与实验接口；匿名、跨 scope、重复注册、过期审批和 CAS 测试通过。
- 单一 Frida 执行核心服务 MCP/REST；attach-only、1–60 秒、16 KiB/4 KiB、结果与错误语义一致。
- 同绑定互斥返回 409 和活动 experiment ID；重复点击、服务/hostd 重启及未知结果不会二次执行。
- 真实夹具完成两个场景、baseline/authenticated、return_override/script、自动测试、操作员 verified/rejected 和对账人工收尾。
- 逐次调用/脚本/安装/进程身份、截图/日志及缺口落盘；输出/exit/timed_out 可回放核验。
- 恢复必须有旧执行器停止或明确未知说明、新进程/基线及恢复测试证据；UI 状态变更不算恢复证明。
- Code Recovery 保存原文、重建、推断、缺失、diff 和固定实验引用；历史恢复生成新版本。
- 浏览器运行时 E2E、既有 workbench 回归、五语言和相关类型/Go race 测试通过。
- 原 App 安装后的服务端/资源/hostd 身份一致，主路由可用，正常退出、非空任务状态及回退有记录。
- 所有未执行门槛标 not_run；未支持平台显示不支持；文档和报告不得声称完整原始源码。

模拟链通过只能声明接口与模拟执行验证；真机通过必须带设备与产物身份；verified 必须带操作员；可编译工程必须带该导出树的构建结果。
本文件创建与内容校验不代表上述实现/运行门槛已通过。

### 16.2 主要实施风险

最高风险是把未知执行当失败而重跑、把样本累计命中当本实验证据、把执行器停止当目标恢复。
其次是新服务端配旧 sidecar、直接复用可覆盖 upload 破坏脚本摘要、REST 未经过服务端确认、跨运行旧响应覆盖 UI。
持久版本还存在签名/降级/应用数据不能恢复的问题；回滚失败必须显式呈现，不能自动卸载掩盖错误。
范围风险通过 P0/P1/P2 独立交付控制；跨平台和持久包服务不作为首轮前置条件。
现有同一工作树的不同文件可能有未提交变更，实施者必须按本轮源码和产物清单重验，不能引用旧测试通过次数代替新验证。

### 16.3 Opus 初审九项落点

| 初审项 | 本文决定 | 文件 / 测试 |
|---|---|---|
| 1 handler 无 MCP client | 第 7.1 节选择 REST；不承担新 initialize/session/content 解包链 | frida_run.go、frida_runs.go、callHostd；MCP/REST 对等测试 |
| 2 重复快照 GET | 第 2、6.3 节先删 routes.go:323，再调用注册函数 | handoff 主 mux 测试含不 panic |
| 3 runtimeScope 适配 | 第 5.1 节通用输入/解析类型，快照只作适配 | runtime_scope.go；跨项目/run/task/清理权限测试 |
| 4 模板严格验证 | 第 7.4 节 Java/Native/类型/序列化及逃逸拒绝，限夹具注册 | frida_run_test；恶意选择器、歧义重载、RVA/类型边界 |
| 5 attach/时限/输出 | 第 7.2、7.3 节明确预先启动与同一限额；timeout 非 verdict | 核心对等与真机输出落盘 |
| 6 同绑定互斥 | 第 8.5 节 host/device/package 唯一，返回活动 ID | store/hostd/server 并发测试 |
| 7 快照组件 props | 第 13.2 节 Section 管草稿及 writing，父级协调轮询 | Section 与旧响应/卸载清理测试 |
| 8 对账具体化 | 第 8.6 节逐种错误，不自动重放；独立验证/拒绝/恢复 | fake hostd 注入 + 真机人工收尾 |
| 9 真机验收 | 第 10、13.4、16.1 节完整双场景与签收 | device-matrix 和 evidence manifest |

### 16.4 完整平台 34 项覆盖索引

| 检查项 | 对应章节与交付 | 状态边界 |
|---|---|---|
| 1 导入到报告/工程、全样本汇合 | 1、3、4、11 | MVP 报告/版本；工程 P3 |
| 2 各工作区入口、节点菜单 | 3.1、13.2、15.1 | 共用运行详情，不另造孤岛 |
| 3 全部 UI 状态与五语言 | 13.2、13.3 | MVP 必测 |
| 4 多格式与组件 | 3.2、15.2 | APK 闭环；split/跨平台分期 |
| 5 静态引擎/缓存/映射 | 2、3.3 | 仅列真实入口和明确新增 |
| 6 事实/推断/结论 | 9、11.1 | 禁止标签当事实 |
| 7 绑定、预检、attach/spawn | 5、7、15.3 | attach MVP；spawn 新能力后续 |
| 8 命中与多种证据归属 | 6、8、9.2 | per observation/run/task |
| 9 修改类型和模板 | 7.4、10 | 夹具返回/script 闭环；任意方法/Native 修改不交付 |
| 10 并发/重启/未知/幂等 | 8.4–8.6 | 双层互斥与持久对账 |
| 11 临时失效与恢复证明 | 9.4 | 不用 UI 状态替代证明 |
| 12 授权状态示例 | 10.2 | 自有本地模拟，不是外部授权绕过 |
| 13 游戏计分示例 | 10.3 | 自有离线确定性状态 |
| 14 测试 App/构建/安装/重置 | 10.1、13 | 新夹具；launcher 附加 |
| 15 实验到研究/代码引用 | 11.1、11.2 | 固定事件水位/摘要 |
| 16 代码展示和工程导出 | 11.2、11.3 | 工程构建门槛 P3 |
| 17 历史代码恢复语义 | 11.2 | 新建版本，不覆盖 |
| 18 源码命名准确 | 11.3 | 重建，非完整原始源码 |
| 19 临时与持久变更 | 12.1 | 不自动生成任意 Smali/Native 破解补丁 |
| 20 备份/构建/签名/安装/回退 | 12.2、12.3 | 自有源码版本 P3；不存在能力明确新增 |
| 21 安装 SHA/补丁版本/回滚 | 12.3 | 独立安装验证 |
| 22 用例模型 | 13.1 | 固定动作与证据/清理 |
| 23 三组自动用例和失败接管 | 13.1、9.4 | MVP 必测 |
| 24 自动/人工/退出码组合 | 7.3、9.3 | 分离事实与 verdict |
| 25 浏览器/mock/真机/安装矩阵 | 13、14 | 各有记录，不能替代 |
| 26 API/记录/状态/存储/导出 | 6、8、11.3 | 版本化协议 |
| 27 scope/旧响应/注册/CAS | 5、8、13.2 | 后端校验为准 |
| 28 限额/路径/token/脱敏/审计 | 7.3、8.2、8.3 | 明确上限及来源 |
| 29 共用核心避免漂移 | 7.1、7.2 | 对等测试强制 |
| 30 Planner/Worker/Skill/intercept | 5.3、15.3 | 不允许自行签发许可或 verified |
| 31 平台/模拟/流量扩展 | 15.3 | 复用模型，独立适配器门槛 |
| 32 文件落点/分期/可运行交付 | 15.1、15.2 | P0/P1/P2 逐步交付 |
| 33 工作台发布安装验收 | 14 | 同源构建、原 App、非空退出、回退 |
| 34 DoD 和声明边界 | 16.1 | mock/真机/人工/编译分别声明 |
