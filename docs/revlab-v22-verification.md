# V2.2 原审计清单整改证据

## 最终整改状态（发布候选）

以下历史记录中的未决项以本节及 `revlab-v22-final-review.md` 最新复验为准。

- 五个本地记录工具补齐精确分类，原 `TestHostToolsDeclareNoTarget` 已通过；未知工具、网络工具及间接调用仍有目标检查回归断言。
- macOS 已实现实例标记、任务标记与内核进程身份联合清理，无 CGO 构建通过。真实后台、新会话、父进程退出后的子进程实测停止；不同任务与不同实例仍存活，暂停后无新增本地 HTTP 请求。PID 重用保护有真实进程断言。生命周期标记不替代针对恶意代码的强制沙箱边界。
- 继承幂等请求指纹、来源保留字段、账本检查点判定、非法版本条件及图页刷新失败处理已修复，并由独立复核 Agent 复验。
- 隔离 PostgreSQL 16：142 项相关用例通过，无跳过；Web 34 项通过，Python 22 项与 Rust 9 项通过。最新浏览器矩阵、容器切换及运行版本核验结果保存到本次 `dist/revlab-v22-release-*` 发布目录。
- macOS 不支持原始非法字节文件名的用例仍按实际文件系统能力标记不适用；同一用例在隔离 Linux 中实际通过，中文路径两平台通过。

编号按交接摘要映射，未独立核实原清单。尤其是版本匹配、大图性能，`revlab/callgraph/v22_audit_test.go` 注释分别写作 P1-07a/b、P2-01，本表按业务断言归入 P1-05、P1-07。

## 本轮实测（2026-12-13）

- 本地工作区基线为 `487b293e`。隔离 PostgreSQL 16.14、临时测试账户和合成数据，未连接设备，未对现有运行容器做发布验收。
- `go test -race -count=1 -run '(?i)^test(revlab|v22|workbench|.*researchentry)' ./server ./revlab/store ./revlab/callgraph`：134 个顶层用例通过，无跳过。首次独立运行 PG 合约观测到 19/19 个中间 epoch；合并回归观测到 17/19，两次均通过。迁移表有 1–7，重复打开成功；6 个同版本并发复核只有 1 次成功，后续 5 次追加均保留。
- Web 生产静态构建、TypeScript、工作台 14/14、五语言键校验、i18n 单测 11/11 通过。
- Chrome 移动样本：API 1–6、V01–V12、英文界面、28/28（双主题 × 双分辨率 × 七视图）通过。控制台错误、页面异常和 HTTP ≥400 均为 0。另用非移动样本单跑 V12 通过。
- 五张卡实点依次为身份卡聚焦、代码、移动端屏幕或非移动端结构、交叉核验调用图、报告。三页均为 36 个节点、13 个已动态验证；统计读取失败不显示 0 或已核验，重试恢复。另在临时浏览器中移除报告统计，实测显示“不可用”，未标记可交付。

## 逐项结果

用例通过只代表表中断言成立，不能替代真机或未覆盖的业务场景。Web 用例见 `web/src/components/revlab/workbench.test.mjs`。

| 编号及事项 | 对应回归用例与断言 | 实跑情况 | 残余缺口 |
|---|---|---|---|
| P0-01 继承请求契约 | Web `buildVersionInheritanceApplyBody` 仅保留五个约定字段并去重；`TestRevlabV22AuditInheritanceIdempotencyConflict` 接收规范请求并返回 200 | 前后端用例通过 | 继承按钮真实提交不在 V12 范围 |
| P0-02 账本历史可信 | Web `buildResearchEntryReviewBody` 不发送复核人；`TestRevlabV22AuditLedgerTrustBoundaryAndConcurrentReviewCAS409` 拒绝自封已复核，剔除外传历史，只保留服务端创建记录 | 通过 | 非全部入口的独立复审 |
| P0-03 调试会话归属 | `TestRevlabV22AuditDebugSessionOwnershipAndMemoryReadResolution`（服务端模拟） | 服务端模拟测试通过 | 未独立验证真实多目标环境 |
| P1-01 回放结构化字段 | Web `replay DTO normalization` 校验结构化字段、继承来源和关联节点；`TestRevlabV22AuditReplayStructuredTechniquesAndStrictProjectIsolation` 对比主题条目数并核对节点字段 | 前后端用例通过 | 回放抽屉未逐字段做浏览器验收 |
| P1-02 回放项目隔离 | 同 P1-01 后端用例：保留本项目与目标共享事件，排除其他项目及无归属业务事件 | 通过 | 限用例中项目与事件组合 |
| P1-03 并发复核 | `TestV22ResearchEntryAtomicCASAndNoLostRevisions` 与 PG `LedgerConcurrency`：同版本 6 次复核仅 1 次成功，追加 5 次后版本 7、修订 6 条 | 内存、PG、HTTP 通过 | HTTP 并发请求分别返回 200 和 409 |
| P1-04 继承状态 | P0-01 后端用例校验有据条目与草稿状态；`TestV22AuditInheritanceSourceTrustAndSingleStateMachine` 校验过期、冲突条目不提升 | 通过 | 未做跨版本真机验证 |
| P1-05 版本匹配可靠性 | `TestV22AuditBinDiffFullHashSameNameAmbiguityAndLargeGraphBucketing`：同标识内容变化须识别，同名歧义或结构变化须降分并复核 | 通过 | 仅合成用例 |
| P1-06 继承批次幂等与冲突 | P0-01 后端用例：首次应用 2、跳过 2；冲突项有原因且未覆盖，重试无重复新增 | 通过 | 未覆盖并发重试 |
| P1-07 大图性能 | 同 P1-05 用例：300 × 300 样本迁移 300 项，耗时不超过 3 秒 | 通过 | 只证明测试规模满足阈值，不代表生产性能 |
| P1-08 调试超时退出 | — | 未独立验证 | 未决 |
| P1-09 事件归因计数 | `TestRevlabV22AuditCallerCounts`：两来源分别计 7、3，不各计总数 10 | 通过 | 仅模拟数据 |
| P1-10 AI 事实/复核分离 | `TestV22AuditDynamicVerifiedCountAndAIReviewIndependence`：无工具依据的 AI 推断经人工复核仍为推断，不记为静态事实 | 通过 | 仅用例覆盖的来源组合 |
| P1-11 进程解析 | — | 未独立验证 | 未决 |
| P1-12 缓存清单 | — | 未独立验证 | 未决 |
| P1-13 装载校验 | — | 未独立验证 | 未决 |
| P2-01 存储一致性 | `TestV22ResearchEntryMetaNormalizationParity` 比较时间精度、引用与保留字段；PG 父测试核对跨表快照及时间线边界 | 归一化、PG 并发通过 | 编解码对比不等于真实库逐字段往返 |
| P2-02 跨页统计 | `TestRevlabV22AuditStatsParity`：图、过滤限量、主题、报告均为 3 个节点中 2 个已验证；Web `Coverage counts distinct verified nodes` 不拼接残缺快照 | 后端、Web、V12 通过 | 实测覆盖两类合成样本，非已有项目数据 |
| P2-03 预览竞态和逐项结果 | Web `inheritance preview guard`：切项目或目标后旧响应失效；缺计数标未知，应用、跳过、失败各计 1 项 | Web、后端用例通过 | 跨项目快速切换及逐项展示未做浏览器验收 |
| P2-04 锁回收 | 缓存锁回收 | 未独立验证 | 发布锁测试并非原审计的缓存锁回收测试 |
| P2-05 疑似与已检出 | Web `replay DTO normalization` 区分已检出与疑似，旧字符串归为疑似 | Web 通过 | 分组展示未做独立浏览器验收 |

## 首轮整包基线

完整 `go test -race -count=1 ./server ./revlab/store ./revlab/callgraph` 中后两包通过，server 有 7 个顶层用例失败。将 `487b293e` 导出到临时目录，使用相同平台与 -race 逐项复跑，以下 7 项全部复现。只确认同名用例失败，未认定根因相同，也未调整断言或将它们排除出整包结论。

- `TestSandboxHTTPToolRefusesRedirectOutOfScope`
- `TestSandboxHTTPToolRefusesOutOfScopeProxy`
- `TestHTTPToolSandboxOffUnchanged`
- `TestEnginePauseKillSwitchKillsEscapedDaemonsAndStopsEgress`
- `TestNativeHTTPReceiptRequiredSandbox`
- `TestHostToolsDeclareNoTarget`
- `TestTaskArchivePackageKeepsNonUTF8Names`

## 七项失败专项复测

原始 7 个顶层用例：macOS arm64（-race）4 通过、2 跳过、1 失败；Linux arm64（断网临时容器，当前工作树编译的测试程序，非 -race）6 通过、1 失败。另测普通子进程取消及中文路径归档，两端均通过。这里只报告定向复测，不替代整包回归。

| 项目 | 原因 | 处置与实测 |
|---|---|---|
| HTTP 相关 4 项 | 本机不能绑定第二个 IPv4 回环地址，未进入断言 | 仅地址不可分配时使用 IPv6 回环，按监听地址生成单地址范围。保留拒绝断言，两端均通过。 |
| 暂停后清理脱离进程组的子进程 | 产品的该段清理只实现了 Linux 路径，macOS 上缺少测试所需的工具且实际观察到未退出进程 | 仅在 Linux 执行此专项，四个子场景都通过。macOS 的独立后台进程清理仍未实现，不等于该平台已修复。 |
| 非 UTF-8 路径 | 当前文件系统在创建测试目录时返回 EILSEQ，尚未进入打包逻辑 | 仅在非法字节路径被文件系统明确拒绝时跳过，Linux 真实文件名往返通过。 |
| TestHostToolsDeclareNoTarget | 五个 RevLab 记录工具的输入被判定含网络目标，与测试要求不符 | 两平台复现，保留现有审批和原断言，尚未解决。 |

### 运行版本与暂停状态复核

- 本机 8787 服务的容器标识仍为 `487b293e`；其静态分析在已有模型时、移动端动态分析在设备在线时，以及交叉核验都会进入调用图。阶段入口互斥的 V12 结果来自隔离构建，并非该实例。
- macOS 临时 PostgreSQL 16，定向 `-race`：普通取消、单任务与批量暂停的 `cleanup_warning`、排队任务恢复、覆盖统计通过。清理失败或系统不支持时保留暂停状态并报告未确认；这不是对脱离进程组的后台任务已终止的保证。
- Linux arm64 隔离复测：后台任务清理通过，`TestHostToolsDeclareNoTarget` 仍失败；未改变现有审批边界。

### 暂停回执与后台清理补充验证

- 任务暂停、进程停止确认分开处理。停止请求报错、缺少执行服务或响应未确认时返回警告；已明确不存在的任务视为无需再停止。停止与暂停写库同时失败时保持暂停；仅平台不支持而没有实际停止错误时，沿用普通写库失败的补偿规则。
- 单任务、任务详情和批量操作均显示本地化警告，批量只列出需要检查的任务。临时 PG16 下 18 项定向竞态用例通过；Linux arm64 隔离容器 9 项通过。两组选项有重叠，不相加。Web 31 项通过，含 3 项通知用例，五语言及类型检查通过。
- 独立运行 `TestHostToolsDeclareNoTarget` 仍失败。macOS 不能保证回收已脱离的后台进程，警告不等于回收成功。未添加审批例外，未发布。
