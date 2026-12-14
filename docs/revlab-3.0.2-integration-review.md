# RevLab 3.0.2 本地证据工作流合流复核

> 发布后状态：以下为合流时发现的问题。P0 普通 PATCH 复核失效已修复并回归；P1 的任务绑定覆盖、删线取消、恢复重载、全局锁等待均已在冻结的 3.0.2 源码中处理。无工具语义调用、调用未决保护和补动态证据后恢复已补定向竞态测试。版本已部署，身份与验收边界见 [发布记录](revlab-3.0.2-release.md)。本版本仍不是无人介入的完整动态逆向/还原系统；下文保留原审计证据。

**结论：普通 PATCH 沿用旧复核已修复，定向测试通过。run 级问题为静态复核，未作端到端验收。** 本次用临时 httptest、内存 store 和假任务；未连接真实设备、模型或数据库任务，未改 run 或前端代码。合流中以函数名为准；`runs.go` 指 `server/revlab_analysis_runs.go`。

## P0-1　已修复：普通 PATCH 修改归属仍保留旧复核

- **原路径**：`server/revlab_research.go` 的 `revlabUpdateResearchEntry` 允许在同项目内改 `line_id`、`task_id`、正文和引用。省略 `ledger_status` 时保留原值；`revlab/store/research.go:88,915,959,986` 优先返回已有合法状态，并把新归属和旧复核信息一起存下。版本检查只防并发覆盖。`checkReport` 按当前线、可编辑的 task ID 和图中存在的节点认领事实；`server/revlab_reports.go:981` 未校验复核覆盖的版本。
- **反例**：同项目 A 线已有 reviewed fact，B 线 run 已结束语义阶段但缺事实。把该条目移至 B、改成 B 的 task ID，保留有效节点，不传状态。B 的 `reviewed` 由 0 变 1，新版本从未复核。若项目其余门槛都已满足，B 可以进入 `completed`。这不是跨项目 PATCH，也不需要绕过版本检查。
- **已改**：在 `ReviewResearchEntryAtomic` 的 CAS 回调比较规范化前后值。更换线、任务、适用目标、结论或证据后，原 `reviewed` 降为 `stale`，显式指定的合法非 reviewed 状态保留；清 `ReviewedBy/ReviewedAt`，原历史保留并追加服务端 `updated` 修订。相同值重提不撤销复核。只影响新写入，不回填历史数据，也不把客户端 task ID 当作已证明的来源。
- **验证通过**：`server/revlab_research_patch_review_test.go` 覆盖换线、换任务、解绑任务、同时更换并显式降级、改正文、改引用、规范化后不变。每例回读持久态并验证旧版本写入返回 409，版本和历史只增加一次。另有 4 组现有回归通过。复跑命令：

```sh
go test ./server -run '^TestRevlab(PatchReviewOwnership|V22AuditLedgerTrustBoundaryAndConcurrentReviewCAS409|V22EvidenceLedgerReviewAndReplay|ResearchWorkspaceAPI|ResearchWriteScopeIsolation)$' -count=1 -v
```

## P1-1　同样本重导入可覆盖已有项目任务绑定

- **路径**：`server/revlab_routes.go:2306,2369,2388,2392` 重导入同一 SHA，传入已绑定的非原始任务 ID，走 `revlabLinkTask(...,"import")`。其空 scope 与 run 使用相同的 `pt:<target>:<task>`；`revlab/store/store.go:889,904` 整体替换 attrs，丢失 `project_id/analysis_mode/research_line_id/via`。`server/revlab_analysis_summary.go:294` 把缺失项目读成空项目。原项目任务列表失去该任务，未分组 full 列表反而能匹配；run 本身仍指向原 ID。`controlAnalysisRun` 的 ID/名称比对不能发现这种变更。
- **最小修法**：在 store 的冲突写入处分辨已绑定的 owner，普通导入不得降级或改绑；原始 run 关联用不可被 import 覆盖的记录。控制外部任务前核对 target、project、mode、line、run 的持久绑定，不匹配时只处理本地 worker。回归：按上述顺序写两次，断言原归属不变、空项目不可见、不控制错绑任务。

## P1-2　删线后无法取消，等待中的 worker 可失去控制入口

- **路径**：`server/revlab_research.go:384` → `revlab/store/research.go:576` 删除研究线及条目，不检查非终态 run。`runs.go:168` 对包括 cancel 在内的请求先查当前线，`server/revlab_analysis_summary.go:101` 返回 404，无法进入 `revlabRunRequest`。`web/src/components/revlab/analysis-runs.ts:41` 同样不再生成 scope。旧版 `advanceAnalysisRun` 的等待循环只观察任务和 ctx，删线不会取消它。即使换成一次性语义调用，也仍有不可取消的孤立记录风险。
- **最小修法**：删线与创建按同一 scope 串行，删除前有非终态 run 就返回 409，创建入锁后重验绑定；或先停止、等待退出并持久化取消，再删线。回归：让 feature run 在等待点停住，并发删线，断言不能同时出现「线不存在、run 非终态、同 scope 取消 404」。

## 旧版 P1-3　等待轮询已移除，不计为新版已确认阻断

- **路径**：`runs.go:186,201,235` 只在非 resume 分支 join 后重载。旧版等待循环可在控制请求读出 `waiting` 后、发出 cancel 前写入 `failed` 或完成检查点；worker 写库不持 `ws.mu`，`close(done)` 也先于取锁清理。resume 等待结束后仍以第一次读到的记录保存 `queued`。`UpsertEntities` 无版本条件，终态或成果会被回滚。此反例依赖 waiting 仍有会推进的 worker，移除该循环后应重验。
- **最小修法**：对确需替换的 worker 统一先 join、重读、重新校验 scope 与终态，再决定是否启动。用假 worker 在初读后写入 failed 并退出，断言不再启动且响应与持久态一致。`run := &rec.Run` 后对同一变量 `rec = row` 不会使字段指针失效；问题是 resume 缺少重读，不是 Go 返回引用错误。

## P1-4　单个长阶段阻塞所有项目的读取和控制

- **路径**：`runs.go:179,203,327,374` 的列表与控制共用服务级 `ws.mu`。暂停或取消持锁等 `done`，而静态阶段用 `context.WithoutCancel(ctx)` 覆盖整个分析调用，`server/revlab_callgraph.go:1317` 提取本身不接受 ctx。A 尚未返回时，B 即便不同目标也无法 GET 或取消。这是全局阻塞，不是已证实的永久死锁；也不能提前回成功来规避等待。
- **最小修法**：全局锁仅管理 worker 表；同 scope 的控制和准入用独立锁或 stopping 标记，锁外 join，按 worker 身份重读再提交。回归：用 channel 卡住 A，发起暂停；释放前 B 必须可查询和取消，A 仅在旧 worker 退出后确认暂停，之后不得再写。

## P1-5　语义调用已发出、草稿未落库时，恢复可再次调用

- **路径**：新版 `advanceAnalysisRun` 只在调用前记 `semantic=running`；`summarizeRun` 先查 `<run>-draft`，无草稿且任务仍为 created 即可调用 `provider.Complete`。若响应已到、写草稿前取消或退出，恢复时仍无草稿且任务未完成。草稿 ID 只能去重已落库的产物，不能去重已发出的请求。
- **建议**：发出前持久化 attempt ID 和未决标记；恢复时优先校验已提交的草稿。未决且无结果则进入待对账，不静默重发；提供方支持幂等时复用同一键。用假 Complete 在应答与入库之间设屏障，取消后恢复断言调用次数不增加。

## P1-6　恢复读取草稿时，未知运行时需求可被当成否

- **路径**：`summarizeRun` 新响应要求 `needs_runtime` 为布尔值，但命中已有草稿时 `rec.NeedsRuntime,_=prior.Meta["needs_runtime"].(bool)` 忽略类型失败；`revlabSanitizeClientEntryMeta` 原检查点未保护此键。草稿已提交、semantic 尚未提交的窗口内，错误类型会变成 false，使 auto 不进入需要运行时证据的分支。这不代表报告必然完成。
- **建议**：将运行时需求和来源存为服务端控制的不可编辑数据；恢复时校验 task、run、scope、引用和布尔类型，无法确认则 waiting，不能默认 false。测试覆盖缺键、字符串及真正的 false。

## 复核边界

- `server/revlab_routes.go:321` 已注册列表、创建及控制。`web/src/app/(main)/function/revlab/page.tsx:2638` 的 overview 传入 `AnalysisOutcomePanel`，后者 `:242` 按有效 scope 挂载 `AnalysisRunPanel`。GET `mode/line_id` 与 POST `analysis_mode/research_line_id` 对应，run 用 `state`、stage 用 `status`，waiting 已有 resume。这里只确认代码接线，未做浏览器验收。
- 当前读取路径的重启暂停为内存投影；同一服务内 `busy` 和互斥覆盖创建。未验证跨实例排他。已反馈事项不重复计入新增阻断。
- 二次复核已见无 tools `Complete` 和 `hypothesis/draft` 写入，旧轮询反例不再直接适用。预留 task、模板、未知状态或语义草稿都不是正式交付；未运行模型与完整 run 链路。P1-2 在新版指删线导致控制入口丢失，不主张新版会无限轮询。
