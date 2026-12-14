# RevLab V2.2 业务契约与数据可信度复核

## 2026-12-13 修复复验

**本次 3 个阻断和 2 个验收缺口已修复，定向测试通过。** 本结论仅覆盖下列路径，不代表全量发布验收。前端短路径相对 `web/src/components/revlab/`，`page.tsx` 指 `web/src/app/(main)/function/revlab/page.tsx`。

| 范围 | 落点与验收结果 |
| --- | --- |
| 继承回执 | `server/revlab_projects.go` 两处缓存命中均核对目标线与规范化条目集合。换条目或目标线返回 409；调序、空白和重复 ID 返回原始回执。请求缓存仍按项目和起止目标隔离、限进程生命周期。 |
| 继承来源 | `server/revlab_research.go` 统一清洗普通创建、工具创建和 PATCH 的保留字段。`server/revlab_projects.go` 核对来源、条目 ID 和首条继承修订；单有旧元数据不跳过。测试清空实例的两个内存缓存后重试，验证真实继承不重复。此校验不是对既有历史数据的独立签名鉴定。 |
| 工作流与报告 | `contract-utils.ts` 的 `summarizeLedgerEvidence` 为 `workflow-pipeline.tsx`、`project-report.tsx` 共用。仅 reviewed 检查点计入已复核数，conflicted 不限类型，无状态的旧冲突记录保守兜底。不再按项目汇总数量授予已核验。 |
| 版本条件 | `server/revlab_research.go` 的两个 PATCH 接口仅在所有条件均省略时兼容无版本写入。保留正版本 `version`、数字及带引号的 `If-Match`；非法或矛盾条件 400，过期 409。`contract-utils.ts` 拒绝将非法版本静默省略。 |
| 图页刷新 | `call-graph.tsx` 手动和后台读取失败时显示错误，`graphPanelCoverage` 不返回缓存计数，恢复后允许真实 0/0。 |

验证：`server/revlab_v22_audit_test.go` 的 LedgerTrustBoundaryAndConcurrentReviewCAS409、VersionConditions、InheritanceIdempotencyConflict、StatsParity 及 `revlab/store` 的 AtomicCASAndNoLostRevisions、MetaNormalizationParity 定向运行通过。`web` 目录下 `node --test src/components/revlab/workbench.test.mjs` 17/17 通过，`./node_modules/.bin/tsc --noEmit --incremental false --pretty false` 退出 0。相关已跟踪改动 `git diff --check` 通过。使用隔离夹具，未跑实际用户库、PG 集成、浏览器 E2E、设备或部署流程。

## 修复前初审记录

以下为原始 NO-GO 依据，行号和建议对应修复前快照，当前状态以上方复验为准。

## 阻断发现

### 1. 同一幂等键可以返回另一批条目的成功回执

`server/revlab_projects.go:921` 只按项目、起止目标与键索引；`:923` 和 `:980` 两次命中均直接返回旧的 200，`:1562` 只保存响应。首次请求完成后，同键改变 `item_ids` 或 `target_line_id`，新批次不会执行，调用方却会收到上次的结果。首次命中甚至早于 `:940` 的目标线校验。`server/revlab_v22_audit_test.go:504` 同键重试只断言状态码；`:508` 改键但没有更换内容。

最小修复：同一索引同时保存规范化请求指纹和响应，指纹包含目标线及按业务语义规范化的条目 ID。两处命中共用比较逻辑，内容不符返回 409，不执行新批次。补同键同内容回执一致、同键换条目或目标线 409、并发重试仅一次写入。`project-report.tsx:642` 的实际按钮仅发三个必填字段，不启用请求级缓存；若需要丢失响应后恢复原回执，应按一次确认生成键并在重试时复用。

### 2. 普通账本元数据能被误认成已完成的继承记录

`server/revlab_research.go:413` 的清洗表不含 `inherited_from_target`、`inherited_from_entry` 等来源字段；HTTP 创建 `:596`、普通更新 `:761`、工具创建 `server/revlab_tools.go:819` 都走这条路径。`revlab/store/research.go:216` 也保留这些字段。`server/revlab_projects.go:1011` 据这两个值建立去重表，`:1319` 直接把匹配条目作为既有结果跳过；`contract-utils.ts:383` 还将这些字段及 `_id` 别名用于展示。普通记录能导致真实继承被误跳过，或既有来源被错误改写。

最小修复：把继承来源、来源别名和匹配字段列为服务端保留字段，统一从普通创建、工具创建和更新的输入中移除，保留记录上原有服务端值。继承路径在 `server/revlab_projects.go:1342` 清洗后再写入本次来源。存量去重需核对可信继承记录，不能仅凭自由元数据认定。补普通记录不参与去重、普通编辑不改来源、真实重试仍去重的断言。

### 3. 工作流把未复核或冲突中的检查点标成“已核验”

`workflow-pipeline.tsx:196` 只数 `kind=checkpoint`，`:200` 只数 `kind=conflict`，`:368` 只要求图计数已知、有检查点且类型冲突数为零。`server/revlab_research.go:860` 复核改变的是 `ledger_status`，不会把检查点类型改成冲突。因此只有一条 `kind=checkpoint, ledger_status=conflicted` 且图统计正常时，第五步仍显示 `verified`。缺少研究数据时还会使用项目检查点数并将冲突数置零。`project-report.tsx:1160` 的本地冲突计数也只看类型，报告另有服务端质量门禁，不能据此推断服务端已放行。

最小修复：仅把已复核的有效检查点计作已核验依据；冲突按类型或账本状态合并去重。研究数据未加载、读取失败或仅有汇总时不授予已核验状态。复用同一判定处理报告本地冲突。补草稿、过期、冲突、读取失败及有效复核对照用例。

## 已核对的路径与证据边界

- **五字段契约**：`contract-utils.ts:35` 显式构造 `from_target_id`、`to_target_id`、`item_ids`，按需加入 `target_line_id`、`idempotency_key`；`api.ts:1112` 实际序列化该结果，与 `server/revlab_projects.go:878` 的严格 DTO 对齐。`workbench.test.mjs:594` 有键集合断言。字段对齐不等于请求级幂等成立。
- **创建审计及 CAS**：`server/revlab_research.go:449` 限制初始状态，`:589` 清空复核戳，`:598` 由服务端追加创建修订；工具路径 `server/revlab_tools.go:759`、`:821` 同步处理。`project-research.tsx:628` 有版本时传入，`:659` 处理 409；`revlab/store/research.go:900` 内存加锁，`:947` PG 锁行，`:911`、`:955` 在锁内比较，HTTP `server/revlab_research.go:780`、`:883` 映射 409。`server/revlab_v22_audit_test.go:125` 断言同版并发一次成功一次冲突。仅正版本启用 CAS；`:477` 的解析器把缺失或无效条件回落为 0，不能声称所有写入都受 CAS 保护。建议区分省略和显式非法值，后者拒绝，不静默降级。
- **统计与失败状态**：`server/revlab_callgraph.go:1067` 在过滤前按 `IsNodeDynamicVerified` 计数；`revlab/callgraph/topic.go:616` 使用同一判定，`:439` 聚合；`server/revlab_reports.go:1032`、`:1079` 复用投影，默认数据源失败在 `:1011` 返回 503。`contract-utils.ts:481` 要求同一来源提供合法完整计数；概览 `page.tsx:1410`、图 `call-graph.tsx:7310`、报告 `project-report.tsx:301` 均调用。`server/revlab_v22_audit_test.go:630`、`:650` 有过滤图、主题与报告的 3/2 断言。概览 `page.tsx:1426` 出错清空计数，报告 `project-report.tsx:748` 重读清空旧结果。图页 `call-graph.tsx:6234`、`:6347` 同目标刷新失败仅设置错误，`:7310` 仍优先读取上次成功的图数据；建议失败时隐藏旧计数或明确标记为上次快照，并补刷新失败再恢复的断言。
- **工作流落点**：`workflow-pipeline.tsx:221`、`:259`、`:306`、`:356`、`:385` 依次为身份卡、代码、移动端屏幕或非移动端结构、交叉核验图、报告。`page.tsx:2592` 聚焦身份卡，`:2600` 选 feature-trace；`call-graph.tsx:6769` 消费聚焦请求。`web/scripts/e2e-revlab-workbench.mjs:1763` 覆盖点击、落点与三页计数，`:1786` 仅模拟概览统计失败，`:1830` 核对恢复，不能证明图页和报告失败路径也已实测。
