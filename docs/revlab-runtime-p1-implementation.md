# RevLab runtime P1 implementation record

日期：2026-12-14。状态：P1 源码与模拟/离线验证交付；未构建 APK、未启动真实服务或设备、未安装 App、未更新容器/dist、未提交 Git。
设计仍为 `docs/revlab-runtime-logic-chain-design.md`，设计与 P0 交付文档保持原字节。
本轮基于已有脏工作树实施，没有 reset/checkout 或清理无关文件。

## 实际实现

- **共享 Frida 核心**：MCP 与 REST 共用 `runFridaScript` 和持久 registry。attach-only；只有省略时默认 15 秒，显式 0/负值/61/小数/null 拒绝。包名与旧数字 PID 均解析为真实主进程身份，再使用固定 PID attach。MCP 旧结果字段保留，并扩展 execution/experiment/epoch 等身份字段。
- **有界输出与生命周期**：ToolExecRequest 增加可选限额；实际 subprocess 的 stdout/stderr 从采集时限制为 16KiB/4KiB，保留总字节数、UTF-8 边界与截断事实。准备 90 秒、脚本最多 60 秒、总预算 160 秒；服务端监控预算 180 秒。CLI 退出只记录 executor_exited，不标记行为恢复或 verified。
- **hostd registry**：POST run、GET runs/{id}、POST stop，另有只读身份查询和需新进程证明的 reconcile。execution+请求摘要幂等，开始 journal fsync 先于设备执行，状态变化/停止请求/最终结果持久化；重启将未终结记录标为 unknown，保留锁，不重放。REST 与旧 MCP 按同 host/device/package 互斥，冲突包含活动 experiment ID。
- **不可覆盖上传**：实验命名空间使用受限目录、临时文件及原子 no-replace 发布；同内容可确认，不同内容 409。旧 workspace/sync 拒绝该命名空间，不能旁路覆盖。执行前重验 SHA，并运行执行器私有副本。普通非实验上传保持既有行为。
- **能力和身份**：新增 runtime_experiments_v1 协议、构建 revision、host epoch、query/stop/kinds/limits，贯通 hostd 与 Server 能力列表。预检读取 process start ticks/boot ID/host epoch、单 APK SHA、版本及 ABI；签名证书来自与当前 APK 字节 SHA 一致的可信 apksigner 构建记录。split 安装明确不支持，不依赖固定 Version 字符串。
- **Server P1 契约**：preflight、preview、approval、execute、status/list/events、stop、reconcile、review、restoration、availability、export 已接入主鉴权 mux。预览只读取保存的预检和本地静态/注册数据，不访问设备；审批需真实 session actor，绑定完整 spec/script/scope/process/installation 和十分钟期限。execute 只接受固定审批引用，一个实验最多一个 execution。绑定修改产生新 generation，切回旧绑定也不能复活审批。
- **派发和故障**：使用 callHostd 与校验 task/path/SHA/size 的上传 helper，未新增 MCP client。dispatch_started 持久化先于唯一一次 POST run；网络错误、协议错配、未知 host 结果进入 reconciliation_required。GET/query_hostd/服务重启均不自动重跑；明确执行前失败与未知执行分开。输出脱敏后归档为不可变文件，事件只引用摘要，避免控制字符转义撑大事件。
- **存储**：按实际目录顺延到 0008，增加 experiments/events/binding_locks/idempotency 表及 timeline source_event_id 唯一索引。内存与 SQL 提供 CAS、单 execution、幂等冲突、跨 run/branch 绑定锁及原子事件；timeline outbox 可在读取/写入时补投，重复补投不重复计数。实验审计引用阻止目标删除。
- **固定修改**：仅可信已构建自有夹具 manifest 中的 Java 精确类/方法/重载，或 Native 模块/ABI/SHA/符号或合法 RVA；boolean/int32 严格验证，配置经 json.Marshal 嵌入固定模板。Frida 17+ 的 Java 目标使用既有 Java bridge 准备能力。已注册 script 按字节 SHA 校验；未注册自定义 script 仅保存草稿并给 blockers。
- **停止、复核和恢复**：停止只取消本执行器；availability 不冒充停止。普通 analysis run 取消后，原归档 scope 仍能停止/对账/恢复。重启恢复先校验原安装，再 stop→确认停止→launch→校验新进程→采集新基线；没有行为证据保持 pending。人工 `claim_scope: recovery` 必须比较原基线与新进程实际返回样本，才签收并释放服务端锁；自动测试仍为 not_run。closed_unresolved 保留原 execution=unknown。
- **逐次观测**：P0 观测保持兼容，P1 增加 experiment_id/preflight_id 关联；有身份预检时在采集前后核对进程/安装，错配保持未知。effect/recovery review 不接受 exit 0、截图或累计命中作为替代；需要本实验实际返回值证据和操作者说明。精确 invocation 协议与自动测试进一步留给 P2。
- **导出**：固定事件水位导出 spec/script/events/reviews/restorations、可用逐次观测与脱敏输出，附清单与 checksums；读取时再次验证 SHA，不运行设备。
- **Web**：共享 RuntimeSessionContext 管当前 run、binding、node、experiment、scopeEpoch 和写入状态；运行详情与调用图节点进入同一实验面板。支持预检、基线观测、固定预览/审批/执行、输出/历史/events、人工复核、停止/对账/恢复签收、停用和导出。写入及活动阶段协调运行轮询，旧响应/重复提交有隔离；没有 P3 APK 按钮。新增文案覆盖五语言。

## 运行的测试与结果

- `GOPROXY=off go test -race -json ./server ./revlab/hostd ./revlab/store ./revlab/runtimeexp -run 'Test.*Frida|TestRuntime|TestRevlabRuntime|TestRevlabAnalysisRun|Test.*CallGraph|Test.*Delete|Test.*Timeline|TestMigrations|TestFixture' -count=1`：170 个测试/子测试通过、16 个环境相关跳过，四包通过。日志 `/tmp/artex-p1-go-final.jsonl`。
- 最后控制响应/停止状态改动后，主 mux 全链、未知结果、取消后恢复、人工恢复签收及输出事件限额的定向 race 复测通过：`/tmp/artex-p1-contract-final.log`。
- 新测试覆盖共享锁、execution 幂等、journal/重启/停止、SHA/上传旁路、严格参数/模板、CAS/事务/跨 run 锁、timeline 去重、无副作用预览、审批/重复 execute、未知结果不重放、过期 scope、恢复证据与权限。
- Node 六个相关测试文件：47 项通过，日志 `/tmp/artex-p1-node-final.log`；最终共享会话改动后的相关 19 项复测通过，日志 `/tmp/artex-p1-node-session.log`。
- i18n 字典检查与 11 项测试通过：`/tmp/artex-p1-i18n-final.log`。
- TypeScript `--noEmit --incremental false` 通过；最终 Web `npm run build:static` 通过：`/tmp/artex-p1-ts-final.log`、`/tmp/artex-p1-web-build-final.log`。
- 涉及 17 个 Web/locale 文件的 Biome error 检查通过：`/tmp/artex-p1-biome-all-final.log`。工作台大文件的既有 lint 错误已做保留行为的格式/无障碍/依赖修正；仍有既有 warning/info，不作为错误隐藏或声称消除。
- 夹具 Python 3 项、注册 JS 的 `node --check`、`git diff --check` 通过。

## 未执行项、边界与 P2 接口

- PostgreSQL 实际事务测试：**not_run**，未设置 ARTEX_REVLAB_TEST_PG_DSN；未为测试启动数据库。内存并发/事务测试不能替代 SQL 实测。
- 真机/模拟器、真实 Frida attach、Native 映射身份、APK/instrumentation 构建和安装：**not_run**，遵守本轮明确限制。所有设备路径均以 mock/httptest 验证，不能当真机签收。
- 当前仓库没有伪造 compiled fixture build manifest。未配置真实构建清单时执行入口被阻止；注册方法见夹具 `RUNTIME-EXPERIMENTS.md`。
- P2 可复用固定 experiment/execution/observation/restoration/review ID、追加事件水位、不可变输出摘要、scope 与人工 claim_scope。三段自动设备测试、截图/logcat 附件、Code Recovery 引用及报告扩展仍未实现；automated_verdict 保留 not_run。
- P1 的人工恢复签收仅覆盖所引用原基线与恢复观测；不会把它扩写为所有行为、外部授权或完整源码等价性证明。

## 本轮文件清单

- `docs/revlab-runtime-p1-implementation.md`
- `revlab/fixtures/android-runtime-lab/RUNTIME-EXPERIMENTS.md`
- `revlab/fixtures/android-runtime-lab/build_manifest.py`
- `revlab/hostd/capability_matrix.go`
- `revlab/hostd/devices.go`
- `revlab/hostd/frida_auto_test.go`
- `revlab/hostd/frida_run.go`
- `revlab/hostd/frida_runs.go`
- `revlab/hostd/frida_runs_test.go`
- `revlab/hostd/mcp_http.go`
- `revlab/hostd/probe.go`
- `revlab/hostd/runtime_snapshot.go`
- `revlab/hostd/runtime_upload.go`
- `revlab/hostd/server.go`
- `revlab/hostd/types.go`
- `revlab/hostd/wave1_rootfix_test.go`
- `revlab/runtimeexp/artifact.go`
- `revlab/runtimeexp/fixture.go`
- `revlab/runtimeexp/fixture_test.go`
- `revlab/runtimeexp/script.go`
- `revlab/runtimeexp/scripts/score_plus_25_v1.js`
- `revlab/store/migrations/0008_runtime_experiments.sql`
- `revlab/store/runtime_experiments.go`
- `revlab/store/runtime_experiments_test.go`
- `revlab/store/store.go`
- `revlab/store/workbench.go`
- `server/revlab_delete.go`
- `server/revlab_routes.go`
- `server/revlab_runtime_approvals.go`
- `server/revlab_runtime_experiments.go`
- `server/revlab_runtime_experiments_test.go`
- `server/revlab_runtime_observations.go`
- `server/revlab_runtime_observations_test.go`
- `server/revlab_runtime_restorations.go`
- `server/revlab_runtime_scope.go`
- `server/revlab_runtime_scope_test.go`
- `server/revlab_runtime_snapshots.go`
- `server/revlab_workbench.go`
- `web/src/app/(main)/function/revlab/page.tsx`
- `web/src/components/revlab/analysis-run-panel.tsx`
- `web/src/components/revlab/api.ts`
- `web/src/components/revlab/call-graph.tsx`
- `web/src/components/revlab/runtime-components.test.mjs`
- `web/src/components/revlab/runtime-experiment-dock.tsx`
- `web/src/components/revlab/runtime-experiment-panel.tsx`
- `web/src/components/revlab/runtime-experiments.test.mjs`
- `web/src/components/revlab/runtime-experiments.ts`
- `web/src/components/revlab/runtime-session-context.tsx`
- `web/src/components/revlab/runtime-snapshot-section.tsx`
- `web/src/components/revlab/types.ts`
- `web/src/i18n/locales/fr.json`
- `web/src/i18n/locales/pt-BR.json`
- `web/src/i18n/locales/tr.json`
- `web/src/i18n/locales/vi.json`
- `web/src/i18n/locales/zh-CN.json`
