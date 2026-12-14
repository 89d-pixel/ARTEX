# RevLab runtime P0 implementation record

日期：2026-12-14。状态：本轮授权切片的代码与离线自动测试已实施；完整 P0 真机验收未执行。
设计依据仍为 `docs/revlab-runtime-logic-chain-design.md`，本记录不修改设计。
工作基于进入本轮时的脏工作树，保留既有修改；未 reset、checkout、清理、提交 Git、发布、安装 App 或启动真实服务/设备。
测试 HTTP 均为 Go httptest 的临时测试端点。

## 实际实现

1. 主 mux 删除旧 GET-only 快照注册，使用 registerRevlabRuntimeSnapshots，并注册 scoped observations。
   原主 mux 测试更新为 POST 进入输入校验；快照分支测试也通过真实鉴权主 mux，包含成功 GET/POST。
2. RuntimeScopeInput/ResolvedRuntimeScope/RuntimeScopeAccess 区分 read/write/cleanup。
   校验项目→目标→样本 SHA→run→inventory→独立 task 绑定→研究线。
   写操作要求当前 host/device/package 完整精确绑定；历史和清理不依赖当前新设备或在线状态。
   保留 body 的 analysis_mode/research_line_id 与查询的 mode/line_id 契约。
   BindingVersion 是现有绑定的摘要；P1 审批需要持久单调版本时应追加版本存储，不把摘要冒充单调计数。
3. captureRuntimeSnapshot 提取同步采集服务，服务与 HTTP 均有三分钟预算；保持完整下载校验、任务目录防逃逸、组件复用与同 run/project/task 归档。
   浏览器预算为 210 秒。失败先 GET 历史对账，无自动重采。
4. RuntimeCapture schema 1 新增进程与安装字段。PID/UID、start ticks、设备 boot ID、host epoch 组成实例摘要；采集前后重查。
   严格校验 base APK 摘要、安装路径与模块归属。旧 schema 0 归档仍可读；旧 hostd 新采集响应返回 501，坏 schema 1 返回 502。
   安装身份明确为 partial，version_code/certificate_sha256/installation_set_sha256 列为缺口，未伪造证书/版本/完整 split 身份。
5. POST runtime-observations 在设备调用前保存 admission，返回 202 与 observation_id/status_path。
   显式 scope、节点选择、purpose、时长与 setup_consent；attach-only、launch_if_stopped=false。
   现有 trace 仍会准备 Frida/可能前台激活，因此新接口必须确认 setup。
   GET 列表/详情限定 project/run/task。逐次计数、脱敏样本、调用边和缺口单独保存；completed 仅代表采集结果已落盘。
   新旧路径共用纯命中映射函数；旧 dynamic-trace 的响应和累计图语义保持兼容。
   SaveRuntimeObservation 将记录、投影标记和图放入同一内存临界区/SQL 事务；重复完成为 no-op。
   服务中断/上游异常保留 reconciliation_required，GET 不执行重放。活动/未知观测纳入删除依赖。
6. RuntimeSnapshotSection 管理草稿、snapshotWriting、experimentWriting，传完整 props。
   AnalysisRunPanel 显式选择当前运行；历史展开不改变写入归属。
   写入暂停覆盖同 run 的列表轮询与控制操作，旧请求不能覆盖新状态；finally/卸载释放本地标志。
   保留 RuntimeHistoryPanel。没有 P1 实验执行按钮。
7. 自有 Android Java/JNI 夹具、四个 Activity、固定资源 ID、reset_generation、模拟登录与 0→10→20→30 计分、四个 instrumentation case 已建立。
   固定 Gradle 8.4 wrapper（来自本地 Gradle 的官方 wrapper JAR）、官方 distribution SHA、AGP/SDK/NDK/JDK/CMake 版本和空应用依赖锁。
   构建脚本只接受固定命令，预检本地依赖后 offline 构建；manifest 仅从实际 APK/测试 APK、证书、ABI 库、源码与工具版本生成。
   没有 APK、伪验收记录、修改脚本或自定义执行入口。
8. 七项新增 UI 文案覆盖 zh-CN/fr/pt-BR/tr/vi。

## 运行的检查与结果

- `GOPROXY=off go test -race -json ./server ./revlab/hostd ./revlab/store -run 'TestRuntime|TestRevlabRuntime|Test.*DynamicTrace|TestRevlabAnalysisRun|Test.*CallGraph|Test.*Delete|TestMigrations' -count=1`：125 个测试/子测试通过，15 个环境相关测试跳过，三包通过。日志 `/tmp/artex-p0-go-final.jsonl`。
  新增 PostgreSQL 原子测试因 ARTEX_REVLAB_TEST_PG_DSN 未设置跳过；没有为测试启动数据库。其余跳过为该筛选匹配到的既有环境测试。
- `go test -race ./server -run '^TestRuntimeObservationsScopedAndNoReplay$' -count=10`（GOPROXY=off）：10 次通过。
  本轮确实发现并修复 GET 读取旧 collecting 与 worker 完成移除之间的竞态；日志 `/tmp/artex-p0-race-regression.log`。
- 最后给共享采集服务加入自身三分钟预算后，`go test -race ./server -run 'TestRevlabRuntimeSnapshotBranches|TestRevlabRuntimeHistoryMainRoutes' -count=1`（GOPROXY=off）再次通过，日志 `/tmp/artex-p0-snapshot-final.log`。
- Node：analysis-runs、runtime-snapshots、runtime-components、workbench、delete-utils 五个测试文件共 43 项通过，日志 `/tmp/artex-p0-node-final.log`。
  新组件测试实际执行 TSX 回调/effect，覆盖重复点击、210 秒超时后先刷新、卸载旧响应、完整 props、写入期间轮询/控制协调。
- `npm run test:i18n`：字典检查与 11 项测试通过，日志 `/tmp/artex-p0-i18n.log`。
- `./node_modules/.bin/tsc --noEmit --incremental false`：通过，日志 `/tmp/artex-p0-typescript.log`。
- 涉及的 11 个 Web/locale 文件 Biome check：通过，日志 `/tmp/artex-p0-biome-final.log`。
  初次 Biome 自身栈溢出；在 web 目录使用 RUST_MIN_STACK=67108864 后检查通过，未关闭 lint 规则。
- `python3 -B revlab/fixtures/android-runtime-lab/build_manifest_test.py`：3 项通过；Python AST、`bash -n` 和 `git diff --check` 通过。
- `scripts/build-revlab-runtime-fixture.sh --check`：按预期阻止构建，缺少所选 SDK 下的 NDK 25.1.8937393、CMake 3.22.1，当前 JDK 也不符合 17。日志 `/tmp/artex-p0-fixture-check.log`。

## 未完成的验收与 P1 接口影响

- APK/debug instrumentation 的真实构建及可重复构建记录：not_run，本机预检缺依赖；未尝试下载依赖或构建。
- 真机/模拟器 baseline/authenticated、Java/JNI 和 UI 行为：not_run，本轮禁止启动设备；源码/模拟测试不作为设备验收。
- PostgreSQL 实际事务集成测试：not_run；内存并发与原子失败测试已通过，SQL 实现复用现有 graph 事务核心。
- 新快照能证明进程实例和 base APK 摘要；完整签名、版本、split 安装身份须 P1 能力协议/后续安装集合实现。
- 旧 trace 只给聚合/有限样本，observation 记录 invocation_order/process_instance/installation_identity 的显式缺口；归档 sample ID 不是设备 invocation ID。
- P1 可复用 scope、captureRuntimeSnapshot、逐次观测与原子投影 helper；须增加 capability、预览审批、执行身份/journal、stop/reconcile/cleanup 路由及精确调用事件协议。
  清理 handler 必须将请求绑定与资源的归档 scope 比较，不能把 Cleanup 枚举当成任意设备操作许可。
  P0 未知观测保留且阻止删除；P1 对账接口负责后续人工收尾，当前无“自动重跑”或伪恢复入口。
- P0 不实现 return_override、任意脚本执行、任意 APK 持久补丁，也不生成 verified。

## 本轮文件清单

- `server/revlab_routes.go`
- `server/revlab_runtime_scope.go`
- `server/revlab_runtime_scope_test.go`
- `server/revlab_runtime_snapshots.go`
- `server/revlab_runtime_snapshots_test.go`
- `server/revlab_handoff_integration_test.go`
- `server/revlab_automation.go`
- `server/revlab_runtime_observations.go`
- `server/revlab_runtime_observations_test.go`
- `server/revlab_delete.go`
- `revlab/hostd/runtime_snapshot.go`
- `revlab/hostd/runtime_snapshot_test.go`
- `revlab/store/store.go`
- `revlab/store/delete.go`
- `revlab/store/runtime_observations.go`
- `revlab/store/runtime_observations_test.go`
- `web/src/components/revlab/analysis-run-panel.tsx`
- `web/src/components/revlab/runtime-snapshot-section.tsx`
- `web/src/components/revlab/runtime-snapshot-panel.tsx`
- `web/src/components/revlab/runtime-snapshots.ts`
- `web/src/components/revlab/runtime-snapshots.test.mjs`
- `web/src/components/revlab/runtime-components.test.mjs`
- `web/src/i18n/locales/zh-CN.json`
- `web/src/i18n/locales/fr.json`
- `web/src/i18n/locales/pt-BR.json`
- `web/src/i18n/locales/tr.json`
- `web/src/i18n/locales/vi.json`
- `scripts/build-revlab-runtime-fixture.sh`
- `docs/revlab-runtime-p0-implementation.md`
- `revlab/fixtures/android-runtime-lab/.gitignore`
- `revlab/fixtures/android-runtime-lab/LICENSE-gradle.txt`
- `revlab/fixtures/android-runtime-lab/README.md`
- `revlab/fixtures/android-runtime-lab/app/build.gradle`
- `revlab/fixtures/android-runtime-lab/app/gradle.lockfile`
- `revlab/fixtures/android-runtime-lab/app/src/androidTest/java/io/artex/revlab/fixture/FixtureInstrumentation.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/AndroidManifest.xml`
- `revlab/fixtures/android-runtime-lab/app/src/main/cpp/CMakeLists.txt`
- `revlab/fixtures/android-runtime-lab/app/src/main/cpp/fixturelogic.c`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/DiagnosticsActivity.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/EntitlementActivity.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureActivity.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureBranch.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureEntitlement.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureNative.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureScore.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/FixtureState.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/MainActivity.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/java/io/artex/revlab/fixture/ScoreActivity.java`
- `revlab/fixtures/android-runtime-lab/app/src/main/res/values/ids.xml`
- `revlab/fixtures/android-runtime-lab/build.gradle`
- `revlab/fixtures/android-runtime-lab/build_manifest.py`
- `revlab/fixtures/android-runtime-lab/build_manifest_test.py`
- `revlab/fixtures/android-runtime-lab/fixture-manifest.json`
- `revlab/fixtures/android-runtime-lab/gradle/wrapper/gradle-wrapper.jar`
- `revlab/fixtures/android-runtime-lab/gradle/wrapper/gradle-wrapper.properties`
- `revlab/fixtures/android-runtime-lab/gradle.properties`
- `revlab/fixtures/android-runtime-lab/gradlew`
- `revlab/fixtures/android-runtime-lab/settings.gradle`
