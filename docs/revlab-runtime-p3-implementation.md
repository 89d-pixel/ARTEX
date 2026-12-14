# RevLab P3 自有工程与安装事务

2026-12-14，源代码与隔离验证记录。未更新安装版、服务镜像或生产容器，未提交 Git。

## 接口和边界

- POST /api/revlab/targets/{id}/code/recovery/project-exports：project_id、version_ids、template_id=android-runtime-lab-v1、idempotency_key。GET 同路径 /{export}/download?project_id=... 下载并复验 SHA。首次导出 not_run。用新幂等键再次导出同一组版本时，只有同一构建树的编译与 Java 测试实际通过才会记录 compiled 及 build_id；旧导出保持不可变。
- 自有 Android 夹具模板固定变更 MainActivity 标题和 versionName，versionCode 保持 1，不执行重建文本。source_patch_version 绑定重建版本、代码和证据；evidence/ 为只读参考。缺失项记录在 TODO.txt 和 reconstruction-manifest.json。tree_sha256 对构建输入文件名到 SHA-256 的 JSON 映射计算摘要，artifact 为整个 ZIP 摘要。不是完整原始源码。
- P=/api/revlab/targets/{id}/package-versions。GET P、P/{version}、P/{version}/events、P/{version}/operations/{operation} 要求 project_id 和 run_id。POST P/candidates 提交 scope、source_version_ids、source_patch_artifact_id（export_id）、build_profile_id、expected_original_installation_sha、confirmed、idempotency_key。所有写操作要求新的幂等键，重放相同请求返回原始结果，最新状态使用 GET 查询。
- POST P/{version}/approve 对指定 action、scope、expected_revision、confirmed 签发操作员绑定、五分钟有效的单次 approval_id。POST P/{version}/{build|backup|install|verify|rollback} 使用审批后的 expected_revision 和 approval_id，安装、验证与回滚另需 backup_id 和 expected_installation_sha。异步受理后按 operation_id 读事件。设备占用从安装开始贯穿验证与回滚；未知结果、回滚失败不释放，不自动重试，需人工核实。服务中断导致的未收尾操作没有自动恢复机制。
- hostd：GET /v1/capabilities 中 package_versions_v1，POST /v1/devices/{id}/package-versions，仅注册夹具与受限参数。配置 ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS 指向编译产物清单，服务端与 hostd 均须注册。hostd 需要本地 JDK 17、离线 Gradle 8.4、Android SDK 34、build-tools 34.0.0、NDK 25.1.8937393、CMake 3.22.1、同签名的本地 debug 配置。无任意 shell 或客户端路径，备份及候选在 hostd 的任务工件目录，备份不含应用数据。仅安装身份验证，不代表业务行为等价、人工复核或实验通过。
- P4 复用 resolved scope、binding key、事件及 CAS。APK 版本和临时实验分开查询；package_version 时间线按项目与运行过滤。split=false，不接受多 APK；其他平台需单独 capability、安装集合模型、身份与恢复验收。工具入口不得自行签发审批或把安装验证提升为实验 verdict。

## 真实隔离验证

TestPackageIsolatedBuild 在临时目录中编译固定自有夹具、执行 BuildTest、zipalign 及签后校验。测试输入是 isolated-build 的 SHA，不是用户项目。TestPackageMuxLifecycle 使用 httptest hostd 模拟验证主路由，两种证据分开。

只读 pixel_6_api35 / emulator-5586，禁止保存快照，测试结束关闭。使用已有注册原包作为初始安装，依次执行 backup、install、verify、rollback。各阶段重新拉取并核对设备 SHA。签名不匹配的早期尝试停止于安装前。通过的一次记录：

| 对象 | SHA-256 |
| --- | --- |
| 构建输入树 | 7c185237b53beb127472501224519e62004774b0574ab2540bfcda16f80abc05 |
| 原包及备份 | eb14d639a78020d8b438068e35e8ffe55b25e82109d6f0e632bd1b963251893f |
| 候选、安装后与独立验证 | e85f166a08368e611970c59a90944edf7e0b41cf1ef3f30459c81f2466e5c948 |
| 回滚后 | eb14d639a78020d8b438068e35e8ffe55b25e82109d6f0e632bd1b963251893f |
| 签名证书 | 6d1e37f75fac0b74a6cfe089c991271f7de8afd099ba8e398d033465bf673f45 |

复跑需在仓库根目录使用本地 JDK 17 设置 JAVA_HOME 和 PATH；ANDROID_HOME 与 ANDROID_SDK_ROOT 指向 dist/revlab-runtime-android-sdk 的绝对路径，ANDROID_USER_HOME 指向该 SDK 下的 .android。在指定 AVD 存在且端口空闲的本机执行：

    ARTEX_P3_OFFLINE_BUILD=1 ARTEX_P3_ISOLATED_AVD=1 go test -race ./revlab/hostd -run '^TestPackageIsolatedBuild$' -count=1 -v

测试目录临时保留到测试结束，APK 字节可能因构建时间不同而变化。无 PostgreSQL DSN，数据库实测 not_run。没有可确认的隔离物理设备，真机 not_run。未把浏览器、主路由 mock 与模拟器测试合称为端到端真机验收。

## 文件清单

- server/revlab_package_versions.go、revlab_reconstruction_exports.go、revlab_routes.go、revlab_delete.go、revlab_package_api_test.go、revlab_package_versions_test.go
- revlab/fixtures/reconstruction.go、revlab/runtimeexp/artifact.go、revlab/store/runtime_experiments.go
- revlab/hostd/package_build.go、package_sign.go、package_versions.go、package_versions_test.go、package_emulator_test.go、devices.go、capability_matrix.go
- web/src/components/revlab/package-version-panel.tsx、package-versions.ts、package-versions.test.mjs、runtime-experiment-dock.tsx
- web/src/i18n/locales/{zh-CN,fr,pt-BR,tr,vi}.json
- docs/revlab-runtime-p3-implementation.md
