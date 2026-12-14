# RevLab P4a：自有 split APK 安装集合

2026-12-14。仅改源码、测试和文档，未更新安装版、镜像或生产容器。P3 的单包记录及协议继续有效。

## 身份与能力

- 模板和构建 profile：android-runtime-lab-split-en-fr-v1。固定 io.artex.revlab.fixture、versionCode 1、单个 debug 签名者、原生 base（arm64-v8a、x86_64）及两个纯资源 split（config.en、config.fr），顺序固定。AAPT2 从同一 Gradle 构建拆出真实语言资源，三个 APK 分别 zipalign、签名、验签。仅支持该配置，不是任意 APKS/XAPK 安装器。
- 以原始 base.apk 作为 APK Target，server 和 hostd 用 ARTEX_REVLAB_RUNTIME_FIXTURE_MANIFESTS 注册同一 split-manifest.json。split 清单不注册动态实验目标或脚本。不能将其降级到单 APK profile。操作员仅选择注册构建，不提交文件路径或命令。
- InstallationSet = package、version_code、certificate_sha256、base、splits、installation_set_sha256。每个成员绑定包、版本、签名、SHA、字节数、ABI、split 名与配置。摘要是去掉 installation_set_sha256 后按 runtimeexp.InstallationSet 结构字段顺序序列化的 JSON SHA-256，不含路径、设备或 ZIP 包装。资源 APK 的 abis 是空数组。校验顺序和配置，不重排输入补救错误。
- GET /v1/capabilities → package_versions_v1 保留 protocol=1、profile 与 single_apk。启用 split 需要 available、split=true、split_profile、split_package、split_order=[base,config.en,config.fr]、split_set_sha256 中的注册摘要。split_app_data_restore=false。没有 aapt2 或没有注册完整集合时不声明 split 可用。主机能力不能替代设备实际 ABI、空间和当前安装预检。

## P4b 接口影响

- 复用 P3 路由、scope、绑定互斥、幂等键、CAS、操作员逐动作审批和事件。project-exports 指定上述 template_id；响应包含 original_installation_set。创建候选的 build_profile_id 与模板匹配，expected_original_installation_sha 使用原始集合摘要。单包仍使用 APK SHA。
- target_sample_sha 与 candidate_apk_sha 是两个 base 的文件 SHA。split 记录另有 original_installation_set、candidate_installation_set、current_installation_set。current_installation_sha 与 expected_installation_sha 对 split **只取集合摘要**。备份清单 files 按 base、en、fr 排列。安装须使用完整备份和原始集合摘要；verify、rollback 使用候选集合摘要和同一 backup_id。不要从 ZIP、仅 base、adb Success 或旧快照推断安装成功。
- hostd 从 pm path 严格核对目录和顺序，逐项 pull、apksigner、aapt、设备端 sha256sum，再查路径。备份不可覆盖并回读；替换前重验备份、候选和当前集合；一次 install-multiple -r 后重新拉取。verify 独立执行同一读取链。rollback 重新安装备份并逐项验收，**不恢复应用数据**。安装验证只证明文件身份，不是业务、人工审核或实验 verdict。
- split 备份失败、安装预检失败、结果未知、验证失败及回滚失败保留绑定和操作事件；不自动重试、降级、卸载或回滚。已确认候选身份时可另行批准回滚；未知状态须人工核实。成功备份释放临时占用，安装重新取锁并持有到确认回滚。P4b 应通过现有服务读取操作记录，不能自行签发审批。

## 隔离验证

TestPackageSplitAVD：JDK 17、离线 Gradle 8.4、SDK / build-tools 34.0.0、只读 pixel_6_api35 / emulator-5586、禁用快照。原始与候选使用不同源码摘要。通过 hostd HTTP 处理器执行下表四个操作，工具与 adb 为真实进程。测试只在初始无该夹具的自启 AVD 中播种，结束卸载自有测试包并复查不存在，随后关闭 AVD。另有 TestPackageMuxLifecycle/split 通过 httptest 模拟 hostd 验证 server 主路由，二者不是一次浏览器到设备端到端测试。

| SHA-256 | backed_up = rolled_back | installed_unverified = verified |
| --- | --- | --- |
| installation_set_sha256 | 1bb0fe9393b3e566924174764918a950338981c3394e935f2198e8b0bd258c0f | b0ba0bfa4383b71c8336f7114ebbb15b3200981054e6204608b4bd1949e37082 |
| base | c59443902416707b43833e3ad94aebebee8d97f9f82f4162a262a55cd558f3c3 | a39fba52f07fa4f7e04a7ad684b2d5225358a84b8a0fe0e07542c4d301031fb4 |
| config.en | 9a80f793179320794bf41aeb02afeccae1a0f07870ad66709e192d2c18fbfaeb | ea7b281fbb9b982207d9c16599defaec032b69a9589d951f7fca3126476796bb |
| config.fr | 58c427d433d7066d08657c85191b6b529d03942333d44539456262aad1e82a61 | fd98753b55412cf94dbf0a543c1767a4a688ad7d3a2a9cf9e9c41001a4282f6d |

共同证书 SHA-256：6d1e37f75fac0b74a6cfe089c991271f7de8afd099ba8e398d033465bf673f45。候选树：ef896c2e398ab63f604773d8b1451fba315058704fb781e623edaec61492ec70。APK 字节可能因构建时间而变，比较同轮证据。PostgreSQL 无 ARTEX_TEST_POSTGRES_DSN：not_run。物理设备不可用：not_run。

沿用 P3 文档的本机 JDK、SDK、ANDROID_USER_HOME 环境，确认 5586 端口空闲。在仓库根目录执行：

    ARTEX_P4_SPLIT_BUILD=1 ARTEX_P4_ISOLATED_AVD=1 go test -race ./revlab/hostd -run '^TestPackageSplitAVD$' -count=1 -v

仅生成注册夹具时去掉 ARTEX_P4_ISOLATED_AVD，另设 ARTEX_P4_FIXTURE_OUT 为不存在的绝对目录；目录内是原始三包与 split-manifest.json。默认测试工件均在临时目录，测试结束不保留 APK。

## 文件清单

- revlab/runtimeexp/：installation_set.go、installation_set_test.go、fixture.go、artifact.go
- revlab/fixtures/：reconstruction.go
- revlab/hostd/：package_build.go、package_sign.go、package_versions.go、package_sets.go、package_sets_test.go、package_emulator_test.go
- server/：revlab_reconstruction_exports.go、revlab_package_versions.go、revlab_package_api_test.go、revlab_package_versions_test.go
- web/src/components/revlab/：package-version-panel.tsx、package-versions.ts、package-versions.test.mjs
- web/src/i18n/locales/：zh-CN.json、fr.json、pt-BR.json、tr.json、vi.json
- docs/revlab-runtime-p4a-implementation.md
