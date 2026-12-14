# ARTEX RevLab 3.3.0 正式发布

原应用已更新至 `/Applications/ARTEX RevLab.app`，`artex:local` 已指向同源 Linux ARM64 服务镜像。应用标识、PostgreSQL 数据、任务目录和原命名卷保留。当前 App 与 ARTEX 服务均已停止，重新打开原 App 即可使用本版。

## 本版交付

- P0–P2 运行时快照、逐次观测、实验预览/审批/执行、证据、自动测试、人工复核、恢复、研究及 Code Recovery 闭环。
- P3 自有源码重建工程、候选包构建、签名、安装身份验证和回滚；不包含通用二进制破解补丁。
- P4a 固定自有 split APK 安装集合，按完整集合摘要备份、安装、验证和回滚。
- P4b iOS/Native/Unicorn/Unidbg/流量能力矩阵、固定自检和证据边界；Native 本机 Frida attach、真实命中、进程重启与恢复后再次跟踪。
- 五语言界面、五层调用图、完整工作台、键盘可访问性和正常启停管理。

## 实际验证

- 完整 `server` 包测试、RevLab Go 定向 race、74 项前端测试、11 项 i18n、TypeScript、Biome、Web 正式构建通过。
- 独立 PostgreSQL 16 事务、观测原子性和真实任务流量归属测试通过。
- Android 真实夹具：基线 `0→10→20→30`，注册脚本实验 `0→25→50→75`，新进程恢复 `0→10→20→30`；`TestRuntimeFixtureLiveAcceptance` 通过，PID 21493 → 22188，夹具清理完成。
- macOS Native Frida：PID 52830 → 52861，可执行文件 SHA 不变，前后各 3 次真实 `fixture_score` 命中。
- Linux ARM64 隔离容器自检、Chrome → ARTEX → hostd → 隔离 AVD 通过；Android FixtureSuiteRunner 4/4。
- 认证 Chrome：`REVLAB API, INTERACTIVE LOGIN, V01-V12 AND SIGN-OUT PASSED`，包含 28 组合主题/视口/子视图矩阵和 FlowPicker Escape 焦点恢复。
- 3.2.0 回退镜像与备份 App 均启动成功，非空任务保留；正常退出后 App、hostd 和全部隔离容器停止。
- 正式命名卷通过隔离自检，5 项加密配置使用应用原子轮换保留；轮换按设计使旧会话失效。

## 明确未验收/边界

- iOS 没有可确认设备，动态身份与恢复为 `not_run`；Windows CDB 实机为 `not_run`；Unidbg 通用目标执行仍为 `unsupported`。
- 物理 Android 设备为 `not_run`；实际通过的是 MuMu/AVD 模拟器，不冒充物理设备。
- `go test ./...` 会误包含 `dist/` 历史源码副本，`sandbox/exec_deadline_test.go` 另有与本次无关的既有编译签名错误；完整 `server` 包单独通过。
- 权限迁移全套中的 `new-entry` 用例有独立缓存失效失败，未把该结果隐藏或计入通过项。绑定挂载下的文件身份变化只降级为不写缓存，不跳过隔离自检。
- 本机为 ad-hoc 签名，未进行 Apple 公证。ZIP 不包含数据库或 Docker 服务镜像，迁移到其他电脑需另备服务环境。

## 安装包与追溯

- ZIP：`dist/revlab-3.3.0/ARTEX-RevLab-3.3.0-macos-arm64.zip`
- ZIP SHA-256：`41129ce45008d29d4d0a720cae9b8ecddeaab3fef9186e06c1f97075da60b180`
- 服务端 SHA-256：`d400dcfd0440c6a0c6e509e8b23e6406f92e7568c0f2b52d340dc9703f8565c1`
- App SHA-256：`70a150781e35a8c58e64c9085d2911800121f7826df277b7ba6ba9b8a725781a`
- hostd SHA-256：`a9142198c7f47d2fb748896978f84d920f1f85a77cdf8c724eaedd7c912e31f0`
- 服务镜像：`artex:3.3.0-arm64`，ID `sha256:fc1139d21a93f844c386cfbc70f2144c05f06250fdfec3ea55364fb88415c7b6`
- 回退资源：`dist/revlab-3.3.0/before-app.zip` 与 `artex:rollback-before-3.3.0`

完整记录见 `dist/revlab-3.3.0/manifest.json`、`source-manifest.json`、`artifacts.json` 及构建、启动、浏览器、退出和回退证据。源码包含本地未提交改动，未推送 Git 或公开发布到网络。
