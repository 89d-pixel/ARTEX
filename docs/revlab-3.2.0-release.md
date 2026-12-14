# ARTEX RevLab 3.2.0 正式发布

原应用已更新至 `/Applications/ARTEX RevLab.app`，原服务镜像已替换为 `artex:3.2.0`。应用标识、项目、样本、数据库和数据卷保留。当前 App 与 ARTEX 服务均已停止，重新打开原 App 即可使用本版。

## 本版交付

- 登录前后运行时快照主路由与采集面板，包含项目、运行、任务和设备作用域隔离。
- 逐次动态观测，避免把样本累计命中误归属到本次实验。
- 共享 Frida 执行核心，MCP/REST 一致；预览、审批、执行、互斥、停止、对账和恢复。
- 自有夹具的固定返回值实验与注册脚本，执行身份、脚本摘要、输出和不可变历史。
- 新鲜截图、过滤 logcat、证据附件和三段自动测试。
- 自动与人工复核分离、恢复复测、Code Recovery 实验引用、父版本和历史恢复。
- 时间线隔离、报告证据摘要、五语言文案。

持久 APK 版本（P3）和其他平台适配（P4）未纳入本版。代码交付物仍称为重建代码/重建工程，不称为完整原始源码。

## 实际验证

- Go 定向竞态测试通过；55 项前端测试、11 项国际化测试通过。
- 46 个任务 Web 文件 Biome 零错误；TypeScript 和 Web 生产构建通过。
- 隔离 PostgreSQL 16 事务测试通过。
- 真实浏览器 API、登录/退出及 28/28 主题、视口和子视图矩阵通过。
- 两台模拟器普通 instrumentation 均为 4/4 通过；第二台模拟器截图、过滤日志和基线接口通过。
- 真实 hostd/Frida 实验：基线 `0→10→20→30`，实验 `0→25→50→75`，新进程恢复 `0→10→20→30`。执行 ID `execution-live-001`，三次命中均记录原值 `10` 和实验值 `25`。
- 候选 App 启动就绪；非空任务退出后 App、hostd 和全部 ARTEX 容器停止，任务记录保留。
- 隔离回退演练通过：旧服务镜像和 3.0.2 备份 App 均能启动，任务记录保留。

真实实验终态为 `timed_out`，表示有界执行窗口结束，不是正常退出或自动验证成功。执行日志中的 Java bridge setter 警告保留。物理 Android 设备验收未执行。

## 安装包与追溯

- ZIP：`dist/revlab-3.2.0/ARTEX-RevLab-3.2.0-macos-arm64.zip`
- 构建标识：`37ac9628-3.2.0-080b6a370af7`
- 镜像 ID：`sha256:cd51b5c2de3989a58255fc997ca9c998ca4fec868aec4e4ae5da14d6a6082567`
- 源码指纹：`080b6a370af7a83887c06110acc812687862eb6fe279f64b2d424f6d9a0a18cd`
- App SHA-256：`3d5ec9bece41c34b185517d407a488095018ad618e3ea308028625cebbdd9233`
- hostd SHA-256：`4632d8d1c05b07194e1cf7eeebb3f50f65dec9889a1d5a984baf4fb27dad09d3`
- 后端 SHA-256：`f7d2f4e2a0ff6428d93ffc073ffcf9d24c2b7357a39b5cfc7e7a7563c9ce841d`
- ZIP SHA-256：`ae41493b13139a4ad694dac469911d048042a6da9aa462af5cb94617b9aa3cd4`

完整记录见 `dist/revlab-3.2.0/manifest.json`、`source-manifest.json`、`artifacts.json` 和构建、启动、退出及回退日志。真实实验证据另见 `dist/revlab-runtime-validation/experiment-live-001/`。

本机使用 ad-hoc 签名，未进行 Apple 公证。ZIP 包含 App 和内嵌 hostd，不包含数据库或 Docker 服务镜像；迁移到其他电脑需要另行准备服务环境。源码包含本地未提交改动，未推送 Git 或公开发布到网络。

回退资源：`dist/revlab-3.2.0/before-app.zip` 和 `artex:rollback-before-3.2.0`。回退需先退出 App，再恢复旧 App 和服务镜像，保留原数据卷。
