# Studio 产品验收用例（中文预览版）

> 依据：[固定需求矩阵](REQUIREMENTS.md)。下方是本地预览的实际覆盖范围；S01–S06 为完整版本验收条件，不能用局部测试代替。

## 2026-12-12 · Studio 本机预览 1

环境：dev/revlab 工作树，macOS，Node 26.5.0、Go 1.26.11。执行：集成自测，独立 Chrome 临时配置、模拟数据，未接入现有设备或生产数据库。

|检查|结果|范围和复现方式|
|---|---|---|
|需求与导航|通过|web 目录 npm run test:baseline；R01–R24、24 个原有入口和新增 Studio 路由，不代表 24 个业务流程通过|
|研究工作台|通过|web 目录 npm run test:studio；覆盖本地保存、跨账号、读写异常、同名目录、快照与历史样本选择|
|登录、类型与生产构建|通过|web 目录 npm run test:auth、npx tsc --noEmit、npm run build；未发布到容器或桌面端|
|浏览器|通过|web 目录 npm run preview:studio，打开 /function/studio；1500×880 打开示例、刷新恢复、导入为新项目；390×880 检查副本与目录视图。视口无横向溢出|
|同名证据引用|通过|Chrome 临时配置，使用合成目录 root/a、root/b 各一份 REPORT.md。选择 root/b/REPORT.md 写入新笔记，刷新后记录和相对路径均正确。仅保存路径，未复制文件内容。|
|目录规模|通过|web 目录 node --import ./scripts/register-alias.mjs scripts/studio-index-bench.mjs；五组十万条合成元数据，不代表磁盘全量读取耗时|
|后端|通过（聚焦）|go test -race -count=1 ./revlab/store ./server -run 'TestRevlab\|TestListTargets\|TestProjectTask'；存储降级保护、反查、删除冲突、准备失败不启动。真实 PostgreSQL 与调度器联调待验|

本机笔记在浏览器本地存储中，未加密。快照为单项目明文 JSON，不含样本绑定及原文件，引用路径与笔记内容仍需人工检查。重新打开时需重新选择本地目录。

## 2026-12-12 · 统一三端主工作台与本机真机/PostgreSQL 联调审计

环境：`dev/revlab` 工作树，macOS ARM64，Docker `artex:local` + 真实 PostgreSQL (`artex-postgres-1`) + 真实 `revlab-hostd`（本机 22 工具 + 2 设备探测）。

| 功能模块与审计项 | 实测结果 | 复现与证据 |
|---|---|---|
| PostgreSQL 独立迁移 (`0002` + `0003`) | 通过（真实 PG） | `revlab_schema_migrations` 升至版本 3；12 张 `revlab_*` 表完整创建；原有 7 个真实样本与 1 个历史任务零丢失；未修改上游 `db/migrations/` |
| 多对象业务项目与版本对比 (R02/R03/R11) | 通过（真实 PG + API + Go `-race`） | 支持先建空项目再挂载多版本样本；验证项目内对比与快速对比 `/projects/compare/diff`；删项目保留共享样本；删样本级联清理对象关联与符号映射 |
| 代码与反编译阅读器 + 符号重命名/继承 (R06/R08) | 通过（真实 PG + API + Go `-race`） | 验证 APK 归档文本/ELF `.so` 十六进制预览/调用图伪代码与交叉引用；路径穿越（`../../etc/passwd`）与符号链接均拒绝返回 400；重命名保留 `pseudocode`/`static_evidence`；旧版继承保护新版人工已复核项（`1 inherited, 1 skipped_reviewed`） |
| 服务端研究线、证据目录与综合报告 (R05/R20/R22) | 通过（真实 PG + API + 单元测试） | `PUT goal`、`POST lines/entries`、`POST import`（Studio 快照入库）与 24 KB 真实样本 Markdown 调用图报告实测通过；`FileIndex` 100k 同名文件与隐私/快照 49 项单测通过 |
| NeverD CLI 高速原生引擎集成 (R17) | 通过（本机实测 + Go `-race`） | `revlab-hostd` 自动探测 `/Users/leo/Projects/NeverD/build/bin/neverd`（22 工具含 `neverd`、`ida`、`ghidra`、`frida`、`unicorn`、`mumu`、`avd`、`adb`、`scrcpy`）；MCP 暴露 11 个工具含白名单只读 `revlab_neverd_analyze`；实测 `neverd info --json` 解析 7 MB ARM64 Mach-O |
| AI 研究闭环原生工具 (R08/R15) | 通过（Go `-race`） | 新增 `revlab_research_append` 与 `revlab_symbols_query` 并同步至 `platformToolKeys` |
| 三端构建与静态检查 | 通过 | Web `tsc` + `next build`（35/35 路由）+ `test:baseline`（2/2）+ `test:studio`（49/49）+ `test:auth`（40/40）；静态 MCP `unittest`（13/13）；桌面端 `cargo check` + macOS `.app`/`.dmg` 打包 + Windows `revlab-hostd.exe` 交叉编译 |

**审计发现并当场修复的缺陷**
1. 修复 01 号快速版本对比 `/api/revlab/projects/compare/diff` 与 03 号项目归属校验的接口契约冲突（`compare` 走跨样本对比，具体项目 ID 强制双版本均归属该项目）。
2. 修复 `server/revlab_tools.go` 新增工具与 `platformToolKeys` 同步缺失及 `actool.Errorf` 格式化问题。
3. 03 号加固了代码阅读器路径穿越/符号链接/ZIP 解压上限、符号连续重命名覆盖与业务项目原子创建。

**诚实留白的未验收项（不冒充正式验收）**
- 桌面端 `.app`/`.dmg` 与 Windows `.msi`/`.exe` 的真实 GUI 手工点测与退出进程回收验证尚未在图形界面执行；
- `REQUIREMENTS.md` 24 个原生导航入口的完整业务流人工回归与 S01–S06 场景（含双账号隔离与团队撤权、真实端到端 AI 任务跑完回写）仍标记为“待执行/待回归”。

## 2026-12-12 · 可配置工具环境、ARTEX 原生配置闭环与模拟器 Hy Customized 全功能 QA

环境：`dev/revlab` 工作树，macOS ARM64，Docker `artex:local` + 真实 PostgreSQL (`artex-postgres-1`) + 真实 `revlab-hostd` + MuMuPlayer Pro 模拟器（`我的安卓`，ADB `127.0.0.1:26624`）+ 独立无头 Chrome 浏览器实测。

| QA 验收项 | 实测结果 | 复现与证据 |
|---|---|---|
| ARTEX 原生平台配置闭环（PostgreSQL 实测） | 通过 | `revlab_schema_migrations` 升至版本 4（`0004_project_scoped_research.sql`）；`agent_skill_visibility` 写入全部 7 个 `revlab-*` Skill 共 20 条绑定；`tools` 中 5 个 RevLab 原生工具全部绑定 `["auto","planner","worker","pentest"]`；`intercept_rules` 自动落库只读放行（Priority 20 `allow`）与动态变更审批（Priority 25 `ask`）；`mcp_tools_cache` 刷新 `revlab-hostd` 至 11 个工具含 `revlab_neverd_analyze`；`skills/` 已同步进 Docker 命名卷 |
| 可配置可扩展工具环境与热重载 Doctor | 通过（真实 hostd + Web） | 移除个人目录硬编码；初始 Doctor 准确报 `neverd` 缺失（92%，缺推荐项 1）；通过 `PUT /api/revlab/hosts/{id}/tool-config` 热更新 `overrides.neverd` 并注册自定义工具 `qa-file-cli`（`/usr/bin/file --version`），`tools.json` 以 `0600` 原子持久化，Doctor 即时升至 100% 且识别 `custom` 分类与 `Manual override` 来源 |
| 模拟器 `我的安卓` 接入与实时投屏 | 通过（真模拟器 + Chrome） | `POST /api/revlab/devices/connect` 成功接入 `127.0.0.1:26624`（`23116PN5BC`，MuMu ARM64）；接管/释放控制权正常；SSE 实时投屏返回 1.35 MB 真实 PNG 帧，Chrome 投屏页实际渲染实时画面 `<img>` |
| **Hy Customized (`com.xt.launcher`)** 全工作台实战 | 通过（真样本 + Chrome） | 1) 真机拉取 12.31 MB APK 建档 `tgt-2932fdf05c2b-c6525f27`；2) 建业务项目 `HY 逆向分析`（`bproj-1797069051352-a8631194030e01e7`）并绑定 `127.0.0.1:26624`；3) 5 层静态调用图提取 **28 节点 / 45 边 / 6 功能链路 / 7 Sink** 及可达路径；4) 代码阅读器解析 36 归档文件（含 `lib/arm64-v8a/libxt_guard.so`），人工复核重命名 `JNI_OnLoad` 并同步回调用图；5) NeverD MCP 对 1.3 MB `libxt_guard.so` 93 ms 完成 `info`、27 ms 定位唯一导出 `JNI_OnLoad @ 0x9AA1C`、97 ms 反编译 10,916 字节 `JNI_OnLoad`；6) R02 项目级研究线隔离通过（跨项目查询返回 0 条）；7) 17.2 KB Markdown 综合报告导出与快速版本对比均返回 200 |
| 独立 Chrome 全页签真实鼠标点击回归 | 通过（0 错误） | 真实鼠标点击遍历 `com.xt.launcher` 全部 7 个工作区子页签（概览、代码与符号、调用图、实时投屏、研究线、AI 任务、综合报告）、顶部设备中心/宿主机/武器库/环境体检配置页及 `/function/studio/`、`/system/skills/`、`/system/intercept/`、`/system/mcp/`：**0 console error、0 page error、0 失败请求** |
| 全量自动化测试与三端打包 | 通过 | Go `-race` 8 个包全过；Web `test:i18n`（5 语言 3,468 键 11/11）、`tsc --noEmit`、`test:baseline`（2/2）、`test:studio`（49/49）、`test:auth`（40/40）、`next build`（35/35 路由）；静态 MCP `unittest`（13/13）；桌面端 `cargo fmt --check` + `cargo check` + `cargo test --lib`（5/5）+ macOS `.app`（23.47 MiB）/ `.dmg`（8.30 MiB）+ Windows `revlab-hostd.exe` 打包通过 |

**仍保留的未验收边界**
- 桌面端 `.app`/`.dmg` 及 Windows `.exe` 的图形界面交互手工点测、以及完整 AI 多轮自主任务跑通回写与 S01–S06 正式签收场景仍待人工逐项验收。

## 2026-12-12 · 真实 AI 多轮逆向任务、Docker 挂载修复、25 路由与设备去重 QA

| 实战验收项 | 结果 | 实测证据 |
|---|---|---|
| Docker Desktop 沙箱共享卷修复 ([docker-compose.desktop.yml](../../docker-compose.desktop.yml)) | 通过 | `artex` 与 `artex-runner` 共享 Linux VM ext4 命名卷 `tasks`（`/app/data/tasks`），通过冷启动 + 热重启权限隔离自检（`LOGIN HTTP 200` / `WARM RESTART LOGIN HTTP 200`），沙箱 `artex-worker-4` 与 `artex-mcp-revlab-static` 正常读取 `revlab/com.xt.launcher-2932fdf05c2b.apk` |
| 真实 AI 多轮逆向任务（Task #4 · `com.xt.launcher`） | 通过 | `kimi-k3.1-pro` Planner + 双 Worker 全自动运行：`revlab_static_apk_triage` 与沙箱 `Bash` 均成功执行；AI 自动定位 `Lcom/xt/launcher/account/NativeGuard` 7 个 JNI 桥接候选与 `libxt_guard.so` 中 `RegisterNatives` 包装器，实时回写调用图至 **43 节点 / 48 边**、写入 **15 条研究证据** |
| 调用图「仅看动态命中」筛选修复 ([call-graph.tsx](../../web/src/components/revlab/call-graph.tsx)) | 通过 | Chrome 实测开启「仅看动态命中」时不再误报“该样本还没有调用图”，显示筛选空态与一键「清除筛选」按钮，点击后即时恢复 43 节点图谱 |
| MuMu 幽灵 `emulator-5554` 去重、停机清理与断开 API | 通过 | 3 路 Agent（GPT-6.3 Astra / Gemini 4 Neon / Claude Opus 5.5）跨端修复；新版 `revlab-hostd` 在本机真 ADB 实测彻底消除重复 `emulator-5554` 幽灵 AVD（仅留 2 台真实 MuMu、7/7 模拟器可控）；Chrome 设备中心 0 错误，显示「断开」按钮且不再误报“缺少 adb” |
| 全部 25 个页面（24 原生入口 + RevLab + Studio）Chrome 回归 | 通过 | 独立无头 Chrome 逐页实测 **25/25 通过，0 console/page error，0 失败 HTTP 请求**；S04 快照导入（201）、越权 401、路径穿越 400、R08 符号继承、CA 证书导出均通过 |

**仍保留的未验收边界**
- 桌面端 `.app`/`.dmg`（用户本机 `/Applications/ARTEX RevLab.app` 需替换为最新打包产物以启用新版 `revlab-hostd`）及 Windows 壳的图形界面手工点测、以及 S01–S06 含双账号隔离与团队撤权的正式签收记录仍待人工逐项确认。

## 2026-12-12 · 全自动化工作流、动静态交叉闭环与 Wave 4 缺陷清零实测

环境：`dev/revlab` 工作树，macOS ARM64，Docker `artex:local` + 真实 PostgreSQL (`artex-postgres-1`) + 已安装的 `/Applications/ARTEX RevLab.app`（内置最新 `revlab-hostd` `0.0.0.0:9100`，23 工具含 NeverD & Frida `17.9.11`）+ MuMuPlayer Pro（`我的安卓 127.0.0.1:26624`）+ 独立无头 Chrome 真鼠标点击实测。

| 实战验收项 | 结果 | 实测证据 |
|---|---|---|
| 一键全自动 Frida 17 动态追踪与交叉链路回写 | 通过（真机实测） | `POST /api/revlab/targets/tgt-2932fdf05c2b-c6525f27/dynamic-trace` 自动拉起 `frida-server`、attach `com.xt.launcher`、挂钩 14 点、捕获 8 次命中（`__system_property_get` ×5、`getauxval` ×3），并幂等自动回写 `flow-dynamic-verified`（`动静态交叉验证实测链路`，关联 2 个动态命中节点 + 2 个静态调用方 `0x111620`/`0x111c54`） |
| 5 阶段任务流 `WorkflowPipeline` 与调用图规范化 | 通过（Chrome 真鼠标实测） | 修复 `static_evidence` 单字符串导致的抽屉崩溃（0/56 异常）、22/56 个非规范 `layer` 归一化至 5 层泳道（0/56 异常）、及未启动 `created` 任务误判“AI 分析中”；Chrome 实测项目概览渲染 **`5/5 已完成 · 已完成静动态交叉分析 · 已交叉验证`**，点击 `MainActivity.<init>` 节点与开启「仅看动态命中」均 0 报错 |
| R02 业务项目级研究线隔离与删除清理 | 通过（真实 PG + API + Chrome） | `revlab_research_append` 支持 `project_id` 且单一活跃业务项目自动绑定；`DeleteBusinessProject` 原子清理该项目级研究线且保留共享样本与其他项目；`HY 逆向分析` 项目视图完整呈现 5 条研究线 / 23 条证据及「当前业务项目隔离视图」徽章；33.9 KB Markdown 综合报告导出 HTTP 200 |
| S01–S06 自动化回归（单账号隔离夹具 + 100k 基准） | 通过（局部自动验证） | S01 分支互不覆盖、S02 未认证 401 / 路径穿越 400 / 跨项目删研究线 404、S03 宿主机与设备去重一致（0 `emulator-5554`）、S04 Studio 快照无损导入、S05 五组 10 万条同名合成元数据基准（68–285 ms 构建，全唯一）、S06 同目标双业务项目严格隔离与清理均实测通过 |
| 独立 Chrome 全工作区真鼠标点击（0 错误） | 通过（0/0/0） | 依次验证业务项目筛选 → 概览 5/5 阶段流 → 调用图（点击历史字符串证据节点 + 切换仅看动态命中）→ 研究线（R02 徽章）→ 代码与符号 → 综合报告 → 设备中心（含「启动 Frida」、0 幽灵设备）→ 环境体检（NeverD 就绪）：`pageErrors: 0`、`consoleErrors: 0`、`httpErrors: 0` |
| 全量自动化测试与三端产物校验 | 通过 | Go `-race` 全部 7 个包通过；Web `tsc` + `test:baseline`(2/2) + `test:studio`(49/49) + `test:auth`(40/40) + `test:i18n`(11/11, 5 语言 3,914 键 / 3,797 字面量全对齐)；静态 MCP `unittest`(13/13)；桌面端 Rust `cargo fmt --check` + `cargo check` + `cargo test --lib`(5/5)；三端交叉编译（Windows amd64 / macOS arm64 / Linux amd64）与打包产物（`.app` 23.66 MiB / `.dmg` 8.35 MiB / `revlab-hostd.exe` 7.7 MiB）全部就绪 |
| 桌面端关窗驻留托盘、Frida 17 Java+Native 桥接与双语实测 | 通过（真机实测） | 1) [lib.rs](../../revlab/desktop/src-tauri/src/lib.rs) 关闭主窗口改为 `prevent_close()+hide()` 驻留托盘并支持 macOS Dock `Reopen` 唤出，托盘退出 / `Cmd+Q` 同步回收 `revlab-hostd`；2) [frida_auto.go](../../revlab/hostd/frida_auto.go) 在 Frida `17.9.11` 下自动通过 `frida-pm` + `frida-compile -B iife -S -c` 缓存 `frida-java-bridge.bundle.js`，实机 `com.xt.launcher` 同时捕获 Java（`MainActivity.onResume` ×1、`Activity.onPause` ×1，`java_bridge_ready: true`, `java_hooked_count: 3`）与 Native（`__system_property_get` ×5）双层命中；3) 4 个新增面板完成 300 键 5 语言 i18n，无头 Chrome 实测 `zh-CN` 与 `en` 均 0 报错；4) 清理根目录旧二进制并在 `.gitignore` 忽略 `/revlab-hostd` |

**诚实留白的正式签收项（需人工确认）**
- Windows 桌面端 `.exe` / `.msi` 与 macOS `/Applications/ARTEX RevLab.app` 图形窗口托盘退出的真机人工 GUI 点测；
- S06 中涉及双真实账号登录切换与团队空间撤权的正式人工签收记录（当前 S01–S06 表格状态保留“待执行”，等待人工逐条签收后关闭发布阻断）。

## 已有证据与判定边界

- 需求矩阵已列出研究线、引用、恢复、目录索引、隐私等相关要求，但对应条目均为“待验收”；`/function/revlab` 原生入口为“待回归”。
- 预览通过项仅针对上表列出的环境与流程。完整业务回归仍需逐项记录。
- “快照”按 R05 检查点及 R24 备份、迁移预览与恢复核验，不预设需求之外的自动快照能力。
- 执行时使用隔离数据和自有材料；目录接管使用静态副本，不执行其中脚本。每条记录必须包含实际结果、版本、环境、证据链接、执行人及时间。

## 待执行场景

| ID | 范围与需求 | 操作场景 | 预期结果 | 状态 |
|---|---|---|---|---|
| S01 | Studio 研究线：R05、R15；原生导航 `revlab` | 打开 `/function/revlab`，导入自有材料并创建研究线、独立会话和两个分支；分别修改后合并，再从任务反查历史。 | 分支互不覆盖，冲突必须确认；历史任务可定位，重开项目后事实与缺口可恢复。 | 待执行 |
| S02 | 引用：R04、R09、R14、R19、R22 | 关联获准资产、证据、发现和报告，从结论及图谱跳转原始依据；变更材料，并尝试引用未发布或已撤权内容。 | 引用双向可追溯且不扩大授权；材料变化触发复核；未发布或撤权内容不可跨域引用。 | 待执行 |
| S03 | 恢复：R06、R13、R15、R16 | 保留项目、版本、视角和待办后关闭桌面端；断线并乱序重放增量事件，再重启服务续跑。 | 对应用户的工作现场完整恢复；事件不重不漏；不重复调度或计费，失败不虚报达成。 | 待执行 |
| S04 | 快照：R05、R13、R24 | 建立检查点并修改已有节点，执行备份及迁移预览后恢复；检查时间轴、分支和历史记录。 | 修改两秒内可见；恢复不覆盖其他分支、不清历史，回放不重不漏；备份及迁移均先预览。 | 待执行 |
| S05 | 目录索引：R20、R21 | 只读接管含十万文件及同名报告的旧项目，中断后续建索引；仅修改部分文件，执行交接和清理预览。 | 原始目录不修改、脚本不执行；断点可续、同名报告不混淆；只重算变化项，被引用文件保留。 | 待执行 |
| S06 | 隐私：R02、R15、R19、R22、R23 | 双账号隔离个人与团队空间，跨项目引用同一获准资产；断开订阅、收回权限并执行脱敏导出。 | 笔记、权限和结果互不污染；撤权后不可见；未发布数据不上送，导出及综合报告不泄露私有内容。 | 待执行 |

## 正式发布阻断

- **当前阻断：**S01–S06 均未执行，相关需求仍为“待验收/待回归”，且缺少带版本、环境和证据的逐条通过记录，不得标记 Studio 验收通过或据此正式发布。
- 任一场景出现分支覆盖、引用断链或越权、恢复丢态、事件重复或丢失、重复调度或计费、历史被清除、原目录被修改、脚本被执行、索引串台或隐私泄露，均阻断发布。
- 发布前须在本页或关联记录中逐项填写“实际结果、通过/失败/阻塞、版本、环境、证据、执行人/时间”；静态检查、登记信息或本预览页本身均不能替代实测。
