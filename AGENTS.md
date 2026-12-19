# Project execution rules

## JellySU: current PC handoff

- Working branch: `pin-and-update-url`, pushed only to `origin` (`ayyko-wewe/MapleSU`); never touch, merge or push `main`. Local builds on the PC (Gradle/APK/UI/native) are explicitly allowed by the owner (2026-12-19). The earlier "Actions only / no local builds" restriction applies only to Android on-device work, not to the PC. GitHub Actions runs remain opt-in by explicit request, and on-device install/exploit/flash/reboot still requires separate authorization.
- Read `../AGENTS.md` when present in the transfer workspace for the full continuation checklist and verified results. Preserve the technical rules below.
- Display rebrand, raster banners and privacy controls are committed (`7744aa3`, `041c0ec`, `629d67c`); Shark-en integration is `a8fd520`.
- Shark-en port: the catalog exposes all 30 plant profiles from the pinned source. OnePlus 13 global `plant-66118-c4127a25dcf3` and CN `plant-66118-b1422e39c313` cover the OPPO Find X8 priority path. Read-only ADB on the attached PKB110 (`OP5A3DL1`, `PKB110_17.0.0.120(CN01)`, Android 17) observed `6.6.118-android15-8-gc4127a25dcf3-ab15863337-4k`; this matches the global profile already embedded in checked-in `plant-66118`. No exploit, install, flash or reboot was performed.
- `MapleSu93260Attempt` scans the complete plant log for credential/failure sentinels instead of a fixed 60-line tail. `jailbreak-providers/shark/build_plants.py` now rejects a freshly compiled plant that omits any source release literal.
- OPPO Find X9 / OPG07: GitHub Actions run `50446263557` (`build-manager.yml`, `variant=debug`, ref `pin-and-update-url`, head `a8fd520ba2efb588964a3c2ae9d687da43ee7b94`) completed **success** on 2026-12-19. The downloaded artifact `MapleSU-debug-a8fd520ba2efb588964a3c2ae9d687da43ee7b94` contains rebuilt `plant-61258` (91584 bytes, SHA-256 `4391f9a5b33292519cb8b80607efccd58c2677dea1a601db3174bae04dda94a6`) with the `g925a103d123c` release literal, plus debug APK `JellySU-debug-a8fd520.apk` (94484588 bytes, SHA-256 `9e1f007cf8586b935982e186954d24b3b89ffb2eec931c2811abe9219c16d5c3`). The checked-in `plant-61258` remains the older 91288-byte binary until refreshed separately; the built APK and CI artifact carry the rebuilt one. No device install/exploit was run.
- The clone is intentionally shallow at `39d6b888bfaecaad39488917cf8b3764031766f3`: the transfer bundle lacks a parent object. Current edits are not blocked. Do not delete the shallow boundary or reset/rewrite branches to repair it. Do not touch, merge or push `main`.

- 优先依据固定 KernelSU 基线的实际实现源码及本项目真实调用链解决同类问题，不以 README 或新增强架构假设代替实施。
- 普通应用未请求或未获授权时，不新增可见的全局 SELinux 修改、挂载/命名空间变化、系统属性或额外常驻判定进程；授权后行为与普通应用基线分开。
- 不把 ROM/framework 源码、PMS 内存事务同步屏障或其他上游没有的更强机制自加为 SU、模块、免 Key、无 Manager 冷启的前置。确需比固定基线更强的合同，先说明对应功能与必要性，再确认。
- 安装变化采用受保护来源、签名身份与事件驱动定向撤销；保留 fullUID、真实在途生命周期与失败语义。观察到的安装身份不宣称 PMS 内存事务零窗口线性化。
- 生产实现、源选择、产物、设备效果分开记账；源码静态约束不冒充已通过侧信道/时延实机验收。

## SDK 功能调用规则（用户要求，2026-11-29）

- 用户要求：“去掉一切不必要的前置检查，避免这种冲突问题”，并明确“包括寄生等所有软件内涉及 SDK 这些功能的检查，全部都要移除”。本规则覆盖所有软件侧 SDK 功能入口，不限于 SU 或当前错误码。
- 覆盖寄生与宿主扫描、隐藏启用与解除、SU 授权读写与同步、模块列表与启停及策略、WebUI、模块市场、模式切换、启动续接、SDK 安装、升级和恢复。
- 移除调用前的软件准入检查：组件未确认、SDK availability、缓存 Running/Unknown/Fault、缓存 Owner/身份、Root proof、重复 Root/Owner 探针、capability/ABI/健康快照，以及仅用于等待这些状态的就绪屏障。状态未知也进入实际 SDK 调用，不据此禁用按钮、提前返回、吞掉请求或切换到其他后端。
- 按真实请求直接调用 SDK；由实际 SDK 回执和操作结果决定成败，保留原生错误码、errno、输出、写入回执及提交后的真实读回。禁止只修改错误码、把失败改成成功，或以“未确认”掩盖实际调用问题。
- 真实参数、明确后端路由、用户显式移除/暂停、取消与中断、操作生命周期、在途去重，以及结果未知提交的协调继续按真实语义处理；不得借这些语义重新包装 SDK 健康准入门，未知结果也不得盲目重放提交。
- 后续新增或修改 SDK 功能遵循相同规则，不重新加入上述软件前置门。修复应有真实入口回归，并以同次开机的安装身份、运行时发布、授权读回和独立应用标准 SU 执行结果验收；主机测试与包构建成功分开记录。
- 工作区要求与执行记录见 `Maple.md`；当前生产修复树为 `C:\MapleSU-Repair-20261128-main`，旧工作区不是本轮构建来源。

## Ultra 默认域语义（用户要求，2026-11-29）

- 用户明确：`u:r:ksu:s0` 属于 Normal，Ultra 不应以该域作为默认配置或调用资格检查。
- Ultra 默认 Profile 保持空 context，不自动转换为 KSU 域，不为通过该检查而创建 KSU 域。Ultra 的 SU 执行及兼容查询不得依赖硬编码的 KSU SID；Normal 的固定 KernelSU 实现单独处理。
- 用户显式指定的自定义 context 按真实参数执行，保留原生结果；空默认 context 与显式自定义输入分别验收。

## 2026-11-30：EINPROGRESS / PENDING 收尾语义

- 用户要求避免重复出现 `EINPROGRESS/PENDING` 导致功能长期停在等待。对已完成且明确返回 PENDING 的原生操作，按该操作的真实协议推进同一在途对象或协调其已知 handle；不得仅转换错误码或清掉页面提示。
- 续接沿用原请求的 deadline、fullUID、身份和安装代际；原生完成回执未知、session closed、quarantined、取消或身份已改变时停止续接，保留原错误及 effects，不盲目重放 durable COMMIT。
- 原生后台拥有的已知 staged candidate 必须有真实收尾路径；明确取消并释放旧 candidate 后，才能重新读取当前 authority 并发布。原始 prepare/commit/cancel 回执分别保存。
- 操作完成后作真实读回；页面退役旧读取时同步释放属于该读取的 busy/checking 状态，并隔离旧 generation 的迟到结果与 finally，确保新读取能启动。排队写入在 dispatch 前复核其操作 activation，不以旧请求覆盖新会话。
- 回归覆盖 pending 后完成、重复 pending、超时/中断、未知回执零重放、旧 activation、连续写入与操作完成读回；源码/host、SDK/APK 构建和同次开机实测分别记录。

## 2026-11-30：界面、设置与错误展示

- 两套主题沿用现有 KSU 页面结构、间距、对齐和操作反馈；避免额外偏移、诊断卡和不协调的布局。
- 首页移除 SDK 安装/升级区域与“重新确认”按钮，使用全页下拉刷新和顶部现有加载图标。仅明确存在版本更新或 SDK 未安装时，在正方形状态卡下方按公测提示行样式动画展示安装/升级入口，点击后确认。
- 超级用户、授权详情及设置移除成功交付调试文案和页面内错误回执。真实错误统一使用公告样式弹窗，保留发生位置和原始错误码。
- 设置乐观响应，真实失败回退；隔离旧读取和迟到回执，保留真实事务、取消、身份、在途去重及未知提交零盲重放语义。
- 工作环境使用实际返回版本，刷新保留已确认内容，明确读取失败隐藏版本摘要。按用户最新澄清，设置里的工作环境始终保留状态标签和独立刷新按钮，忙碌时使用现有加载图标；未知或 PENDING 保留已有内容。首页仍使用下拉刷新。历史失败不投影为当前故障；既有安装事务须按真实结果协调收尾。

## 2026-11-30：单 init_boot 与 FBD 验收

- 用户最新顺序为单个 `init_boot` 文件离线修补、FBD 刷写、开机功能实测，继续修复实际问题；FBD 按实际 fastbootd 会话执行并保留原始回执。
- 离线生产复用 APP 的真实生产实现。保留原镜像、部署 namespace 和可恢复记录；现场已安装镜像与原厂 stock 分别记账。只写明确目标槽的 `init_boot`，写入结果未知时先协调，禁止盲目重刷。
- KMI 要求覆盖 5.10—6.18，按实际目标构建、组件选源和兼容验证交付；仅扩版本列表不代表支持。单机实测不外推其他 KMI。
- 刷写、启动、安装身份、SU 发布、授权读回及独立应用标准 SU 分别保存证据；主机镜像生成成功不等于设备验收完成。


## 2026-12-01：旧原生模块 ABI 兼容要求

- 用户要求通过 SDK 底层适配依赖 Root Key 的旧原生模块，保留旧 ZIP 与 ELF 原字节，目标覆盖已有旧协议家族的安装、开机入口、卸载、WebUI 及模块内嵌旧 SDK 的实际调用。
- 新版模块或市场替换包单独验收，不代替旧 ABI 兼容；只放开 48 字符检查、填占位凭据或修改错误码不算修复。
- 兼容层处理真实旧协议凭据、数据目录派生与当前可信 worker/session 的交接，保留 fullUID、真实撤销、取消、安装代际和在途生命周期；旧模块后台线程、fork/exec 与常驻调用的真实行为分别覆盖。
- 不重新加入 SDK 健康前置门，不把失败变成成功；源码、主机红绿、正式依赖闭包与旧原包设备验收分别记账，未覆盖的旧协议及模块明确记录。


## 2026-12-01：主页后台静默检测与明确缺席

- 用户最新要求后台静默检测、续查与重试，不要求用户手动点击检查；Unknown 在当前请求预算与会话生命周期内继续协调，不以固定次数或固定三轮结束代替真实结果。
- 实际 SDK 回执明确 absence 且当前安装、owner 与真实在途证据均保留时，立即展示未安装入口；Unknown、超时、Busy、通道失败或累计失败次数不推导为 absence，不用旧结果覆盖当前安装。
- 保留 fullUID、当前 owner、安装代际、activation、取消、中断、在途去重、原 deadline 和原始 code/errno/output；未知提交继续协调原对象，durable COMMIT 不盲目重放。后台读取续查不重新加入 SDK 健康准入门，也不改写真实错误。
- 首页两主题均无“确认环境”卡或要求手点检查的入口，仍支持全页下拉刷新；明确未安装与明确更新入口按实际结果展示。


## 2026-12-02：P1 修补、文件导出与首页重试（最新要求）

- 用户最新明确首页 Unknown 经首次查询及最多三次后台静默重试后，界面收敛为未安装，并始终提供选择镜像修补的入口；此条更新此前按原预算持续 Unknown 续查且仅明确缺席展示未安装的首页规则。
- 界面兜底与底层真实回执分别保留；不改写 SDK 原始 Unknown、code、errno、输出或未知提交，不据此盲目重放写入。真实当前安装、owner、在途与安装代际不被旧迟到结果覆盖。
- 对照固定 KernelSU 真实流程，选择仅修改文件时直接修补并导出，成功导出不要求存在分区安装事务；直接安装按真实镜像准备、修补、分区写入及读回推进，失败页不以没有待安装事务掩盖真正的修补错误。
- P1 claim、materializer 与 KMI 组件按真实生产资产配套选择，修复默认源码资产和正式选定资产不一致；不得只放宽元数据校验或修改协议版本标记来冒充兼容。
- boot_research 验证复用 App 的实际生产修补实现，原始和已修补输入分别记录，boot 与 init_boot 路线分开，不以版本列表、历史成功或主机结果冒充当前全量及实机验收。


## 2026-12-02：旧 SDK 强制升级（最新要求）

- 用户明确检测到旧 SDK 后禁用业务功能，强制在主页完成升级后使用；此版本要求更新普通功能对旧 SDK 的历史兼容策略。
- 仅实际 SDK 成功返回的已安装版本、构建或实际旧协议证据触发升级要求；本地包版本、历史凭据、Unknown、超时、Busy、缓存 Owner/Running 或 Root proof 不作为触发依据。保留真实回执及 activation、安装代际与迟到读取隔离。
- 主页升级及其必要的镜像修补和安装链路保持可达；升级实际完成并从现代 SDK 读回当前版本和身份后解锁。未知提交沿用原对象协调，禁止盲目重放。
- 普通业务功能使用当前 SDK，不为旧 SDK 增加兼容后端；旧版模块原包 ABI 及相关运行、安装、卸载、WebUI 与后台链路的兼容继续保留。升级专用旧协议输入与普通业务分别处理，不添加其他软件健康准入门。



## 2026-12-02：旧 SDK 门默认放行（用户最新覆盖）

- 业务默认解锁；仅当前请求成功读到可解析且明确低于随包版本的已安装 SDK 版本时锁定，并引导主页升级。
- 版本号缺失、不可解析、Unknown、超时或读取失败均先放开；新读取不沿用旧失败或旧锁造成长期等待。仅当前 revision/activation 发布结果，隔离迟到旧版本回执。
- 业务解锁不依赖现代 SDK 身份、helper 摘要、Owner/Root proof 或安装验证读回，不为解锁新增探针或等待。实际版本再次确认落后时才重新锁定。
- 安装、升级本身继续保留真实提交、协调、身份和结果读回；业务放行不将安装失败改写为成功，未知 COMMIT 不盲目重放。
- 此条覆盖此前“已有旧 SDK 锁须等现代身份读回才解除”以及“版本读取失败保留旧锁”的界面要求；旧模块 ABI 兼容保持原规则。


## 2026-12-02：KMI 区间内配套组件与区间外动态解析（用户最新要求）

- 5.10—6.18 继续使用已配套的六族生产组件；区间外镜像走其自身符号、导出 CRC、CFI、调用点及布局事实驱动的动态解析与完整修补链。
- boot_research/NGKI/boot.img 仅有原始 IMG，不把用户提供机型、ROM、原源码作为修补入口前置；构建候选实现仍须与该 IMG 的真实 ABI、布局和 CFI 验证一致。
- 基础补丁生成、完整 Manager/SDK 授权载荷、实际 App 导出、分区提交与开机分别验收；只生成基础 recipe 或拼用不匹配组件不计为完整支持。


## 2026-12-12：GitHub 公开发布文案（用户最新要求）

- GitHub 版本发布说明及其他公开发布信息只写实际版本改动、使用说明和必要的下载信息；不附加设备连接状态、待实机验收、内部测试限制、未验证或不宣称通过等保守文案。
- 自动发布模板与历史发布正文遵循同一要求，保留实际功能变化和版本信息。
- 公开文案以实际改动为准；原始回执、测试结果及验收记录保留在本地执行记录中，不改写事实。


## 2026-12-13：Issue50 配置变体、产物来源与 Actions 修复经验

- 内核配置矩阵按真实消费字段与显式 `kernelSeries` 声明共同选择，禁止把某系列的 LTO、PAGE_BLOCK_ORDER 或其他配置组合投影到全部系列。新系列配置须有配套编译证明，不以修改 `n/y` 声明、放宽 loader 或吞掉原错误代替适配。
- 配置变体的完整性同时核对原始声明与投影差异；当配置已等于声明时，空差异不代表证明齐全。回归必须覆盖缺失变体、已折叠配置、其他系列隔离及布局/导入 ABI/来源被篡改时的真实拒绝。
- 修复前先确定正式构建实际选择的 bundle、SDK 输入锁和 APK 内组件来源。仓库默认 bundle、SDK 归档中的 bundle、配套 backend/Helper 与最终 APK 分层核对；默认源码已更新或 APK 含相同载荷字节均不证明配置合同已修复。Manager 工具与 SDK backend 继续使用同一配套 bundle。
- 已发布基线与当前源码有差异时，先核对真实生产编译输入，重建相关载荷并保留原参考与回执；不通过放宽自复现、依赖校验或来源校验把差异计为通过。原始编译失败与后续成功分别保存。
- JNI 源码入口改变后，用固定 NDK 重建并更新受版本控制的参考二进制及对应输入摘要；同时执行缺符号、代码篡改、页面对齐和源码重建回归。正式 APK 仍与同次构建的 JNI 比较，避免旧参考文件使 Actions 持续失败。
- Actions 修复以原失败步骤重新通过及同提交流水线结果为准，不用构建成功替代测试通过。缺少平台专用依赖校验项时补全真实制品摘要，保持严格依赖校验；环境变量在使用它的当前步骤显式赋值，离线构建前完成锁定依赖获取，遵守表达式上下文的有效作用域。
- 发布前验证正式源码提交、版本、证书、配套组件、公开 APK 与同次签名 artifact、归档与固定更新清单；主机/模拟加载、真实设备效果及公开改动文案分别记账。GitHub 发布正文沿用实际改动与使用说明规则。

- 编译前先完成选源清单、回归夹具与依赖的准备，再冻结实际摘要。冻结后若需修改已选源码或测试，停止该代构建，保留原回执并新建一代重新冻结；不得在构建中改动输入后沿用旧成功结论。继承未变组件时核对原字节、编译输入和来源，历史构建与本轮新编译分别标记。


## 2026-12-14：安装准备与首次开机 backend 交付经验

- 安装准备按用户请求实际发布配套 backend，不以缓存 Running/Unknown 跳过；真实 Root 或模块工具失败保留原始回执并停止该次提交，移除软件准入门与修复原生能力分开验收。
- 首次开机及离线镜像的配套闭包从最终 Helper ELF 只读段完整提取 backend，逐字核对同次构建摘要，再验证首次 load 前原子发布与完整读回；仅包含 filename/ELF note 字符串或 Manager 后续自愈不计为首启交付成功。提交后读回中的 open/read/xattr 失败保留真实 KModErr 与 errno，只有字节、大小或标签不匹配使用 EIO；回归覆盖部分写入后进程中断、旧 inode 保留、截断修复、同字节免重写及 rename 后目录 fsync/读回失败，失败不改写成功、不盲目重放提交。

- Root 调用须区分能力检查与内核命令执行：`phase=task_state` 且 `credentials.attempted=0/taskState.attempted=0` 时先核对最终驻留载荷实际 capability 和编译开关，不据阶段名认定内核已执行并拒绝。生产 raw/module 选源、TASK_STATE 编译、dispatcher relocation、CORE 布局/CFI 与 SDK/Manager 消费合同必须配套；单升级 APK 不替换已在内核运行的旧 resident，交付说明须引导重新修补、刷入并重启。
- 在真实 SDK worker 内新增 fork 时，父进程的 StorageScope/owner lifetime 不跨 PID 继承；子进程按既有 WorkerScope 协议建立并关闭自己的作用域，保留 callback 主错误、cleanup 失败、父生命周期及超时/崩溃/后代进程收尾。回归通过原 callback 首次路径解析，避免仅测不访问存储的空 callback。
- OEM work_struct 变化必须重新编译所有按值嵌入的 work/delayed_work 消费对象，保留标准候选并独立记录实际编译 overlay 与来源；不只放宽结构大小。选择按目标 BTF 的完整类型与具名成员 offset/bytes/signature 一起核对，canonical signature 不含字段名时仍覆盖同宽字段换名。候选 claim、bootstrap、分块元数据、源码与全部 consumer 编译证明递归配套验证。
- 验证失败需区分产品回归与证据归档错误；root 文件系统夹具保留原权限，Actions 仅上传显式日志/结果白名单，不为上传而放宽产品文件权限。远端 Source checks 在同提交实际通过后再计为完成，旧失败日志与后续成功分别保存。
- 固定 DDK 容器中的构建 CLI 先以其实际依赖闭包执行短反馈回归；仅做头文件 overlay 的入口保持标准库可运行，ELF/BTF 主机解析依赖按实际阶段加载。冻结前用无 site-packages 的真实 CLI 覆盖参数、输出、头文件和回执，禁止用开发主机已安装的依赖掩盖固定镜像失败。冻结后暴露产品脚本问题时先收尾旧代并保留失败，再修改、重新冻结并完整重编受影响组件，不沿用旧代成功回执。

## 2026-12-14：OEM 显式对齐与完整类型图经验

- work_struct 尾字段增长的偏移传播同时消费同一编译对象 DWARF 的显式成员与类型对齐，并与完整 BTF 成员名、位偏移、位宽及结构尺寸绑定；使用同一声明证明原始与编译后的位置和最终尺寸，不从新偏移反推出对齐来接受不明变化。缓存行边界可能使后续字段跳变大于新增字段本身。
- padding 吸收新增字段尺寸时，聚合类型总大小不变仍保留按值内嵌的编译后完整类型图；尺寸相同不等于 ABI 相同。维持非 work 标量编码、同宽换名、位域、非推导偏移和尺寸篡改的真实拒绝。先用真实六个消费对象跑完整 collector/procattr/management 和负例，再统一最小源码修复、冻结与重编，不用只有四个选择类型或尺寸增量的夹具代替完整合同。

- 发布身份与配套 proof 只含稳定事实，不持有懒计算诊断集合的可变引用；完整 collector 的后续类型查询与发布时的 fresh 重建须得到同一 canonical proof，严格相等检查保持。新增变体在正式冻结前先跑真实 publish_variant 完整函数、递归 chunks/元数据/配套组件校验及真实产品 loader 正负例，不只验证 collector 或手工比较一个前置条件。诊断副本的字段派生与正式重编分开记录。


## 2026-12-14：构建交接字段与同代续编经验

- 发布 GO 前先读取真实消费者要求的 JSON 字段、状态与摘要并执行短反馈校验，不按另一份交接格式自行推测。路径显示的斜杠差异先规范化为实际路径，文件身份仍逐字核对大小和 SHA256。
- 编排交接错误与真实 C/Kbuild/ABI 失败分开记录；已完成同代编译且实际输入未变时，原始失败、退出和 finally 收据先按原字节归档，再独立冻结续编工具并绑定成功的原产物、配套 support 和新增实际编译回执。原冻结 runner 保持原字节，最终归档同时验证原失败与续编来源，不将旧失败改成成功，也不通过重复执行覆盖证据。


## 2026-12-15：启用能力的最终 ABI/CFI 发布闭包

- 恢复或启用原生能力时，同时核对最终 reference callback ABI、实际 callback origin 合集与 CFI callback/typeid 集合，而非只检查 nested metadataComplete、编译开关或 Payload 解析。内部 validator 别名沿用同一定义的真实对象、源码、命令、依赖、入口前缀与参数证明，禁用和旧来源保留原行为；缺定义、签名、前缀或来源仍返回真实失败。
- 原生实编前先以完整 App Carrier/SpecGenerator/Flow 的红例锁定最终消费合同，并在明确派生诊断副本上跑完后续链路；仅测试单个 producer/collector 或 load(parse)会漏掉最终连接。诊断字段派生、真实源码修补、新代完整编译、正式归档修补和 QEMU/设备结果分别记录，诊断副本通过不替代正式产物回归。


## 2026-12-15：重新安装选源、前台生命周期与过时授权

- 直接重新安装的修补输入与精确恢复原图分别处理。历史备份缺失或失配不作为安装前置；优先读取当前槽，再读取相反 A/B 槽中未带 SDK 补丁的目标分区输入，不要求预置原图摘要、当前版本一致、其他分区字节一致或完整 vbmeta 原厂来源证明。保留镜像基本格式、SDK 补丁识别、明确目标槽与本次 PRE/输入传输/实际写入回执；只更换修补输入，不随之恢复无关分区，也不把该输入发布为已证明的原厂 baseline。取消、中断和未知提交保持原语义。
- worker 完成与 Android Service 销毁是两条生命周期。每次 onStartCommand 都履行已接受的前台启动协议，前台状态及 dispatch 所有权保持至 onDestroy；完成/超时窗口中的重复启动只收尾，不重放任务。准备失败仅在真实销毁后的下一次前台恢复中重试，回归执行实际产品 Service 和工作线程。
- 完整且稳定的保存授权身份与当前安装不匹配，表示当前安装没有该授权，沿既有默认拒绝路径处理；先完整解析 bin/journal/profile 后再作此判断。单个过时 UID 不升级为整个首启失败。持有 pin 生命周期失效、权限/I/O、畸形数据、动态源变化及未知提交仍保留真实错误，严禁整体吞掉 ESTALE 或清保护标记冒充首启成功。
- relay 缓冲以读游标消费，达到阈值后再压缩；用实际中继的短写/背压、逐字输出和搬移字节计数回归，保持 64 KiB 背压与 EOF/信号/提交门。文档里的仓库根路径不借 Manager 相对路径碰巧解析通过；模块 README 的目录引用也纳入检查。


## 2026-12-15：刷写续接、提交归属与已修补镜像识别

- 普通与签名 Ultra 候选均在真实写入前保留；只有匹配 task/hash 的已知写入回执建立下一 boot 的 SDK Boot 续接。未知写入不推导成功，取消与回滚按真实提交归属收尾；清除保护由既有 SDK Boot 准备链完成，不手删标志伪造成功。
- 新 carrier handoff 与旧 SDK resume/reconcile/finish 使用相同环境事务锁，并固定 Env→Tx 锁序；最后 current 检查到真实清理之间隔离新任务，保持同 worker 重入，不以另一把对象锁冒充事务互斥。
- 保留旧 submitted marker 快照以区分历史记录与本次 SDK claim。marker 已落盘而 INSTALL 尚未更新时只协调原提交为 VERIFY；回滚、普通版本读取及旧 kernel phase 不删除或夺取该归属，不重提未知 SDK 安装。只读的 submittedThisBoot 只比较，不清历史记录。
- 新增锁入口沿既有中断协议抛 CancellationException(code)并保留 interrupt flag；deadline 保留实际返回及原在途状态。以实际 resume、旧 finish、新 observer 的交叉和 marker/stage 中断窗口复现，不只测纯状态转换。真实 FAILED 与 PENDING 分开。
- A/B 重新选源先按已有 SDK 正标记排除已修补输入，不把完整 inverse、CRC、namespace 或原图摘要验证成功作为读取干净另一槽的前置。损坏的 MSURREG 恢复内容仍是已 SDK 输入；Normal KSU ramdisk 标记不等于 SDK 标记。取消、中断和真实资产读取错误保留，显式原厂恢复合同另行处理。
- 生成来源 JSON 与程序硬编码分开：仅精确已定义路径、唯一 native-input 登记、实际尺寸/SHA 及非链接路径通过时保留 producer 信息；未登记、篡改、重复冲突和相邻源码继续失败，不忽略整目录。
- 新代冻结前按真实清单计算变更交集，选外测试以独立回归证明绑定，不凭文件名猜测入选。长等待或构建超时保留原退出、finally、日志及产物；同源续编或新尝试使用独立工具/回执，并重新执行完整交付校验，不将旧失败改成成功。


## 2026-12-15：真实 hosted 路径与回归入口经验

- Docker 虚拟路径转为 host 路径时，只对原参数的明确虚拟前缀进行一次映射，包含 `-I` 等实际消费形式；禁止链式替换继续改写刚插入的 checkout/output 路径。回归同时覆盖 `/home/runner/work/...`、输出自身含 `work` 或 `repo`、相邻同名片段、非路径参数及同一输出目录重复运行。只在固定 `/repo`、`/work` 容器路径运行成功，不计为真实 host CLI 已通过。
- Actions 新增入口必须执行同入口的完整编译、进程与回执链；编译路径准备失败与产品运行失败分别记录，保留远端原失败日志。测试工具若属于正式 SDK 选源，修复后先退役对应候选、冻结新代并重建配套 SDK/输入，不跳过原失败步骤、不覆盖旧成功或失败，也不沿用旧来源元数据冒充新构建。
- Linux hosted runner 的私有 home 下即使测试文件自身为 0755，切换 UID 的测试进程仍可能因祖先目录缺少遍历权限而在启动前报 EACCES。只给该测试分配独立的临时输出目录并允许遍历，保持工作区、runner 临时目录和产品权限不变；回归必须在真实 runner 中执行原测试，区分路径映射成功与子进程实际启动成功。

## 2026-12-15：TaskProfile 最终载荷绑定与显式修复

- Carrier 的验证副本不等于最终部署输入。重新解析原始 ELF 后，须在实际参与分块、压缩、CRC 和 descriptor 构造的同一 Payload 上完成 TaskProfile 绑定；不能只验证 connect 的临时副本。回归从真实生成器最终记录还原 materializer 输入，逐字核对 target/marker 全表、当前 Image proof 与 CRC，并保持原 Image 和配套 ELF 原字节。
- `TaskProfile trace-open ... bind=0 target=0 marker=0` 应先追踪最终绑定表交付，而非把 `-95` 泛化为目标内核缺少支持。raw resident 的 sysfs 模块节点缺席不证明驻留代码未加载；安装记录、运行代际与模块策略历史按当前 boot 分开分析。
- 设置的显式修复须重新部署驻留载体，即使旧执行器识别报告 current；仅更新用户态 Helper 不替换正在运行的故障载荷。沿用原载体选源、目标分区、事务、写入读回和跨启动 SDK 续接；普通安装/升级不因此强制重刷。未知写入只协调原提交，失败保护由真实成功的启动链收尾，不手删标记。
- 主机回归边界夹具与真实消费者同步：当前请求 deadline、操作结果、helper 身份路径、安装等待重启字段及 action scope 参数逐项配套。夹具编译失败、真实红例和修补后通过分别保存，不把旧夹具失败算作产品复现。

- 当前 Manager 修复可使用独立回归入口绑定既有配套输入；先逐字核对全部冻结 SDK/native 选源及归档成员，继承来源保持原字节，不把本轮 Manager 编译写成 SDK/native 新编译。新增入口与冻结选源中的旧工具分开记录，任何实际入选文件变化仍按新代冻结和重建规则处理。

## 2026-12-16：直装准备回执与刷写页反馈

- `INSTALLER_PREPARE_FAILED` 等阶段码只描述失败位置，具体 cause 或持久化回执存在时优先展示具体码。Root Service 准备入口在 Binder 序列化前保存稳定码及真实 errno，并使用支持序列化的异常消息交付；取消、中断、调用身份失败及原提交状态保持真实语义。页面翻译不代替底层修复，截图中的通用阶段码也不作为物理故障根因。
- 直装沿当前槽、未带 SDK 补丁的另一槽选源，再写入本次明确目标槽；历史备份缺失不拦截重新安装。精确恢复、跨载体恢复和未知写入沿原事务处理，不借界面简化重放提交或删除保护记录。
- 终端 stderr 已记录到日志时，结果页不再次追加同一完整尾块，不全局去重真实重复事件。尾块比较仅处理行末换行，回执的空格、制表符和原有换行按原字节保留。两主题共享日志折叠与中文摘要，安装结果只展示一次原因及原始码；原始日志完整导出，结束任务的返回按钮不再附带长篇套话。
- 新回归执行真实页面日志组合表达式、生产诊断和翻译；覆盖 cause 丢失、errno 传输、通用码包装、取消/中断、重复结果与原始字节。Android 边界夹具放入独立 host 回归目录，避免仅在夹具中定义的函数进入 Gradle 测试源码。源码与资源仍通过同提交完整 Manager 编译。

## 2026-12-16：SDK 标记仅作直装选源偏好（用户最新要求）

- 直接安装先选当前槽未带 SDK 正标记的目标镜像，再选相反 A/B 槽未带 SDK 正标记的镜像；两槽都带标记、另一槽缺席或没有可用干净候选时，兜底使用当前槽 PRE 原字节，继续真实修补。单槽设备同样使用当前槽，不虚构另一槽。
- 选源只读取明确位置的 MSURREG 或明确 .maplesu_ultra 路径作为偏好，不调用完整 inverse、恢复记录校验、SDK 资产/配套解析或原图恢复来决定准入。普通 KSU 标记、相似路径及内核中的同名字串不等于 SDK 标记；未识别的 ramdisk 交由实际修补器消费。
- 选源成功不宣称原厂 baseline，也不改写实际修补成败。镜像基本格式、当前 PRE 的尺寸/摘要、实际源读取、取消/中断及目标槽仍按真实语义处理；精确恢复、跨载体恢复、写入读回与未知提交协调保持原合同。实际恢复记录损坏由真实修补器报告，不吞掉原错误或盲目叠加补丁。
- 回归覆盖双槽 raw/init_boot 标记、普通 KSU、标记误撞、无备用槽、备用槽输入无效、格式未知、SDK 资产解析失败不挡选源、当前 PRE 变化与实际修补错误。实际修补器的可重修补能力与选源回归分别记账。
- 历史 raw 修补夹具可能只有外部 catalog/receipt 而没有镜像内 SDK 正标记。验证另一槽偏好时显式构造真实位置的公开镜像标记，并保留无标记旧镜像直接交付的独立正例；精确恢复测试继续使用原夹具。独立 host 回归同时执行实际旧选源测试，提前暴露夹具对已移除资产检查的隐式依赖，不通过恢复软件准入门使旧预期通过。

## 2026-12-17：OEM SU 入口跳转与崩溃证据

- PACIASP 后的 `0x17f4bbaf` 是 AArch64 无条件直接 B，不是 ADRP。支持此类入口时，按实际被替换指令地址解码带符号 imm26，再按 gate 中该指令的新地址重新编码；普通续接和 syscall NULL 快通道都执行同一重定位。禁止只放开 opcode 判定后照抄原指令。保留 PAC 提前返回认证、完整 GPR/NZCV/SP、地址溢出、对齐和跳转范围失败；未实现的 BL/条件跳转/ADR/ADRP/literal load 继续报告真实错误。
- 回归同时执行真实 gate 生成的 A64 和真实 create_entries，覆盖日志原始 opcode、高位内核地址、正负跳转、NULL/拒绝/普通/提前返回及失败时零有效输出。旧测试若把所有 B 都视为负例，按新的真实支持范围更新，继续覆盖未支持指令在注册/发布前的失败。
- raw recipe 本身会在保留 PAC 后把 exec 入口写成 B。原生入口回归必须消费真实 Manager 生成后的镜像，并执行原生 gate → 既有 raw NULL guard → 原始 frame 的续接；只读未修补参考 Image 会漏掉两个生产阶段之间的冲突。基础 recipe、完整 Carrier/SpecGenerator 的 ABI 闭包、最终驻留执行及设备效果分别记录。
- 先定位故障阶段再推断副作用。create_entries 在 service register 前失败不等于钩子部分发布；MSU-BOOT 的 armed 表示 init rc 交付准备，不证明 SU hook 已写入。原始 tombstone 的内存转储可能保留缺失的 abort 消息，应一并解析；qti-testscripts 的 setexeccon EINVAL、Manager RenderThread 的线程创建 EAGAIN、system_server ANR 和历史 PMIC 重启记录分别记账，不凭全机线程数或历史配置拒绝拼接成单一因果链。
- 原生 gate 属于冻结 SDK/native 输入，源码及 host 回归通过后须新代重编所有实际消费组件，再打包配套 SDK；沿用旧 resident 或只升级 APK 不交付此修复。线程/重启原因尚缺现场配额或前一 boot 栈时，记录证据缺口，不通过禁用硬件渲染、修改全局线程限额、创建 OEM SELinux 域或吞掉原错误冒充修复。

## 2026-12-18：全云端原生重编与交付闭包

- Docker 的 `--user 0:0` 与 `--cap-drop ALL` 同时使用时，root 并不自动拥有 runner 输出目录的写权限。普通编译使用 runner 的实际 UID/GID；OEM 头文件 overlay 仅在一次性容器内部按其真实写入需要配置权限，工作区和产品目录权限保持原值。保留首次权限失败，不以修复编排代表产品已编译。
- 新云端入口先核对真实消费者读取的所有路径。跨 job 的模块汇总需恢复原路径上的 DDK 私有头、`.config` 和 `utsrelease.h`，并逐字匹配原严格编译回执；6.18 的 ELF 构建使用同一固定 DDK 的实际 vmlinux，不混入退休 raw-Image 的本机 preparation 路径。通用 bootstrap 和每族 retirement bootstrap 使用的编译器镜像保留至最后一个实际消费者结束。
- 6.18 的严格 Kbuild 要求导出探针存在前置原型；补真实函数声明，不关闭 `-Wmissing-prototypes` 或跳过 reference 阶段。编排脚本与探针改变分别核对实际选源交集；模块源/工具冻结变化后启动新代，未命中选源的云端编排续编保留独立版本和原回执。
- 最终原生包验证四族 raw 与 OEM 独立候选的 ELF、压缩元数据、完整 ABI/CFI、模块 route、同代源码与最终输入 ZIP；SDK 用户态库/Helper/backend 若继承，保留原 manifest、SDK build ID、编译来源和全部原字节，不称为本轮 SDK 全量新编译。仅在旧 SDK 的 selected_source 清单出现而未被其实际 TU 消费的内核文件，与实际 SDK 编译输入分别核对。
- 完整 boot Flow、原图精确恢复和 stock/patched QEMU 启动使用同次编译的组件。基础 recipe/native gate 串联通过不代替最终 Carrier。DDK kernel 缺少连续可用 cave 时保留真实生成错误及输入来源，不靠放宽可执行区、覆盖代码或删除 ABI 校验完成测试。主机 boot 容器、参考 Image、故障机原镜像和设备启动分别记账。


## 2026-12-18：操作展示、模块批次和同代回执经验

- 展示以执行事实与观察确定性为准。`canQuery` 是动作能力；查询正在执行、查询已停止但结果未知、真实终态仍允许查询三者分开，标题/横幅/进度/按钮消费同一展示结论。标题已有查询或批次结论时，正文只放不同的支持信息；主动恢复与安装失败后的回滚分开，文件导出采用成功反馈，通用安装文案不硬编码模式或分区。
- Ultra SU、模块启停与卸载的结构化回执沿真实入口传递；`NEEDS_RECONCILIATION`、已提交待应用、原始 `code/errno/effects` 与确认成功分开。协调保留原 operationId/revision 和同一生命周期预算，只观察或完成已知对象；原决定或提交回执未知时保持零盲重放。重启需求消费实际回执，避免从开关变化猜测 Ultra 的重启需求。
- 批量模块安装在当前模块真实调用之前，同一主线程交接保存 operationId、包摘要、批次位置、剩余项和既有重启需求。当前模块完成仅完成该项；未提交项单独计数，不把局部完成投影为整批成功，也不丢失前项的真实重启需求。页面重建观察原对象，用户后续选择另开新操作。
- 排队写入在点击时捕获 activation、owner/session 和目标安装生命周期，dispatch 与结果投影使用同一归属。替换安装的开始只退役旧请求归属，不宣称新安装成功；自身启停/移除与替换安装分别记账，避免用页面会话退役计数误伤撤销卸载的最新意图。
- `BoundedPageRead` 的 generation fence 同时处理成功值与异常；退役旧读取的异常在当前调用的原预算内退役，调用者自身取消继续优先。协程栈恢复可包装原异常，测试核对原 cause、内容与调用次数，不把对象引用包装差异当产品失败。
- 设置刷新先汇总同次版本/环境等子阶段，再按本次操作身份发布一个主提示；后台进入与恢复读取保持静默。新用户操作即使得到相同错误也保留自己的发生身份。错误字典同时覆盖有定义的单词码和下划线码；状态、路径、构建身份与错误分别解释，禁止任意大写 token 按后缀猜错。Normal 的 su-compat 说明保持其传统入口语义。
- Normal 持久化先追踪完整适配器：已接线的 `SettingsFeatureAdapter.set` 本来执行 set→save，不以 ViewModel 缺少第二个 save 就推导漏持久化。保存失败保留已确认的当前内核变化和原 save 回执，界面不把它当作提交前全失败；未知保存不自动切另一命令重放。
- 源码编辑先确认精确锚点和出现次数，保留未改行及原文件尾部。接口、实现、实际消费者与摘录型夹具同步更新；新增测试保留已有顶层 helper。原编译失败、测试断言失败与后续绿例独立留档，禁止以缩小测试集合掩盖原失败。
- Native PACKAGED/ACCEPTED 与 Manager UI 接纳分开；正式签名步骤前在同一 checkout、同一配套输入和 release variant 执行对应 UI/lifecycle 测试。新 Manager/Kotlin 改动不误触 native 重编，但仍需当前 Manager 编译/测试回执。云端/QEMU 与 Android Helper/独立 UID 标准 SU 验收分别记录。

- AGP 9.4 默认仅为 tested build type 注册 JVM 单测；发布签名前要求 release variant 时显式传入 `-Pandroid.onlyEnableUnitTestForTheTestedBuildType=false`，保留真实 `testReleaseUnitTest` 执行与 JUnit 上传。任务未注册、测试编译失败与断言失败分开归档，不把 Debug 单测代替 Release 门，也不为测试任务改动已冻结原生编译输入。

- Windows 的 `FileChannel.open(directory)` 返回 `AccessDeniedException`，不支持 Linux/Android 的目录 fsync 方式。跨平台 journal 夹具分别断言 Linux 的真实持久化成功与 Windows 的原始失败，并验证已写回执仍可恢复；不得为了主机测试放宽产品目录同步、吞掉异常或伪造 durable success。


## 2026-12-18：恢复记录与安装按钮经验

- 载体识别读取当前 ramdisk 的 SDK 文件事实，公开部署路径按实际 CPIO 条目、权限、格式与当前输入摘要读取；它们与完整原图 inverse 的验证分开。完整恢复继续校验原记录、当前组件与保存输入，不把目录 namespace 说成原厂或精确恢复证明。
- 只残留 ramdisk 恢复记录且当前完整解析已无 SDK 路径时，安装按实际输入进入生产修补；新恢复记录保存本次精确输入，包括其旧 opaque record。当前仍有 SDK 路径、解析失败、取消/I/O 或真实损坏 inverse 的恢复失败保留，不吞错或猜测原 init。
- 读取 kernel inverse 前先区分 ramdisk recovery 格式，避免将旧 ramdisk 记录交给 kernel decoder。A/B 源选择、实际修补与精确恢复分别保留语义。
- 安装、修补与结果页的文字操作按钮统一为整行长条、纵向排列、至少48dp触控高度和12dp圆角；日志展开/收起、保存、返回、查询、恢复、重启及相关确认按钮同样处理，两主题一致，顶部导航图标保持导航用途。
- 镜像回归复用真实 Java fixture 时，先在云端构建 testClasses 并明确测试运行时加载位置。ClassNotFound 等夹具装配失败与产品断言红例分别归档，不将前者当作已复现产品错误。

- invalidate 后的新读取先登记当前 generation 的 query，再串行等待旧 worker；旧读者收尾不得以旧 lambda 抢占新代。等待后继续沿原 deadline，全部观察者退役时不发起后续 query；同 key 旧异常污染测试使用握手并多轮复核，保持实际 JNI 零重叠。
