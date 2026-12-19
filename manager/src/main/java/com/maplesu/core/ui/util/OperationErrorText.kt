package com.maplesu.core.ui.util

/** Presentation only. Receipts, queued errors and exported logs retain their original bytes. */
object OperationErrorText {
    // Ordered exactly as KModErr in runtime/maplesu-sdk/include/module_err_def.h.
    internal val sdkErrors = listOf(
        "ERR_MODULE_PARAM" to "SDK 参数无效",
        "ERR_MODULE_TEST_CHANNEL" to "SDK 通道请求失败",
        "ERR_MODULE_NO_BOOT" to "SDK 启动入口尚未就绪",
        "ERR_MODULE_ROOT_KEY" to "SDK 凭据校验失败",
        "ERR_MODULE_INTERNAL_APPEND" to "SDK 内部数据追加失败",
        "ERR_MODULE_ALLOC_MEM" to "SDK 内存分配失败",
        "ERR_MODULE_BOOT_SESSION" to "SDK 启动会话校验失败",
        "ERR_MODULE_PID_CYCLE" to "进程生命周期校验失败",
        "ERR_MODULE_ZYGOTE64_EMPTY" to "未找到 64 位应用孵化进程",
        "ERR_MODULE_MUST_UNINSTALL" to "SDK 要求先完成卸载",
        "ERR_MODULE_ASM" to "内核指令生成失败",
        "ERR_MODULE_FUNC_NOT_STANDARD" to "目标函数布局不符合预期",
        "ERR_MODULE_ADDR_NOT_ALGIN4" to "目标地址未按四字节对齐",
        "ERR_MODULE_NOT_KADDR" to "目标地址不在内核地址范围内",
        "ERR_MODULE_READONLY_KADDR" to "目标内核地址为只读",
        "ERR_MODULE_START_ADDR" to "内核起始地址解析失败",
        "ERR_MODULE_GET_CPU" to "读取处理器绑定失败",
        "ERR_MODULE_SET_CPU" to "设置处理器绑定失败",
        "ERR_MODULE_AVC_DENIED_PATCH" to "内核访问控制补丁执行失败",
        "ERR_MODULE_AUDIT_PATCH" to "内核审计补丁执行失败",
        "ERR_MODULE_DUPLICATE" to "SDK 检测到重复安装",
        "ERR_MODULE_SYMBOL_PARAM" to "内核符号查询参数无效",
        "ERR_MODULE_SYMBOL_NOT_EXIST" to "未找到所需内核符号",
        "ERR_MODULE_SYMBOL_NOT_MATCH_LINUX_VER" to "内核符号与当前内核版本不匹配",
        "ERR_MODULE_PR_GET_NAME" to "读取进程名称失败",
        "ERR_MODULE_PR_SET_NAME" to "设置进程名称失败",
        "ERR_MODULE_PTRACE_ATTACH" to "连接目标进程失败",
        "ERR_MODULE_GET_AUXV_SIGNATURE" to "读取进程辅助向量签名失败",
        "ERR_MODULE_HOOK_FUNC_NOT_STANDARD" to "目标挂钩函数布局不符合预期",
        "ERR_MODULE_HOOK_INSN_NOT_SUPPORT" to "目标挂钩包含尚未支持的指令",
        "ERR_MODULE_HOOK_IDEL_JUMP_ASM" to "生成挂钩跳转指令失败",
        "ERR_MODULE_IDLE_MEM_NOT_FOUND" to "未找到所需内核空闲空间",
        "ERR_MODULE_IDLE_MEM_NOT_ENOUGH" to "内核空闲空间不足",
        "ERR_MODULE_IDLE_MEM_UNKNOW" to "内核空闲空间状态尚未确认",
        "ERR_MODULE_IDLE_MEM_REMAP" to "内核空闲空间重映射失败",
        "ERR_MODULE_HOOK_DISABLE_FLAG_NOT_ENOUGH" to "挂钩停用标记空间不足",
        "ERR_MODULE_STORAGE_NOT_FOUND" to "未找到 SDK 数据目录",
        "ERR_MODULE_STORAGE_WRITE" to "写入 SDK 数据失败",
        "ERR_MODULE_STORAGE_READ" to "读取 SDK 数据失败",
        "ERR_MODULE_STORAGE_TYPE" to "SDK 数据类型不匹配",
        "ERR_MODULE_OFFSET_CACHE_NOT_FOUND" to "未找到内核偏移缓存",
        "ERR_MODULE_OFFSET_CACHE_WRITE" to "写入内核偏移缓存失败",
        "ERR_MODULE_OFFSET_CACHE_READ" to "读取内核偏移缓存失败",
        "ERR_MODULE_OFFSET_CACHE_TYPE" to "内核偏移缓存类型不匹配",
        "ERR_MODULE_OFFSET_NOT_MATCH_LINUX_VER" to "内核偏移与当前内核版本不匹配",
        "ERR_MODULE_OFFSET_NOT_FOUND" to "未找到所需内核偏移",
        "ERR_MODULE_DENTRY_EMPTY" to "目标目录项为空",
        "ERR_MODULE_GET_CAPS" to "读取进程权限能力失败",
        "ERR_MODULE_NO_ROOT" to "SDK 未取得本次操作所需的 Root 权限",
        "ERR_MODULE_CAP_ABILITY" to "设置进程权限能力失败",
        "ERR_MODULE_CRED_DANGER" to "进程凭据状态校验失败",
        "ERR_MODULE_INO" to "文件节点查询失败",
        "ERR_MODULE_DLOPEN" to "加载原生库失败",
        "ERR_MODULE_DLBLOB" to "加载原生数据块失败",
        "ERR_MODULE_DLSYM" to "解析原生库符号失败",
        "ERR_MODULE_PARSE_ZIP_FILE" to "解析模块压缩包失败",
        "ERR_MODULE_ELF_FILE_NOT_FOUND" to "未找到模块原生可执行文件",
        "ERR_MODULE_PARSE_NAME" to "解析模块名称失败",
        "ERR_MODULE_PARSE_ID32" to "解析模块标识失败",
        "ERR_MODULE_PARSE_VERSION" to "解析模块版本失败",
        "ERR_MODULE_PARSE_MIN_SDK" to "解析模块最低 SDK 版本失败",
        "ERR_MODULE_REJECT_INSTALL" to "SDK 拒绝了本次模块安装请求",
        "ERR_MODULE_REQUIRE_MIN_SDK" to "模块要求的最低 SDK 版本尚未满足",
        "ERR_MODULE_SDK_TOO_OLD" to "已安装 SDK 版本过旧",
        "ERR_MODULE_FILE_NOT_EXIST" to "目标文件不存在",
        "ERR_MODULE_CREATE_EMPTY_FILE" to "创建文件失败",
        "ERR_MODULE_OPEN_FILE" to "打开文件失败",
        "ERR_MODULE_WRITE_FILE" to "写入文件失败",
        "ERR_MODULE_READ_FILE" to "读取文件失败",
        "ERR_MODULE_DEL_FILE" to "删除文件失败",
        "ERR_MODULE_OPEN_DIR" to "打开目录失败",
        "ERR_MODULE_DEL_DIR" to "删除目录失败",
        "ERR_MODULE_CREATE_DIR" to "创建目录失败",
        "ERR_MODULE_SOCKET" to "建立通信套接字失败",
        "ERR_MODULE_MMAP" to "建立内存映射失败",
        "ERR_MODULE_FCNTL" to "文件描述符操作失败",
        "ERR_MODULE_PHY_ADDR" to "解析物理地址失败",
        "ERR_MODULE_OPEN_DEV_BLOCK" to "打开分区块设备失败",
        "ERR_MODULE_SU_LIST_NOT_FOUND" to "未找到超级用户授权列表",
        "ERR_MODULE_UID_PP_ADDR_NOT_FOUND" to "未找到用户权限数据地址",
        "ERR_MODULE_WEB_UI_LOADER_NOT_EXIST" to "未找到模块网页界面加载器",
        "ERR_MODULE_WEB_UI_SERVER_NOT_EXIST" to "未找到模块网页界面服务",
        "ERR_MODULE_WEB_UI_SERVER_RUNNING" to "模块网页界面服务已在运行",
        "ERR_MODULE_WEB_UI_SERVER_NOT_RUNNING" to "模块网页界面服务尚未运行",
        "ERR_MAPLESU_ENV_NOT_INSTALL" to "SDK 工作环境尚未准备完成",
        "ERR_SET_FILE_SELINUX" to "设置文件安全标签失败",
        "ERR_READ_CHILD_ERRCODE" to "读取子进程错误回执失败",
        "ERR_READ_CHILD_STRING" to "读取子进程文本失败",
        "ERR_READ_CHILD_INT" to "读取子进程整数数据失败",
        "ERR_READ_CHILD_DATA" to "读取子进程数据失败",
        "ERR_READ_CHILD_MAP_I_S" to "读取子进程映射数据失败",
        "ERR_READ_EOF" to "通信数据提前结束",
        "ERR_WRITE_SU_EXEC" to "写入超级用户执行程序失败",
        "ERR_WRITE_WEBUI_LOADER_EXEC" to "写入网页界面加载程序失败",
        "ERR_WRITE_AUTORUN_BOOSTRAP" to "写入自动启动入口失败",
        "ERR_NO_MEM" to "可用内存不足",
        "ERR_PID_NOT_FOUND" to "目标进程不存在",
    )
    private val sdkNames = sdkErrors.toMap() +
        ("ERR_MAPLESU_ENV_UNPREPARED" to "SDK 工作环境尚未准备完成")
    private val exact = mapOf(
        "ULTRA_KERNEL_GENERATE_CAVE_UNAVAILABLE" to "内核中满足用途与大小要求的补丁空间不足",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_INPUT" to "内核引导组件的分段输入或入口声明无效",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_CAPACITY" to "内核引导组件的分段空间或对齐不符合要求",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_TARGET" to "内核引导组件的分段跳转目标超出有效范围",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_INSTRUCTION" to "内核引导组件包含尚未支持的分段重定位指令",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_ADDRESS" to "内核引导组件的分段地址引用校验失败",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_UNLISTED_ENTRY" to "内核引导组件的间接调用入口缺少配套声明",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_OBJECT_SIZE" to "内核引导组件的完整数据对象超出可用代码空洞",
        "ULTRA_KERNEL_SUPPORT_FRAGMENT_CFI_PREFIX" to "内核引导组件的调用入口与类型前缀位置不匹配",
        "ULTRA_INIT_BOOT_RECOVERY_CHECKSUM" to "启动镜像中的恢复记录与当前 ramdisk 校验不一致",
        "ULTRA_INIT_BOOT_RECOVERY_MISSING" to "当前镜像含 SDK 文件，但缺少对应恢复记录",
        "ULTRA_INIT_BOOT_RECOVERY_TARGET" to "镜像恢复记录与保存的原始 ramdisk 不匹配",
        "SU_AUTH_APPLY_PENDING" to "授权决策已保存，正在完成应用",
        "SU_AUTH_REVISION_CHANGED" to "授权记录已被后续操作更新",
        "SU_AUTH_SCOPE_CHANGED" to "本次授权请求绑定的会话已变更",
        "ENVIRONMENT_NOT_RUNNING" to "模块运行环境尚未启动",
        "ULTRA_IDENTITY_UNAVAILABLE" to "模块运行身份读取失败",
        "SDK_REJECTED" to "SDK 返回模块网页启动失败",
        "PORT_MISSING" to "模块网页服务未返回有效端口",
        "PORT_NOT_LISTENING" to "模块网页端口尚未开始监听",
        "NOT_HTTP" to "模块端口返回的内容不是 HTTP",
        "ACTIVITY_UNRESOLVED" to "打开模块网页页面失败",
        "MODULE_ID_INVALID" to "模块标识格式无效",
        "MODULE_DISABLED" to "模块已停用",
        "PROXY_UNAVAILABLE" to "模块网页代理当前不可用",
        "WEBVIEW_ERROR" to "模块网页加载失败",
        "HTTP_STATUS" to "模块网页返回 HTTP 错误",
        "BLOCKED_INCOMPATIBLE" to "模块网页兼容性校验未通过",
        "ALREADY_RUNNING" to "模块网页服务已在运行",
        "TIMEOUT" to "模块网页启动等待超时",
        "KSU_FEATURE_SAVE_FAILED" to "当前设置已生效，但保存重启配置失败",
        "KSU_FEATURE_SAVE_UNKNOWN" to "当前设置已生效，重启配置保存结果尚未确认",
        "SDK_UPGRADE_FAILED" to "SDK 工作环境准备失败",
        "INSTALLER_PREPARE_FAILED" to "准备安装失败",
        "INSTALLER_SOURCE_FAILED" to "读取修补源镜像失败",
        "INSTALLER_PRODUCE_FAILED" to "生成修补镜像失败",
        "INSTALLER_VALIDATE_FAILED" to "修补镜像核对失败",
        "INSTALLER_BEFORE_COMMIT_FAILED" to "准备写入分区失败",
        "INSTALLER_COMMIT_FAILED" to "提交分区写入失败",
        "INSTALLER_SOURCE_READ_FAILED" to "读取修补源镜像失败",
        "INSTALLER_SOURCE_INVALID" to "目标分区镜像缺失、尺寸不符或启动镜像格式无效",
        "INSTALLER_DEVICE_READ_FAILED" to "读取分区失败",
        "INSTALLER_SNAPSHOT_WRITE_FAILED" to "保存分区镜像失败",
        "INSTALLER_STATE_DIRECTORY_FAILED" to "创建安装记录目录失败",
        "INSTALLER_TASK_CREATE_FAILED" to "创建安装任务失败",
        "INSTALLER_SERVICE_RESPONSE_INVALID" to "安装服务返回的数据无效",
        "ULTRA_INSTALL_BOOT_ID_UNAVAILABLE" to "读取本次启动标识失败",
        "SDK_UPGRADE_CONTINUATION_STORE_FAILED" to "保存 SDK 升级续接记录失败，请查询原任务状态",
        "ULTRA_KERNEL_GENERATE_STRUCT_OFFSET" to "目标内核结构布局解析或匹配失败",
        "BTF_ABI_VARIABLE_OBJECT_AMBIGUOUS" to "目标内核变量布局与配套声明不匹配",
        "INSTALLER_STOCK_SLOT_MISMATCH" to "备用槽原图与当前安装不匹配（槽位、分区尺寸、内核版本或镜像布局不同）",
        "INSTALLER_STOCK_SLOT_UNVERIFIED" to "备用槽镜像尚未通过原图验证",
        "INSTALLER_STOCK_BACKUP_UNAVAILABLE" to "未找到可用于本次恢复的原始镜像备份",
        "INSTALLER_STOCK_BACKUP_MISMATCH" to "原始镜像备份的内容、尺寸或摘要不匹配",
        "INSTALLER_UNPATCHED_SOURCE_UNAVAILABLE" to "当前槽和备用槽均未找到可用的未修补镜像，请选择原始 boot 或 init_boot 进行修补",
        "INSTALLER_STOCK_TARGETS_INVALID" to "原图恢复的目标分区无效",
        "INSTALLER_ROOT_REQUIRED" to "本次分区操作未取得 Root 授权",
        "INSTALLER_DEVICE_CHANGED" to "安装期间设备槽位、系统版本或内核发生变化",
        "INSTALLER_PARTITION_CHANGED" to "安装期间目标分区内容或身份发生变化",
        "INSTALLER_IMAGE_CHANGED" to "镜像内容与本次读取记录不一致",
        "INSTALLER_OPERATION_BUSY" to "另一项安装操作仍在执行",
        "INSTALLER_TASK_CONFLICT" to "同一安装任务的请求参数发生冲突",
        "INSTALLER_TRANSACTION_NOT_PREPARED" to "本次安装任务尚未完成准备",
        "INSTALLER_CANCELLATION_FAILED" to "安装任务的取消结果尚未确认，请查询原任务",
        "SDK_CREDENTIAL_SCOPE_CHANGED" to "操作期间 SDK 身份或会话已变更",
        "SDK_SESSION_CLOSED" to "本次 SDK 会话已结束",
        "EINPROGRESS" to "操作仍在处理中，请等待原任务回执",
        "PENDING" to "操作仍在处理中，请等待原任务回执",
        "EACCES" to "访问权限不足",
        "EPERM" to "操作权限不足",
        "ENOENT" to "目标文件或目录不存在",
        "EIO" to "读写发生错误",
        "EBUSY" to "目标资源正忙",
        "EINVAL" to "请求参数无效",
        "ENOSPC" to "存储空间不足",
        "ENOMEM" to "可用内存不足",
        "EOPNOTSUPP" to "当前实现尚未支持此操作",
        "ETIMEDOUT" to "操作等待超时",
        "ESTALE" to "本次请求所绑定的身份或数据已过期",
        "ECANCELED" to "操作已取消",
        "ESRCH" to "目标进程不存在", "EINTR" to "系统调用被中断", "ENXIO" to "目标设备或地址不存在",
        "E2BIG" to "参数列表过长", "ENOEXEC" to "可执行文件格式无效", "EBADF" to "文件描述符无效",
        "ECHILD" to "没有可等待的子进程", "EAGAIN" to "资源暂时不足，请稍后重试",
        "EFAULT" to "内存地址无效", "ENOTBLK" to "目标不是块设备", "EEXIST" to "目标文件已存在",
        "EXDEV" to "操作跨越了不同文件系统", "ENODEV" to "目标设备不存在", "ENOTDIR" to "目标不是目录",
        "EISDIR" to "目标是目录", "ENFILE" to "系统打开的文件过多", "EMFILE" to "本进程打开的文件过多",
        "ENOTTY" to "目标设备不支持此控制操作", "ETXTBSY" to "可执行文件正在使用",
        "EFBIG" to "文件尺寸超过限制", "ESPIPE" to "目标数据流不支持定位", "EROFS" to "目标文件系统为只读",
        "EMLINK" to "文件硬链接数量超过限制", "EPIPE" to "通信管道已断开", "EDOM" to "数值参数超出定义域",
        "ERANGE" to "数值超出表示范围", "EDEADLK" to "系统检测到资源死锁", "ENAMETOOLONG" to "路径或文件名过长",
        "ENOLCK" to "文件锁资源不足", "ENOSYS" to "系统尚未实现此调用", "ENOTEMPTY" to "目标目录非空",
        "ELOOP" to "符号链接解析出现循环", "ENOMSG" to "没有匹配的消息", "EIDRM" to "目标通信对象已移除",
        "ECHRNG" to "通信通道编号超出范围", "EL2NSYNC" to "底层链路尚未同步", "EL3HLT" to "底层链路已停止",
        "EL3RST" to "底层链路已重置", "ELNRNG" to "链路编号超出范围", "EUNATCH" to "协议驱动尚未连接",
        "ENOCSI" to "所需控制接口不存在", "EL2HLT" to "底层链路已停止", "EBADE" to "数据交换描述无效",
        "EBADR" to "请求描述符无效", "EXFULL" to "数据交换表已满", "ENOANO" to "所需系统节点不存在",
        "EBADRQC" to "请求代码无效", "EBADSLT" to "目标槽位无效", "EBFONT" to "字体文件格式无效",
        "ENOSTR" to "目标不是流设备", "ENODATA" to "没有可读取的数据", "ETIME" to "系统定时器已到期",
        "ENOSR" to "流处理资源不足", "ENONET" to "目标设备未连接网络", "ENOPKG" to "所需软件组件尚未安装",
        "EREMOTE" to "目标对象位于远端", "ENOLINK" to "通信链路已断开", "EADV" to "远端发布操作失败",
        "ESRMNT" to "远端挂载操作失败", "ECOMM" to "发送数据时通信失败", "EPROTO" to "通信协议回执无效",
        "EMULTIHOP" to "通信路径需要多级转发", "EDOTDOT" to "远端文件系统状态无效",
        "EBADMSG" to "收到的消息格式无效", "EOVERFLOW" to "数据超出目标类型的表示范围",
        "ENOTUNIQ" to "网络名称存在冲突", "EBADFD" to "文件描述符状态无效", "EREMCHG" to "远端地址已变更",
        "ELIBACC" to "访问所需共享库失败", "ELIBBAD" to "共享库格式损坏", "ELIBSCN" to "共享库段格式无效",
        "ELIBMAX" to "加载的共享库数量超过限制", "ELIBEXEC" to "共享库不支持直接执行",
        "EILSEQ" to "文本编码序列无效", "ERESTART" to "系统调用需要续接", "ESTRPIPE" to "流管道状态无效",
        "EUSERS" to "用户数量超过限制", "ENOTSOCK" to "目标不是通信套接字", "EDESTADDRREQ" to "缺少通信目标地址",
        "EMSGSIZE" to "通信消息过大", "EPROTOTYPE" to "套接字与协议类型不匹配",
        "ENOPROTOOPT" to "协议选项不存在", "EPROTONOSUPPORT" to "系统不支持此通信协议",
        "ESOCKTNOSUPPORT" to "系统不支持此套接字类型", "EPFNOSUPPORT" to "系统不支持此协议族",
        "EAFNOSUPPORT" to "系统不支持此地址类型", "EADDRINUSE" to "通信地址或端口已被占用",
        "EADDRNOTAVAIL" to "所需通信地址当前不可用", "ENETDOWN" to "网络接口已停止",
        "ENETUNREACH" to "目标网络不可达", "ENETRESET" to "网络连接已重置",
        "ECONNABORTED" to "通信连接已中止", "ECONNRESET" to "对端重置了连接", "ENOBUFS" to "通信缓冲区不足",
        "EISCONN" to "通信连接已经建立", "ENOTCONN" to "通信连接尚未建立", "ESHUTDOWN" to "通信连接已关闭",
        "ETOOMANYREFS" to "资源引用数量超过限制", "ECONNREFUSED" to "对端拒绝建立连接",
        "EHOSTDOWN" to "目标主机当前离线", "EHOSTUNREACH" to "目标主机不可达",
        "EALREADY" to "同一操作仍在执行，请等待原任务回执", "EUCLEAN" to "文件系统数据需要检查",
        "ENOTNAM" to "目标不是所需的命名对象", "ENAVAIL" to "所需命名服务当前不可用",
        "EISNAM" to "目标是命名类型文件", "EREMOTEIO" to "远端数据读写失败", "EDQUOT" to "存储配额已用尽",
        "ENOMEDIUM" to "目标存储介质不存在", "EMEDIUMTYPE" to "存储介质类型不匹配",
        "ENOKEY" to "所需密钥不存在", "EKEYEXPIRED" to "所需密钥已过期", "EKEYREVOKED" to "所需密钥已撤销",
        "EKEYREJECTED" to "密钥校验未通过", "EOWNERDEAD" to "资源原持有进程已结束",
        "ENOTRECOVERABLE" to "资源状态恢复失败", "ERFKILL" to "无线功能已被系统开关关闭",
        "EHWPOISON" to "硬件报告内存数据损坏",
        "INVALID_SOURCE" to "模块来源地址无效",
        "SIGNATURE_INVALID" to "模块目录签名验证失败",
        "CATALOG_INVALID" to "模块目录内容无效",
        "CACHE_INVALID" to "模块目录缓存无效",
        "DOWNLOAD_INTEGRITY" to "下载文件的尺寸或摘要验证失败",
        "MODULE_UNAVAILABLE" to "所选模块当前不可用",
    )
    private val errno = mapOf(
        1 to "EPERM", 2 to "ENOENT", 3 to "ESRCH", 4 to "EINTR", 5 to "EIO", 6 to "ENXIO",
        7 to "E2BIG", 8 to "ENOEXEC", 9 to "EBADF", 10 to "ECHILD", 11 to "EAGAIN", 12 to "ENOMEM",
        13 to "EACCES", 14 to "EFAULT", 15 to "ENOTBLK", 16 to "EBUSY", 17 to "EEXIST", 18 to "EXDEV",
        19 to "ENODEV", 20 to "ENOTDIR", 21 to "EISDIR", 22 to "EINVAL", 23 to "ENFILE", 24 to "EMFILE",
        25 to "ENOTTY", 26 to "ETXTBSY", 27 to "EFBIG", 28 to "ENOSPC", 29 to "ESPIPE", 30 to "EROFS",
        31 to "EMLINK", 32 to "EPIPE", 33 to "EDOM", 34 to "ERANGE", 35 to "EDEADLK", 36 to "ENAMETOOLONG",
        37 to "ENOLCK", 38 to "ENOSYS", 39 to "ENOTEMPTY", 40 to "ELOOP", 42 to "ENOMSG", 43 to "EIDRM",
        44 to "ECHRNG", 45 to "EL2NSYNC", 46 to "EL3HLT", 47 to "EL3RST", 48 to "ELNRNG", 49 to "EUNATCH",
        50 to "ENOCSI", 51 to "EL2HLT", 52 to "EBADE", 53 to "EBADR", 54 to "EXFULL", 55 to "ENOANO",
        56 to "EBADRQC", 57 to "EBADSLT", 59 to "EBFONT", 60 to "ENOSTR", 61 to "ENODATA", 62 to "ETIME",
        63 to "ENOSR", 64 to "ENONET", 65 to "ENOPKG", 66 to "EREMOTE", 67 to "ENOLINK", 68 to "EADV",
        69 to "ESRMNT", 70 to "ECOMM", 71 to "EPROTO", 72 to "EMULTIHOP", 73 to "EDOTDOT", 74 to "EBADMSG",
        75 to "EOVERFLOW", 76 to "ENOTUNIQ", 77 to "EBADFD", 78 to "EREMCHG", 79 to "ELIBACC", 80 to "ELIBBAD",
        81 to "ELIBSCN", 82 to "ELIBMAX", 83 to "ELIBEXEC", 84 to "EILSEQ", 85 to "ERESTART", 86 to "ESTRPIPE",
        87 to "EUSERS", 88 to "ENOTSOCK", 89 to "EDESTADDRREQ", 90 to "EMSGSIZE", 91 to "EPROTOTYPE",
        92 to "ENOPROTOOPT", 93 to "EPROTONOSUPPORT", 94 to "ESOCKTNOSUPPORT", 95 to "EOPNOTSUPP",
        96 to "EPFNOSUPPORT", 97 to "EAFNOSUPPORT", 98 to "EADDRINUSE", 99 to "EADDRNOTAVAIL", 100 to "ENETDOWN",
        101 to "ENETUNREACH", 102 to "ENETRESET", 103 to "ECONNABORTED", 104 to "ECONNRESET", 105 to "ENOBUFS",
        106 to "EISCONN", 107 to "ENOTCONN", 108 to "ESHUTDOWN", 109 to "ETOOMANYREFS", 110 to "ETIMEDOUT",
        111 to "ECONNREFUSED", 112 to "EHOSTDOWN", 113 to "EHOSTUNREACH", 114 to "EALREADY", 115 to "EINPROGRESS",
        116 to "ESTALE", 117 to "EUCLEAN", 118 to "ENOTNAM", 119 to "ENAVAIL", 120 to "EISNAM", 121 to "EREMOTEIO",
        122 to "EDQUOT", 123 to "ENOMEDIUM", 124 to "EMEDIUMTYPE", 125 to "ECANCELED", 126 to "ENOKEY",
        127 to "EKEYEXPIRED", 128 to "EKEYREVOKED", 129 to "EKEYREJECTED", 130 to "EOWNERDEAD",
        131 to "ENOTRECOVERABLE", 132 to "ERFKILL", 133 to "EHWPOISON",
    )
    private val states = mapOf(
        "REBOOT_REQUIRED" to "操作已完成，需要重启",
        "REBOOT_REQUESTED" to "已请求重启",
        "BOOT_IMAGE_VERIFIED" to "启动镜像验证完成",
        "BOOT_VERIFIED" to "启动验证完成",
        "CATALOG_COMMITTED" to "模块记录已保存",
        "HOST_COMMITTED_CATALOG_PENDING" to "模块已提交，正在完成记录",
    )
    private val families = listOf(
        "ULTRA_KERNEL_" to "内核修补", "ULTRA_INIT_" to "启动镜像修补", "ULTRA_ENV_" to "SDK 工作环境",
        "LENOVO_AVB_" to "镜像签名", "VR_BOOTSTRAP_" to "Root 服务启动", "MODE_SWITCH_" to "模式切换",
        "INSTALLER_" to "安装", "BASELINE_" to "原图基线", "SWITCH_" to "模式切换",
        "RECOVERY_" to "恢复", "MIGRATION_" to "迁移", "MOVE_" to "数据迁移",
        "HIDDEN_" to "隐藏", "HOST_" to "寄生宿主", "LITE_HIDDEN_" to "寄生隐藏",
        "SU_AUTH_" to "超级用户授权", "SU_STORE_" to "授权记录", "SU_TRANSPORT_" to "授权通道",
        "SUPERUSER_" to "超级用户授权", "PROFILE_" to "授权配置", "SDK_" to "SDK",
        "MODULE_" to "模块", "WEBUI_" to "模块网页界面", "MARKET_" to "模块市场",
        "KSU_" to "Normal 模式", "PRODUCE_" to "镜像构建", "MAPLESU_" to "JellySU",
    )
    private val reasons = listOf(
        "SESSION_CLOSED" to "本次会话已结束", "QUARANTINED" to "本次会话已隔离",
        "COMMIT_UNKNOWN" to "提交结果尚未确认，请查询原任务", "RECEIPT_UNKNOWN" to "操作回执尚未确认",
        "SCOPE_CHANGED" to "本次请求绑定的会话已变更", "IDENTITY_CHANGED" to "本次请求绑定的身份已变更",
        "CONTEXT_CHANGED" to "本次请求的执行环境已变更", "READBACK_FAILED" to "操作后的实际读回失败",
        "CHECKSUM" to "数据完整性校验失败",
        "ROLLBACK_FAILED" to "恢复安装前状态失败", "HASH_MISMATCH" to "文件摘要不匹配",
        "VERSION_MISMATCH" to "实际版本与所需版本不匹配", "NOT_INSTALLED" to "所需组件尚未安装",
        "NOT_FOUND" to "未找到所需数据或组件", "TIMEOUT" to "操作等待超时",
        "CANCELLED" to "操作已取消", "CANCELED" to "操作已取消", "INTERRUPTED" to "操作已中断",
        "EINPROGRESS" to "操作仍在处理中，请等待原任务回执", "PENDING" to "操作仍在处理中，请等待原任务回执",
        "UNKNOWN" to "操作结果尚未确认", "BUSY" to "另一项操作仍在执行",
        "UNSUPPORTED" to "当前实现尚未支持此操作", "UNAVAILABLE" to "所需数据或组件当前不可用",
        "UNVERIFIED" to "所需数据尚未通过验证", "MISMATCH" to "实际数据与预期不一致",
        "INVALID" to "参数或数据格式无效", "REQUIRED" to "缺少本次操作所需的数据或条件",
        "DENIED" to "本次请求被拒绝", "FAILED" to "操作执行失败",
    )
    private val codes = Regex("(?<![A-Za-z0-9_])(?:SDK_ERROR_-?[0-9]+|[A-Z][A-Z0-9]*(?:_[A-Za-z0-9]+)+|" +
        errno.values.joinToString("|") + "|" + exact.keys.filter { '_' !in it }.joinToString("|", transform = Regex::escape) + "|PENDING|-19[0-9]{3}|-20000)(?![A-Za-z0-9_])")
    private val errnoField = Regex("(?i)\\berrno\\s*[=:]\\s*(-?[0-9]+)\\b")

    fun description(code: String): String {
        states[code]?.let { return it }
        exact[code]?.let { return it }
        if (code.startsWith("ULTRA_KERNEL_CLAIM_LAYOUT_")) return "内核工作队列布局配套校验失败"
        sdkNames[code]?.let { return it }
        val number = code.removePrefix("SDK_ERROR_").toIntOrNull()
        if (number != null) {
            sdkErrors.getOrNull(number + 20000)?.second?.let { return it }
            return "操作返回错误，具体原因请查看日志"
        }
        val family = families.firstOrNull { code.startsWith(it.first) }?.second
        val reason = reasons.firstOrNull { code == it.first || code.endsWith("_" + it.first) }?.second
        return listOfNotNull(family, reason ?: "操作返回状态，具体原因请查看日志").joinToString("：")
    }

    fun format(code: String): String = "${description(code)}（原始码：$code）"

    /** The banner owns one reason; raw codes and the complete receipt have separate places. */
    fun summary(code: String, detail: String): String {
        val number = errnoField.find(detail)?.groupValues?.get(1)?.toIntOrNull()
        val systemReason = number?.let { errno[kotlin.math.abs(it)] }?.let(::description)
        return description(code) + when {
            systemReason != null && systemReason != description(code) -> "：$systemReason（errno=$number）"
            number != null -> "（errno=$number）"
            else -> ""
        }
    }

    /** Only known errors/states or an explicit error field may be expanded, never arbitrary IDs. */
    private fun translatable(code: String, prefix: String): Boolean =
        code in exact || code in states || code in sdkNames || code.startsWith("ULTRA_KERNEL_CLAIM_LAYOUT_") ||
            code.removePrefix("SDK_ERROR_").toIntOrNull() != null ||
            families.any { code.startsWith(it.first) } && reasons.any {
                code.endsWith("_" + it.first) || code.endsWith("_FAILURE")
            } || Regex("(?i)(?:code|sdkError|errorCode|error)\\s*[=:]\\s*$").containsMatchIn(prefix)

    fun localize(detail: String): String {
        val marker = "（原始码："
        val reasonsShown = mutableSetOf<String>()
        val explained = codes.replace(detail) { match ->
            val before = detail.getOrNull(match.range.first - 1)
            val after = detail.getOrNull(match.range.last + 1)
            val alreadyExplained = detail.regionMatches(match.range.first - marker.length, marker, 0, marker.length)
            if (alreadyExplained) {
                reasonsShown += description(match.value)
                match.value
            } else if (before in listOf('/', '\\', '.') || after in listOf('/', '\\', '.') ||
                !translatable(match.value, detail.substring(0, match.range.first).takeLast(48))) match.value
            else {
                val reason = description(match.value)
                if (reasonsShown.add(reason)) format(match.value) else "（原始码：${match.value}）"
            }
        }
        return errnoField.replace(explained) { match ->
            val name = match.groupValues[1].toIntOrNull()?.let { errno[kotlin.math.abs(it)] }
            val end = match.range.last + 1
            if (name == null || explained.getOrNull(end) == '（' || !reasonsShown.add(description(name))) match.value
            else "${match.value}（${description(name)}）"
        }
    }
}
