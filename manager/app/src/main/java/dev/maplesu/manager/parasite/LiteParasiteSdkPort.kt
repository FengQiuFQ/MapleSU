package dev.maplesu.manager.parasite

import dev.maplesu.manager.workmode.WorkMode

/**
 * 模式端口选择：明确 KSU 使用对应模式的不可用端口，其余直接调用当前 Ultra SDK。
 * 模式观察尚未完成时，由实际 SDK 回执决定结果。当前调用任务身份由 SDK 核验，不启动旧凭据 CLI。
 */
fun selectProductionParasitePort(
    mode: WorkMode?,
    litePort: () -> ParasiteSdkPort,
    unavailablePort: () -> ParasiteSdkPort = { UnavailableParasiteSdkPort(UltraAvailability.RUNNING) },
): ParasiteSdkPort = if (mode == WorkMode.KSU) unavailablePort() else litePort()
