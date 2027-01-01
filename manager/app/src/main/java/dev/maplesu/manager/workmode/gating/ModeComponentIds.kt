package dev.maplesu.manager.workmode.gating

/**
 * 门控点稳定 id 常量表。**禁止**用类名（混淆后会变），**禁止**中文。
 * 新增门控点必须同时加到本表与 04 §1.9 的 component 表。
 */
object ModeComponentIds {
    // L1 Application
    const val APP_ULTRA_AUTOPAIR = "app.pro_autopair"
    const val APP_CRASH_SHELL = "app.crash_shell"
    const val APP_INSTALLER_RETIRE = "app.installer_retire"
    const val APP_MODE_BOOTSTRAP = "app.mode_bootstrap"

    // L2 Activity
    const val MAIN_INSTALL = "main.install"
    const val MAIN_LAUNCHER_ALIAS = "main.launcher_alias"
    const val MAIN_WALLPAPER_SEED = "main.wallpaper_seed"

    // L3 receivers/services/providers
    const val RECEIVER_MODE_BOOT = "receiver.mode_boot"
    const val RECEIVER_LITE_MODULE_BOOT = "receiver.lite_module_boot"
    const val SERVICE_LITE_MODULE_BOOT = "service.lite_module_boot"
    const val RECEIVER_MAGICA_BOOT = "receiver.magica_boot"
    const val SERVICE_MAGICA = "service.magica"
    const val SERVICE_NATIVE_SU_BROKER = "service.native_su_broker"
    const val PROVIDER_NATIVE_SU_DIR = "provider.native_su_dir"

    // L0 facade
    const val NATIVES_IS_MANAGER = "natives.is_manager"

    // UI
    const val UI_INSTALL_ROOT_SESSION = "ui.install.root_session"
    const val UI_WORKMODE_ENTRY = "ui.workmode.entry"
    const val UI_WORKMODE_SWITCH = "ui.workmode.switch"
    const val UI_SETTINGS_KSU_ROWS = "ui.settings.ksu_rows"

    /** 受 ModeComponentSwitcher 管控的组件（Manifest 里的类名）。 */
    const val COMPONENT_MAGICA_SERVICE = "com.maplesu.core.magica.MagicaService"
    const val COMPONENT_MAGICA_BOOT_RECEIVER = "com.maplesu.core.magica.BootCompletedReceiver"
    const val COMPONENT_LITE_MODULE_BOOT_RECEIVER = "dev.maplesu.manager.modules.LiteModuleBootReceiver"
    const val COMPONENT_LITE_MODULE_BOOT_SERVICE = "dev.maplesu.manager.modules.LiteModuleBootService"
    const val COMPONENT_NATIVE_SU_DIRECTORY_PROVIDER = "dev.maplesu.manager.runtime.NativeSuDirectoryProvider"
    const val COMPONENT_NATIVE_SU_BROKER_SERVICE = "dev.maplesu.manager.runtime.NativeSuBrokerService"
    const val COMPONENT_HOOK_SU_KEEPER_SERVICE = "dev.maplesu.manager.runtime.HookSuKeeperService"

    /** B（KSU）下必须禁用的 A 专属组件；A 下不主动 enable（防误开用户手动禁用的组件）。 */
    val KSU_DISABLED_COMPONENTS: List<String> = listOf(
        COMPONENT_MAGICA_SERVICE,
        COMPONENT_MAGICA_BOOT_RECEIVER,
        COMPONENT_LITE_MODULE_BOOT_RECEIVER,
        COMPONENT_LITE_MODULE_BOOT_SERVICE,
        COMPONENT_NATIVE_SU_DIRECTORY_PROVIDER,
        COMPONENT_NATIVE_SU_BROKER_SERVICE,
        COMPONENT_HOOK_SU_KEEPER_SERVICE,
    )

    /** 切回 Ultra (LITE) 时必须从 KSU 的 DISABLED 恢复为 Manifest 默认态的组件（不含用户自控的 Magica）。 */
    val LITE_RESTORED_COMPONENTS: List<String> = listOf(
        COMPONENT_LITE_MODULE_BOOT_RECEIVER,
        COMPONENT_LITE_MODULE_BOOT_SERVICE,
        COMPONENT_NATIVE_SU_DIRECTORY_PROVIDER,
        COMPONENT_NATIVE_SU_BROKER_SERVICE,
        COMPONENT_HOOK_SU_KEEPER_SERVICE,
    )
}
