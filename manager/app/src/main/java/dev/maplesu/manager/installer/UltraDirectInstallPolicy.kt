package dev.maplesu.manager.installer

import dev.maplesu.manager.workmode.WorkMode

/** Preserve modules for the current Ultra installation; migrations retain the user's choice. */
internal object UltraDirectInstallPolicy {
    fun requiresModuleChoice(target: InstallTargetMode, activeMode: WorkMode?): Boolean =
        target == InstallTargetMode.ULTRA && activeMode != WorkMode.LITE
}
