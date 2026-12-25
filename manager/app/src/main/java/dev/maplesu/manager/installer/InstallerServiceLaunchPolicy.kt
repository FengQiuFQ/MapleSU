package dev.maplesu.manager.installer

import dev.maplesu.manager.workmode.WorkMode

/** Installation uses the granted standard SU transport independently of its target mode. */
internal enum class InstallerServiceLaunchRoute { ROOT_EXEC, HOOK, SHELL }

@Suppress("UNUSED_PARAMETER")
internal fun installerServiceLaunchRoute(
    active: WorkMode?,
    target: InstallTargetMode?,
    hookAvailable: Boolean,
    verifiedUltraIdentity: Boolean = false,
): InstallerServiceLaunchRoute = when {
    // A selected destination says nothing about the currently running root provider.
    target != null -> InstallerServiceLaunchRoute.SHELL
    verifiedUltraIdentity -> InstallerServiceLaunchRoute.ROOT_EXEC
    active == WorkMode.LITE -> InstallerServiceLaunchRoute.ROOT_EXEC
    else -> InstallerServiceLaunchRoute.SHELL
}
