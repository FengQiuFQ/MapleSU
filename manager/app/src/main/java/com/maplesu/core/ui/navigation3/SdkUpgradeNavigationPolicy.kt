package com.maplesu.core.ui.navigation3

import com.maplesu.core.ui.screen.flash.FlashIt
import top.yukonga.miuix.kmp.nav.core.NavKey

/** Keep the upgrade's image preparation and transaction recovery reachable. */
internal object SdkUpgradeNavigationPolicy {
    fun allows(route: NavKey?): Boolean = when (route) {
        Route.Main, Route.Home, Route.Install -> true
        is Route.Flash -> route.flashIt is FlashIt.FlashBoot || route.flashIt is FlashIt.DownloadBoot
        is Route.Recovery -> true
        else -> false
    }
}
