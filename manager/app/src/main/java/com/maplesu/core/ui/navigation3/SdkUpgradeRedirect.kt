package com.maplesu.core.ui.navigation3

import android.content.Intent
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.maplesu.core.ui.MainActivity
import dev.maplesu.manager.runtime.ultra.UltraSdkUpgradeRequirement
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

internal fun ComponentActivity.redirectToSdkUpgrade(): Boolean {
    if (UltraSdkUpgradeRequirement.current() == null) return false
    startActivity(Intent(this, MainActivity::class.java).addFlags(
        Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP,
    ))
    finish()
    return true
}

/** Close an already open interactive WebUI when a real older SDK is observed. */
internal fun ComponentActivity.observeSdkUpgradeRequirement(): Boolean {
    if (redirectToSdkUpgrade()) return true
    lifecycleScope.launch {
        UltraSdkUpgradeRequirement.state.first { UltraSdkUpgradeRequirement.current() != null }
        redirectToSdkUpgrade()
    }
    return false
}
