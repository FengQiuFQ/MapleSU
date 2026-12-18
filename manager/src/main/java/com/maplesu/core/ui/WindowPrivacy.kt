package com.maplesu.core.ui

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import com.maplesu.core.R

private fun Context.windowPrefs() = getSharedPreferences("maplesu_window_privacy", Context.MODE_PRIVATE)

internal enum class WindowPrivacy(val key: String, val title: Int, val summary: Int, val minApi: Int) {
    OVERLAYS("block_overlays", R.string.block_overlays, R.string.block_overlays_summary, 31),
    RECENTS("private_recents", R.string.private_recents, R.string.private_recents_summary, 33),
    SCREEN_GUARD("block_capture", R.string.block_capture, R.string.block_capture_summary, 31);

    @Composable
    fun Row(content: @Composable (Boolean, (Boolean) -> Unit) -> Unit) {
        val prefs = LocalContext.current.windowPrefs()
        var enabled by remember(prefs, key) { mutableStateOf(prefs.getBoolean(key, false)) }
        content(enabled) { value ->
            prefs.edit().putBoolean(key, value).apply()
            enabled = value
        }
    }
}

internal val windowPrivacyOptions = WindowPrivacy.entries.filter { Build.VERSION.SDK_INT >= it.minApi }

internal fun ComponentActivity.observeWindowPrivacy() {
    if (windowPrivacyOptions.isEmpty()) return
    val prefs = windowPrefs()
    fun refresh() {
        val screenGuard = prefs.getBoolean(WindowPrivacy.SCREEN_GUARD.key, false)
        if (screenGuard) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        if (Build.VERSION.SDK_INT >= 31) {
            window.setHideOverlayWindows(prefs.getBoolean(WindowPrivacy.OVERLAYS.key, false))
        }
        if (Build.VERSION.SDK_INT >= 33) {
            setRecentsScreenshotEnabled(!screenGuard && !prefs.getBoolean(WindowPrivacy.RECENTS.key, false))
        }
    }
    lifecycle.addObserver(object : DefaultLifecycleObserver {
        private val listener = SharedPreferences.OnSharedPreferenceChangeListener { _, _ -> refresh() }

        override fun onStart(owner: LifecycleOwner) {
            prefs.registerOnSharedPreferenceChangeListener(listener)
            refresh()
        }

        override fun onStop(owner: LifecycleOwner) {
            prefs.unregisterOnSharedPreferenceChangeListener(listener)
        }
    })
}
