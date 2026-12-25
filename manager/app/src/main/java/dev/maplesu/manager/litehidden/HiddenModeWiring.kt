package dev.maplesu.manager.litehidden

import android.content.Context
import android.util.Log
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * 启动接线：按 [ModeRuntime.active] 决定是否把生产后端装进 [HiddenModeBackends.current]。
 *
 * 两条铁律：
 * - **未就绪就保持 null**：模式未判定 → 不装（UI 得到 BACKEND_UNAVAILABLE，不假装可用）；
 * - **不支持就保持 null**：装配失败（缺 loader / 拿不到 APK 路径/版本号）→ 不装，并清空旧值。
 *
 * 模式在 `Application.onCreate` 之后才由 `ModeBootstrap` 异步判定，因此这里做**有界等待**
 * （挂起等待，最多 10s），绝不在主线程等 root、也绝不默认 LITE。
 */
object HiddenModeWiring {

    private const val TAG = "MapleSUHidden"
    private const val WAIT_MS = 10_000L
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var watcherJob: Job? = null

    @Volatile
    private var watcherStarted = false

    /** Application 启动时调用一次：已判定则立即装配，否则有界后台等待。 */
    fun installOnStartup(context: Context) {
        val app = context.applicationContext
        HiddenModeBackends.ensureProvider = {
            if (installNow(app)) HiddenModeBackends.current else null
        }
        if (ModeRuntime.active != null) {
            installNow(app)
            return
        }
        if (watcherStarted) return
        watcherStarted = true
        watcherJob = scope.launch {
            if (ModeRuntime.awaitActivated(WAIT_MS) != null) {
                installNow(app)
            } else {
                Log.i(TAG, "hidden backend unavailable: mode unresolved after ${WAIT_MS}ms")
            }
        }
    }

    /** 立即装配（模式已判定时）。返回是否真的装上了。 */
    fun installNow(context: Context): Boolean {
        val mode = ModeRuntime.active
        if (mode != WorkMode.LITE && mode != WorkMode.KSU) {
            HiddenModeBackends.current = null
            return false
        }
        val backend = runCatching { ProductionHiddenEnv.create(context) }.getOrNull()
        if (backend == null) {
            HiddenModeBackends.current = null
            Log.w(TAG, "hidden backend unavailable mode=${mode.suffix}")
            return false
        }
        HiddenModeBackends.current = backend
        Log.i(TAG, "hidden backend installed mode=${mode.suffix}")
        return true
    }

    /** 模式切换/进程重启路径上的显式清理（fail-closed，不沿用旧后端）。 */
    fun uninstall() {
        HiddenModeBackends.current = null
    }

    internal fun resetForTest() {
        HiddenModeBackends.current = null
        HiddenModeBackends.ensureProvider = null
        watcherJob?.cancel()
        watcherJob = null
        watcherStarted = false
    }
}
