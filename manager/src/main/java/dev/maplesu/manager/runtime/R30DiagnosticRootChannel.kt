package dev.maplesu.manager.runtime

import android.content.Context
import android.util.Log
import com.maplesu.core.BuildConfig
import dev.maplesu.manager.jailbreak.DirtyfragAttempt
import dev.maplesu.manager.jailbreak.JailbreakStatus
import java.io.File

/**
 * DEBUG-ONLY device diagnostic channel for the r30 jailbreak-permission work.
 *
 * It is deliberately file-activated and compiled only into debug builds:
 * while the current boot carries an armed temporary-jailbreak Hook gate, the
 * app executes one root script dropped into its own private directory and
 * writes the raw receipt back. This exists so the kernel-side Owner-protocol
 * experiments (module loading, dmesg, receipt probes) can be driven on the
 * real device without adding any release surface.
 *
 * Nothing here runs without an armed gate: [HookRootExecutor.run] is
 * fail-closed on the current attempt/boot binding, so an ordinary or
 * unauthorized app can never use this path.
 */
internal object R30DiagnosticRootChannel {
    private const val TAG = "MapleSUDiagRoot"
    private const val SCRIPT = "r30-root-script.sh"
    private const val OUTPUT = "r30-root-out.txt"
    private const val DONE = "r30-root-script.done"
    private const val POLL_MILLIS = 1_500L

    @Volatile
    private var started = false

    fun start(context: Context) {
        if (!BuildConfig.DEBUG) return
        if (started) return
        started = true
        val app = context.applicationContext
        Thread({ loop(app) }, "msu-r30-diag-root").apply { isDaemon = true }.start()
    }

    private fun loop(app: Context) {
        val script = File(app.filesDir, SCRIPT)
        val output = File(app.filesDir, OUTPUT)
        val done = File(app.filesDir, DONE)
        while (true) {
            try {
                if (script.isFile && script.length() > 0) {
                    val body = script.readText()
                    val at = System.currentTimeMillis()
                    val status = runCatching { JailbreakStatus.read(app) }.getOrNull()
                    val gate = status?.let { current ->
                        runCatching {
                            SuGate.read(app, current.attemptId, DirtyfragAttempt.readBootId())
                        }.getOrNull()
                    }
                    val hook = HookRootExecutor.production(app)
                    val result = if (hook.available()) {
                        hook.run(body)
                    } else {
                        RootExecResult(
                            RootBackend.NONE, -1, "",
                            "DIAG_GATE_UNAVAILABLE:stage=${status?.stage}:attempt=${status?.attemptId}",
                        )
                    }
                    output.writeText(
                        buildString {
                            appendLine("at=$at")
                            appendLine("stage=${status?.stage}")
                            appendLine("attempt=${status?.attemptId}")
                            appendLine("gate=${gate?.armed}")
                            appendLine("code=${result.code}")
                            appendLine("--- stdout ---")
                            appendLine(result.output)
                            appendLine("--- stderr/detail ---")
                            appendLine(result.detail)
                        },
                    )
                    if (!script.renameTo(done)) script.delete()
                }
            } catch (error: Throwable) {
                runCatching {
                    output.writeText("DIAG_ERROR:${error.javaClass.simpleName}:${error.message}")
                }
                Log.w(TAG, "diagnostic root channel step failed", error)
            }
            try {
                Thread.sleep(POLL_MILLIS)
            } catch (_: InterruptedException) {
                return
            }
        }
    }
}
