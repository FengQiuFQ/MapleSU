package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.compat.ultraPreferences

import android.content.Context
import dev.maplesu.manager.runtime.SU_AUTH_LOCK_DEADLINE_EXCEEDED
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.workmode.superuser.LiteImplantQuiesceGate
import dev.maplesu.manager.workmode.ui.WorkModeSwitchSession
import dev.maplesu.manager.runtime.withPageDeadline
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.workmode.ModeRuntime

/** Explicit startup work only; environment/page probes remain read-only. */
internal object UltraIdleEnvironmentRecovery {
    private const val PREFS = "ultra-idle-recovery"
    private const val SUBMITTED = "submittedBoot"
    private const val COMPLETED = "completedBootId"
    private val unsubmittedGuard = UltraKnownUnsubmittedGuard("IDLE_GUARD_CLEAR_FAILED")

    fun ensure(context: Context, bootId: String): UltraEnvironmentAutoSetup.Result? =
        ensure(context, bootId) { true }

    internal fun ensure(context: Context, bootId: String,
                        isCurrent: () -> Boolean): UltraEnvironmentAutoSetup.Result? {
        val activation = ModeRuntime.activation
        val deadline = PageReadDeadline.currentNanos()
        val sourceCurrent = UltraRootKeyStore.captureOwnerMarker(context)
        fun lifecycleCurrent(): Boolean {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            return isCurrent() && !Thread.currentThread().isInterrupted && ModeRuntime.activation === activation &&
                (observedBoot == null || observedBoot == bootId) &&
                (deadline == null || deadline - System.nanoTime() > 0) && sourceCurrent() &&
                ModeRuntime.active != WorkMode.KSU && !LiteImplantQuiesceGate.isBlocked() &&
                !WorkModeSwitchSession.executing && !UltraRootKeyStore.isSuspended(context)
        }
        return environmentActionOnWorker {
            environmentUpgradeTransactionLock.withPageDeadline(onUnavailable = { code ->
                UltraEnvironmentAutoSetup.Result(false, false,
                    if (code == SU_AUTH_LOCK_DEADLINE_EXCEEDED) "IDLE_QUEUE_DEADLINE_EXCEEDED"
                    else "IDLE_QUEUE_INTERRUPTED")
            }) {
                if (!lifecycleCurrent()) UltraEnvironmentAutoSetup.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
                else ensureExclusive(context, bootId, ::lifecycleCurrent)
            }
        }
    }

    internal fun pendingSubmissionThisBoot(context: Context): Boolean {
        val bootId = UltraEnvironmentAutoSetup.currentBootId() ?: return false
        val saved = context.ultraPreferences(PREFS, Context.MODE_PRIVATE).all
        return saved[SUBMITTED] == bootId
    }

    internal fun submittedThisBoot(context: Context): Boolean {
        val bootId = UltraEnvironmentAutoSetup.currentBootId() ?: return false
        val saved = context.ultraPreferences(PREFS, Context.MODE_PRIVATE).all
        return saved[SUBMITTED] == bootId || saved[COMPLETED] == bootId
    }

    internal fun submittedBoot(context: Context): String? =
        context.ultraPreferences(PREFS, Context.MODE_PRIVATE).all[SUBMITTED] as? String

    internal fun submitted(context: Context, bootId: String): Boolean {
        val saved = context.ultraPreferences(PREFS, Context.MODE_PRIVATE).all
        return UltraEnvironmentAutoSetup.submissionHeld(saved[SUBMITTED]) || saved[COMPLETED] == bootId
    }

    internal fun completeSubmitted(context: Context, expected: String, bootId: String): Boolean {
        val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.all[SUBMITTED] != expected) return false
        return prefs.edit().putString(COMPLETED, bootId).remove(SUBMITTED).commit()
    }

    private fun ensureExclusive(context: Context, bootId: String,
                                isCurrent: () -> Boolean): UltraEnvironmentAutoSetup.Result? {
        if (!isCurrent()) return UltraEnvironmentAutoSetup.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        unsubmittedGuard.retryPendingCleanup()?.let { return UltraEnvironmentAutoSetup.Result(false, false, it) }
        // A temporary SDK has its own durable HotLoad owner and submission history.
        val session = UltraSdkSession.current(context)
        if (session != null) return null
        val helper = UltraInstalledIdentityProbe.installedHelperPath() ?: return null
        val prefs = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        fun allowed() = isCurrent()
        val client = UltraSdkCredentials.client(context, ::allowed)
        val reservation = unsubmittedGuard.attempt(prefs, SUBMITTED, bootId)
        val port = object : UltraIdleRecoveryAttempt.Port {
            override fun blockedReason() = when {
                !isCurrent() -> "SDK_IDENTITY_SCOPE_CHANGED"
                !allowed() -> "SCOPE_CHANGED"
                else -> null
            }
            override fun alreadySubmitted() = submitted(context, bootId) ||
                UltraEnvironmentAutoSetup.submitted(context, bootId) ||
                context.ultraPreferences("ultra-env-upgrade", Context.MODE_PRIVATE)
                    .all["submittedBootId"] == bootId
            override fun idleVerified(): Boolean {
                val verifyProc = dev.maplesu.manager.runtime.BootId.readProc() == bootId
                val receipt = client.runRootCommand(evidenceScript(helper, bootId, verifyProc))
                return allowed() && receipt.succeeded && client.decodeText(receipt.string("result"))?.trim() ==
                    "MAPLESU_IDLE_BOOT:$bootId"
            }
            override fun helperVerified(): Boolean {
                val observation = UltraInstalledIdentityProbe.readAndVerify(context, client)
                val expectedSha = UltraInstalledIdentityProbe.bundledHelperSha256() ?: return false
                // Do not use a build label or persisted identity to start older helper bytes.
                return allowed() && observation.verification.verified && observation.identity.source == Source.Readback &&
                    observation.identity.bootId == bootId && observation.identity.helperPath == helper &&
                    UltraInstalledIdentityProbe.normalizeSha(observation.identity.helperSha256) == expectedSha &&
                    observation.identity.helperSize == UltraInstalledIdentityProbe.bundledHelperSizeBytes()
            }
            override fun channelVerified() = allowed() && UltraIdentityRecovery.uid(client) == 0 && allowed()
            override fun markSubmitted() = allowed() && reservation.markSubmitted() && allowed()
            override fun clearUnsubmitted() = reservation.clearUnsubmitted()
            override fun completeSubmitted() = allowed() &&
                completeSubmitted(context, bootId, bootId) && allowed()
            override fun prepare(): String? {
                if (!allowed()) return "SDK_IDENTITY_SCOPE_CHANGED"
                val failure = UltraPolicyBackendDeployment.prepare(context, client)
                return if (allowed()) failure else "SDK_IDENTITY_SCOPE_CHANGED"
            }
            override fun submit(): Boolean =
                submitDetailed() == UltraIdleRecoveryAttempt.SubmitOutcome.SUCCEEDED
            override fun submitDetailed(): UltraIdleRecoveryAttempt.SubmitOutcome {
                val receipt = client.installEnvironment("HotLoad", "")
                return when {
                    receipt.succeeded -> UltraIdleRecoveryAttempt.SubmitOutcome.SUCCEEDED
                    !receipt.operationCompleted && receipt.sdkError in setOf(
                        "MAPLESU_SDK_BUSY", "MAPLESU_SDK_INTERRUPTED", "MAPLESU_SDK_DEADLINE_EXCEEDED",
                        "MAPLESU_BRIDGE_UNAVAILABLE", "SDK_IDENTITY_SCOPE_CHANGED",
                    ) || receipt.sdkError == "ERR_MODULE_NO_BOOT" ->
                        UltraIdleRecoveryAttempt.SubmitOutcome.REJECTED_UNSUBMITTED
                    else -> UltraIdleRecoveryAttempt.SubmitOutcome.FAILED_OR_UNKNOWN
                }
            }
            override fun running() = allowed() &&
                UltraEnvironmentProbe.refresh(context, force = true) == UltraEnvironmentProbe.State.Running && allowed()
            override fun functionalityVerified(): Boolean {
                if (UltraIdentityRecovery.uid(client) != 0 || !allowed()) return false
                val whitelist = UltraSelfWhitelist.onEnvironmentInstalled(context, client)
                if ((!whitelist.succeeded && !whitelist.policyPreserved) ||
                    !allowed() || (!whitelist.policyPreserved && !UltraManagerRoot.isManagerRoot(context)) || !allowed()) return false
                val modules = client.moduleList()
                val policy = client.modulePolicySettings()
                val effective = policy.data?.opt("effective")
                return allowed() && modules.succeeded && modules.array("modules") != null && policy.succeeded &&
                    UltraIdleRecoveryAttempt.effectivePolicyVerified(effective) &&
                    client.environmentState().let { it.succeeded && it.string("state") == "Running" } && allowed()
            }
        }
        val result = try {
            UltraIdleRecoveryAttempt.run(port)
        } catch (error: Throwable) {
            unsubmittedGuard.rememberFailure("IDLE_EXCEPTION:${error.javaClass.simpleName}")
            throw error
        }
        result?.let { unsubmittedGuard.rememberFailure(it.reason) }
        return if (isCurrent()) result else result?.copy(
            reason = result.guardCleanupScopeReason() ?: "SDK_IDENTITY_SCOPE_CHANGED")
            ?: UltraEnvironmentAutoSetup.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
    }

    /** Empty markers alone are insufficient: require the untouched installer sentinel too. */
    internal fun evidenceScript(helper: String, bootId: String, verifyProcBootId: Boolean = true): String {
        require(helper.matches(Regex("/data/[A-Za-z0-9]{16}/init")))
        require(bootId.matches(Regex("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")))
        val bootCheckStart = if (verifyProcBootId) {
            "[ \"${'$'}(head -c 65 /proc/sys/kernel/random/boot_id)\" = '$bootId' ] || exit 0"
        } else {
            "boot_before=${'$'}(head -c 65 /proc/sys/kernel/random/boot_id); [ -n \"${'$'}boot_before\" ] || exit 0"
        }
        val bootCheckEnd = if (verifyProcBootId) {
            "[ \"${'$'}(head -c 65 /proc/sys/kernel/random/boot_id)\" = '$bootId' ] || exit 0"
        } else {
            "[ \"${'$'}(head -c 65 /proc/sys/kernel/random/boot_id)\" = \"${'$'}boot_before\" ] || exit 0"
        }
        return """
            [ "${'$'}(/system/bin/id -u)" = 0 ] || exit 0
            [ "${'$'}(/system/bin/getprop sys.boot_completed)" = 1 ] || exit 0
            $bootCheckStart
            h='$helper'
            parent=${'$'}{h%/*}
            [ -d /data ] && [ ! -L /data ] || exit 0
            case "${'$'}(stat -c %u /data)" in 0|1000) ;; *) exit 0;; esac
            data_mode=${'$'}(stat -c %a /data) || exit 0
            [ "${'$'}((8#${'$'}data_mode & 8#2))" -eq 0 ] || exit 0
            [ -d "${'$'}parent" ] && [ ! -L "${'$'}parent" ] && [ "${'$'}(stat -c %u "${'$'}parent")" = 0 ] || exit 0
            owned_file() {
                [ -f "${'$'}1" ] && [ ! -L "${'$'}1" ] && [ -r "${'$'}1" ] &&
                    [ "${'$'}(stat -c '%u:%h' "${'$'}1")" = '0:1' ]
            }
            owned_file "${'$'}h" || exit 0
            owned_file "${'$'}h.safe_flag" && [ ! -s "${'$'}h.safe_flag" ] || exit 0
            for suffix in boot_fail_protect boot_session.work boot_session.duplicate boot_session.completed; do
                f="${'$'}h.${'$'}suffix"
                if [ -e "${'$'}f" ] || [ -L "${'$'}f" ]; then
                    owned_file "${'$'}f" && [ ! -s "${'$'}f" ] || exit 0
                fi
            done
            owned_file "${'$'}h.log" || exit 0
            [ "${'$'}(wc -c < "${'$'}h.log")" -le 256 ] 2>/dev/null || exit 0
            [ "${'$'}(cat "${'$'}h.log")" = '[FATAL] autorun_bootstrap: NEVER EXECUTED' ] || exit 0
            for exe in /proc/[0-9]*/exe; do
                target=${'$'}(readlink "${'$'}exe" 2>/dev/null) || continue
                case "${'$'}target" in "${'$'}h"|"${'$'}h (deleted)") exit 0;; esac
            done
            $bootCheckEnd
            echo 'MAPLESU_IDLE_BOOT:$bootId'
        """.trimIndent()
    }
}
