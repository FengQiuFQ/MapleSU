package dev.maplesu.manager.runtime.ultra

import android.content.Context
import dev.maplesu.manager.installer.InstallerServiceClient
import dev.maplesu.manager.installer.ImageRestorationKind
import dev.maplesu.manager.modules.UltraRootKeyStore
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.workmode.ModeRuntime
import java.util.UUID

/** Explicit settings removal. Inhibit auto setup through an explicit removal marker. */
internal object UltraEnvironmentUninstaller {
    data class Outcome(val ok: Boolean, val stockRestored: Boolean, val sdkError: String,
                       val receipt: NativeReceipt? = null, val scopeChanged: Boolean = false,
                       val restorationCompleted: Boolean = false) {
        val sdkErrorCode: Int? get() = receipt?.sdkErrorCode
        val reason: String? get() = receipt?.reason

        override fun toString(): String = "Outcome(ok=$ok, stockRestored=$stockRestored, " +
            "sdkError=${UltraSdkLogging.redact(sdkError)}, sdkErrorCode=$sdkErrorCode, scopeChanged=$scopeChanged, " +
            "restorationCompleted=$restorationCompleted)"
    }
    data class Restoration(val completed: Boolean, val stockRestored: Boolean)

    fun uninstall(context: Context, permanent: Boolean): Outcome {
        val app = context.applicationContext
        // Hard partition-safety guard: temporary jailbreak mode never restores block
        // partitions or triggers an SDK teardown reboot.
        if (runCatching { dev.maplesu.manager.runtime.HookRootExecutor.production(app).available() }.getOrDefault(false)) {
            return Outcome(ok = false, stockRestored = false, sdkError = "JAILBREAK_PARTITION_WRITE_FORBIDDEN")
        }
        val boot = UltraEnvironmentAutoSetup.currentBootId()
        val activation = ModeRuntime.activation
        val deadline = PageReadDeadline.currentNanos()
        val sourceCurrent = UltraRootKeyStore.captureOwnerMarker(app)
        var sourceBound = sourceCurrent()
        var removalCurrent: (() -> Boolean)? = null
        // Bind the source before this transaction's removal marker retires ordinary clients.
        val lifecycleCurrent = {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            sourceBound && !Thread.currentThread().isInterrupted &&
                (deadline == null || deadline - System.nanoTime() > 0) &&
                (boot == null || observedBoot == null || observedBoot == boot) && ModeRuntime.activation === activation &&
                (removalCurrent ?: sourceCurrent)()
        }
        val client = UltraRuntimeClient().scoped(lifecycleCurrent)
        val taskId = UUID.randomUUID().toString()
        return uninstall(permanent,
            restoreStock = {
                val receipt = InstallerServiceClient.restoreStockImages(app, taskId)
                Restoration(receipt.getString("operation") == "RESTORE_STOCK" && receipt.getString("error").isNullOrEmpty() &&
                    receipt.getString("state") in setOf("REBOOT_REQUIRED", "REBOOT_REQUESTED", "BOOT_IMAGE_VERIFIED"),
                    ImageRestorationKind.fromWire(receipt.getString("restorationKind")) == ImageRestorationKind.EXACT_STOCK)
            },
            persistRemoval = {
                sourceBound = lifecycleCurrent()
                if (sourceBound) {
                    UltraRootKeyStore.recordRemoval(app, permanent)
                    removalCurrent = UltraRootKeyStore.captureOwnerMarker(app)
                    if (lifecycleCurrent()) {
                        UltraInstalledIdentityProbe.clear(app)
                        if (lifecycleCurrent()) UltraEnvironmentProbe.invalidateAvailability()
                    }
                }
            },
            rollbackRemoval = {
                if (sourceBound) {
                    runCatching { UltraRootKeyStore.allowEnvironmentInstall(app) }
                    removalCurrent = UltraRootKeyStore.captureOwnerMarker(app)
                    UltraEnvironmentProbe.invalidateAvailability()
                }
            },
            removeSdk = client::uninstallEnvironment,
            rebootStock = { InstallerServiceClient.rebootAfterInstallation(app, taskId) },
            isCurrent = lifecycleCurrent,
        )
    }

    /** Persist intent before SDK teardown: a successful SDK call schedules reboot in 3 seconds. */
    internal fun uninstall(permanent: Boolean, restoreStock: () -> Restoration,
                           persistRemoval: () -> Unit, removeSdk: () -> NativeReceipt,
                           rebootStock: () -> Boolean = { true },
                           isCurrent: () -> Boolean = { true },
                           rollbackRemoval: () -> Unit = {}): Outcome {
        fun retired(restoration: Restoration = Restoration(false, false)) =
            Outcome(false, restoration.stockRestored, "ULTRA_UNINSTALL_SCOPE_CHANGED", scopeChanged = true,
                restorationCompleted = restoration.completed)
        if (!isCurrent()) return retired()
        val restoration = if (permanent) runCatching { restoreStock() }.getOrDefault(Restoration(false, false))
            else Restoration(false, false)
        if (!isCurrent()) return retired(restoration)
        persistRemoval()
        if (!isCurrent()) return retired(restoration)
        UltraEnvironmentUpgrade.invalidateObservation()
        if (restoration.completed) {
            if (!isCurrent()) return retired(restoration)
            val rebooted = runCatching { rebootStock() }.getOrDefault(false)
            if (rebooted) {
                return Outcome(true, restoration.stockRestored, "OK",
                    scopeChanged = !isCurrent(), restorationCompleted = true)
            }
        }
        if (!isCurrent()) return retired(restoration)
        val receipt = removeSdk()
        if (!receipt.succeeded && receipt.operationCompleted && !restoration.completed) {
            rollbackRemoval()
        }
        return Outcome(receipt.succeeded, restoration.stockRestored,
            receiptErrorName(receipt.succeeded, receipt.sdkError), receipt,
            scopeChanged = !isCurrent(), restorationCompleted = restoration.completed)
    }
}
