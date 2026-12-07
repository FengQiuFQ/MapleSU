// SPDX-License-Identifier: GPL-3.0-or-later
package dev.maplesu.manager.runtime.ultra

import java.util.Collections

/** One business attempt, including local no-write outcomes and its original SDK receipt. */
internal class UltraAuthorizationAttempt private constructor(
    val error: String?,
    val receipt: NativeReceipt?,
    val readbackMatches: Boolean? = null,
    private val noMutation: Boolean = false,
    val preparation: Preparation? = null,
    /** This invocation's independent UID read; never substitutes for the write receipt. */
    val readReceipt: NativeReceipt? = null,
    /** This mutation owns the complete readback; the shared observation cache is never used here. */
    val uidReadback: UidReadback? = null,
) {
    class UidReadback(
        profiles: List<SuUidProfile>,
        val receipt: NativeReceipt,
        val current: () -> Boolean,
        val deadlineNanos: Long?,
    ) {
        val profiles: Map<Int, SuUidProfile> = Collections.unmodifiableMap(profiles.associateBy { it.uid })
    }

    val succeeded: Boolean get() = error == null

    /** Only a verified no-op or the original SDK commit receipt proves a decision. */
    val decisionCommitted: Boolean get() =
        (noMutation && succeeded && readbackMatches == true) ||
            receipt?.authorizationResult?.let { it.operationResultAvailable && it.commitState == 2L } == true

    /** Membership readback is independent of whether the traditional entry opened. */
    val decisionVerified: Boolean get() = readbackMatches == true

    val pendingApply: Boolean get() = decisionCommitted && (!succeeded || !decisionVerified)

    /**
     * The SDK's durable `su_auth` storage does not exist yet (`KModErr::ERR_MODULE_STORAGE_NOT_FOUND`,
     * -19964): the Ultra environment has never been installed on this boot, so there is no
     * `su_auth` blob to update. This is *deferred*, not a write failure, and never success:
     * the retry obligation stays (the boot reconcile runs the same mirror again). The Manager
     * authority already holds the decision, and on the hook route that authority is what
     * [dev.maplesu.manager.runtime.HookSuEndpoint] enforces.
     */
    val storageUnavailable: Boolean get() = receipt?.environmentStorageAbsent == true ||
        error == SDK_ERR_MODULE_STORAGE_NOT_FOUND

    val commitUnknown: Boolean get() = receipt != null && !decisionCommitted &&
        receipt.authorizationResult.let { it == null || !it.operationResultAvailable || it.commitState == 0L }

    data class Preparation(val attempted: Boolean?, val installed: Boolean?, val reason: String,
                           val blockedCode: String? = null) {
        val diagnosticSummary: String get() =
            "preparationAttempted=$attempted preparationInstalled=$installed " +
                "preparation=${suAuthLogCode(reason)} blocked=${blockedCode?.let(::suAuthLogCode) ?: "none"}"
    }

    fun withReadReceipt(value: NativeReceipt?): UltraAuthorizationAttempt =
        UltraAuthorizationAttempt(error, receipt, readbackMatches, noMutation, preparation, value,
            uidReadback?.takeIf { it.receipt === value })

    fun withUidReadback(value: UidReadback): UltraAuthorizationAttempt =
        UltraAuthorizationAttempt(error, receipt, readbackMatches, noMutation, preparation, value.receipt, value)

    fun withPreparation(value: Preparation): UltraAuthorizationAttempt =
        UltraAuthorizationAttempt(error, receipt, readbackMatches, noMutation, value, readReceipt, uidReadback)

    fun withReadback(matches: Boolean, noMutation: Boolean = false): UltraAuthorizationAttempt =
        UltraAuthorizationAttempt(error, receipt, matches, noMutation, preparation, readReceipt, uidReadback)

    /** A failed readback adds a business failure without replacing the SDK evidence. */
    fun withFailure(error: String): UltraAuthorizationAttempt =
        if (this.error != null) this
        else UltraAuthorizationAttempt(error, receipt, readbackMatches, noMutation, preparation, readReceipt, uidReadback)

    val diagnosticSummary: String
        get() = buildString {
            append(receipt?.authorizationDiagnosticSummary() ?: "sdkReceipt=false")
            readReceipt?.takeUnless { it === receipt }?.let {
                append(" readReceipt=[").append(it.authorizationDiagnosticSummary()).append(']')
            }
            append(" business=${error?.let(::suAuthLogCode) ?: "OK"}")
            append(" decisionCommitted=$decisionCommitted decisionVerified=$decisionVerified")
            append(" pendingApply=$pendingApply commitUnknown=$commitUnknown readbackMatches=$readbackMatches")
            if (storageUnavailable) append(" storageUnavailable=true")
            preparation?.let { append(' ').append(it.diagnosticSummary) }
        }

    companion object {
        fun from(receipt: NativeReceipt): UltraAuthorizationAttempt =
            UltraAuthorizationAttempt(receipt.suAuthWriteError().takeUnless { it == "OK" }, receipt)

        fun local(error: String? = null): UltraAuthorizationAttempt = UltraAuthorizationAttempt(error, null)
    }
}

/** `KModErr::ERR_MODULE_STORAGE_NOT_FOUND` as the SDK receipt's own error name. */
internal const val SDK_ERR_MODULE_STORAGE_NOT_FOUND = "ERR_MODULE_STORAGE_NOT_FOUND"

/**
 * The environment's durable storage/file/directory is absent because the environment
 * has not been installed on this boot. Only explicit storage-not-found or
 * environment-unprepared receipts establish absence. A generic file/directory
 * open failure can also mean permission, I/O or other errors, and stays a failure.
 * The original receipt is preserved.
 */
internal const val ERR_MAPLESU_ENV_NOT_INSTALL_CODE = -19916
internal const val SDK_ERR_MAPLESU_ENV_UNPREPARED = "ERR_MAPLESU_ENV_UNPREPARED"

internal val NativeReceipt.environmentStorageAbsent: Boolean
    get() = sdkErrorCode == ERR_MODULE_STORAGE_NOT_FOUND ||
        sdkErrorCode == ERR_MAPLESU_ENV_NOT_INSTALL_CODE ||
        sdkError == SDK_ERR_MODULE_STORAGE_NOT_FOUND ||
        sdkError == SDK_ERR_MAPLESU_ENV_UNPREPARED

/**
 * The SDK's durable storage was never created: the environment has not been installed on
 * this boot. Equivalent to `maplesu::su_auth`'s missing uid-profile blob; reads map it to
 * "nothing recorded" (see [UltraSelfWhitelist.clientPort]) and writes must defer.
 */
internal val NativeReceipt.storageUnavailable: Boolean
    get() = environmentStorageAbsent

private val SU_AUTH_LOG_CODE = Regex("[A-Za-z0-9_():-]{1,128}")

/** SDK error names are untrusted text; diagnostics accept machine codes only. */
internal fun suAuthLogCode(value: String): String =
    UltraSdkLogging.redact(value).takeIf { SU_AUTH_LOG_CODE.matches(it) } ?: "UNRECOGNIZED"

/** Explicit scalar projection; never log raw/data/reason or the receipt's default toString. */
internal fun NativeReceipt.authorizationDiagnosticSummary(): String = UltraSdkLogging.redact(buildString {
    append("sdkReceipt=true ok=$ok sdk=${suAuthLogCode(sdkError)} code=$sdkErrorCode")
    val detail = authorizationResult
    append(" detail=${detail != null}")
    if (detail != null) {
        append(" available=${detail.operationResultAvailable} operation=${detail.operation}")
        append(" result=${detail.resultCode} primary=${detail.primaryErrorCode} phase=${detail.primaryPhase}")
        append(" recovery=[")
        append(detail.recovery?.joinToString(",") { "${it.phase}:${it.errorCode}" } ?: "unknown")
        append("] total=${detail.recoveryTotal} complete=${detail.diagnosticsComplete}")
        append(" commit=${detail.commitState} restore=${detail.restoreState} delivery=${detail.deliveryState}")
        val transport = detail.transport
        append(" transport=${transport.status} errno=${transport.errno}")
        append(" childWait=${transport.childWaitStatus} transportValid=${transport.valid}")
        detail.nativeDiagnostic?.let { native ->
            append(" nativeDiagnostic=true actionStage=${native.actionStage} actionCode=${native.actionCode}")
            append(" actionErrno=${native.actionErrno} authMode=${native.authMode}")
            append(" syncAttemptCount=${native.syncAttemptCount} syncCode=${native.syncCode} syncErrno=${native.syncErrno}")
            append(" managementStatus=${native.managementStatus} managementEffects=${native.managementEffects}")
            append(" managementResult=${native.managementResult} managementCommand=${native.managementCommand}")
            append(" managementCompleted=${native.managementCompleted} managementHasHandle=${native.managementHasHandle}")
            append(" closeCode=${native.closeCode} closeErrno=${native.closeErrno} closeCompleted=${native.closeCompleted}")
        }
    }
    if (data?.has("uidReadResult") == true) append(' ').append(uidReadDiagnosticSummary())
})
