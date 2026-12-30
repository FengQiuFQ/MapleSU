package dev.maplesu.manager.runtime.authorization

import dev.maplesu.manager.runtime.ultra.UltraAuthorizationAttempt
import dev.maplesu.manager.runtime.ultra.NativeReceipt
import dev.maplesu.manager.runtime.ultra.authorizationDiagnosticSummary
import dev.maplesu.manager.runtime.ultra.storageUnavailable
import dev.maplesu.manager.runtime.ultra.suAuthLogCode
import dev.maplesu.manager.runtime.ultra.SuUidProfile

/** One read owns its profiles, original receipt and installation scope. */
internal data class UltraAllowlistUidRead(
    val profiles: Map<Int, SuUidProfile>?,
    val receipt: NativeReceipt? = null,
    val current: () -> Boolean = { true },
)

/** Fresh SDK list + live install identities; no cache may stand in for a readback. */
internal interface UltraAllowlistPort {
    val supportsUidProfiles: Boolean get() = false
    fun beginIdentityRead(revision: Long): Boolean = true
    fun uidProfiles(): Map<Int, SuUidProfile>? = null
    fun uidProfilesRead(): UltraAllowlistUidRead = UltraAllowlistUidRead(uidProfiles())
    fun reconcileUidMapping(): Boolean = false
    fun setAllowed(uid: Int, packageName: String, allowed: Boolean): UltraAuthorizationAttempt = setAllowed(packageName, allowed)
    fun packages(): Set<String>?
    fun identity(uid: Int): ApplicationIdentity?
    fun uniquelyMapped(packageName: String, uid: Int): Boolean = true
    fun setAllowed(packageName: String, allowed: Boolean): UltraAuthorizationAttempt
}

/** Boot SDK mirrors the Hook authority, including disables, tombstones and identity changes. */
internal class UltraAllowlistMirror(
    private val port: UltraAllowlistPort,
    private val protectedPackages: Set<String> = setOf("dev.maplesu.manager", "android", "com.android.shell"),
    private val targetUid: Int? = null,
) : SuperuserMirror {
    override val backend: String = BACKEND

    override fun apply(snapshot: AuthorizationSnapshot): MirrorOutcome = try {
        if (snapshot.corrupt) MirrorOutcome.failure("AUTHORITY_UNREADABLE") else sync(snapshot)
    } catch (error: Exception) {
        MirrorOutcome.failure(error.javaClass.simpleName)
    }

    private fun sync(snapshot: AuthorizationSnapshot): MirrorOutcome {
        if (port.supportsUidProfiles) return syncUids(snapshot)
        val before = port.packages() ?: return MirrorOutcome.failure("SDK_LIST_UNREADABLE")
        var lastAttempt: UltraAuthorizationAttempt? = null
        val desired = linkedMapOf<String, Boolean>()
        for (tomb in snapshot.tombs) {
            if (tomb.packageName.isNotBlank() && tomb.packageName !in protectedPackages) desired[tomb.packageName] = false
        }
        var ambiguous = false
        for (record in snapshot.grants.values) {
            if (record.packageName in protectedPackages) continue
            val allowed = ManagerSuperuserPolicy.decide(snapshot, record.uid, port.identity(record.uid)).allowed
            val mapped = !allowed || port.uniquelyMapped(record.packageName, record.uid)
            if (!mapped) ambiguous = true
            desired[record.packageName] = desired[record.packageName] == true || (allowed && mapped)
        }
        for (pkg in before - protectedPackages - desired.keys) desired[pkg] = false
        // Revoke before granting. The SDK's manager/self entries are not authority records.
        val changes = desired.entries.sortedBy { it.value }
        for ((pkg, allow) in changes) {
            // Package membership does not verify its current uid; repeated add refreshes it without revoking first.
            if (allow || pkg in before) {
                val attempt = port.setAllowed(pkg, allow)
                lastAttempt = attempt
                if (!attempt.succeeded) return MirrorOutcome.failure(
                    "SDK_APPLY_FAILED:$pkg error=${suAuthLogCode(requireNotNull(attempt.error))} ${attempt.diagnosticSummary}")
            }
        }
        val detail = lastAttempt?.diagnosticSummary.orEmpty()
        val after = runCatching { port.packages() }.getOrNull()
            ?: return MirrorOutcome.failure("SDK_READBACK_UNREADABLE $detail".trimEnd())
        return if (ambiguous) MirrorOutcome.failure("SDK_PACKAGE_GLOBAL_UID_AMBIGUOUS $detail".trimEnd())
        else if (after - protectedPackages == desired.filterValues { it }.keys) MirrorOutcome(true, detail)
        else MirrorOutcome.failure("SDK_READBACK_MISMATCH $detail".trimEnd())
    }

    private fun syncUids(snapshot: AuthorizationSnapshot): MirrorOutcome {
        if (!port.beginIdentityRead(snapshot.rev)) return MirrorOutcome.failure("SDK_CURRENT_IDENTITY_UNREADABLE")
        val beforeRead = port.uidProfilesRead()
        if (!beforeRead.current()) return uidReadFailure("SDK_UID_SCOPE_CHANGED", beforeRead)
        val before = beforeRead.profiles?.takeIf { beforeRead.receipt?.succeeded != false } ?: run {
            // An absent environment's durable storage is not a corrupt list: reads map
            // it to "nothing recorded", writes defer until the environment exists.
            if (beforeRead.receipt?.storageUnavailable == true)
                return uidDeferred("SDK_UID_LIST_DEFERRED", beforeRead)
            // This explicit apply may rebuild the existing authority once. Ordinary
            // list/readback paths stay read-only and never replay a grant.
            if (!port.reconcileUidMapping()) return uidReadFailure("SDK_UID_LIST_UNREADABLE", beforeRead)
            val reconciledRead = port.uidProfilesRead()
            if (!reconciledRead.current()) return uidReadFailure("SDK_UID_SCOPE_CHANGED", reconciledRead)
            reconciledRead.profiles?.takeIf { reconciledRead.receipt?.succeeded != false }
                ?: return uidReadFailure("SDK_UID_LIST_UNREADABLE_AFTER_RECONCILE", reconciledRead)
        }
        // Manager has a signed full-UID authority record too; disabling/revoking it
        // must close standard su while its authenticated Owner transport stays separate.
        val protectedUidPackages = protectedPackages intersect setOf("android", "com.android.shell")
        val desired = linkedMapOf<Int, SuUidProfile>()
        for (tomb in snapshot.tombs) {
            val name = snapshot.profileOf(tomb.uid)?.profile?.name
                ?: tomb.packageName.takeIf { it.isNotBlank() } ?: before[tomb.uid]?.packageName ?: continue
            desired[tomb.uid] = SuUidProfile(tomb.uid, false, name)
        }
        for (identity in snapshot.grants.values) {
            val allow = ManagerSuperuserPolicy.decide(snapshot, identity.uid, port.identity(identity.uid)).allowed
            // A shared UID's explicit profile may name another verified member.
            val name = snapshot.profileOf(identity.uid)?.profile?.name ?: identity.packageName
            desired[identity.uid] = SuUidProfile(identity.uid, allow, name)
        }
        // Preserve native system entries only while no explicit authority decision owns them.
        val protectedUids = before.values.filter {
            it.packageName in protectedUidPackages && it.uid !in desired
        }.mapTo(hashSetOf()) { it.uid }
        for ((uid, profile) in before) {
            if (uid !in protectedUids && uid !in desired && profile.allow) desired[uid] = profile.copy(allow = false)
        }
        if (targetUid != null && targetUid !in desired)
            return MirrorOutcome.failure("SDK_UID_TARGET_UNRESOLVED:$targetUid")
        var last: UltraAuthorizationAttempt? = null
        for ((uid, profile) in desired.entries.filter { targetUid == null || it.key == targetUid }.sortedBy { it.value.allow }) {
            if (!profile.allow && before[uid]?.allow != true && (targetUid == null || port.identity(uid) == null)) continue
            val attempt = port.setAllowed(uid, profile.packageName, profile.allow)
            last = attempt
            // The environment was never installed on this boot: no durable su_auth blob
            // exists yet. The decision stays in force in the Manager authority (the hook
            // route enforces it); the mirror is pending for the boot reconcile, not failed.
            if (attempt.storageUnavailable) return writeDeferred(uid, attempt)
            if (!attempt.succeeded || !attempt.decisionVerified) return MirrorOutcome.failure(
                "SDK_UID_APPLY_FAILED:$uid ${attempt.diagnosticSummary}")
        }
        // The final mutation already read the complete table independently of its write receipt.
        // Reuse only that invocation while its original budget remains; no shared cache is evidence.
        val readback = last?.uidReadback?.takeIf {
            it.deadlineNanos == null || it.deadlineNanos - System.nanoTime() > 0
        }
        val afterRead = readback?.let { UltraAllowlistUidRead(it.profiles, it.receipt, it.current) }
            ?: port.uidProfilesRead()
        if (!afterRead.current()) return uidReadFailure("SDK_UID_SCOPE_CHANGED", afterRead, last)
        val after = afterRead.profiles?.takeIf { afterRead.receipt?.succeeded != false } ?: run {
            // Storage disappearing between the write and its readback is still an absent
            // environment, never proof that the mirror applied.
            if (afterRead.receipt?.storageUnavailable == true)
                return uidDeferred("SDK_UID_READBACK_DEFERRED", afterRead, last)
            return uidReadFailure("SDK_UID_READBACK_UNREADABLE", afterRead, last)
        }
        val wanted = desired.values.filter { it.allow }.mapTo(hashSetOf()) { it.uid }
        val observed = after.values.filter { it.allow && it.uid !in protectedUids }.mapTo(hashSetOf()) { it.uid }
        fun matches(profile: SuUidProfile): Boolean = after[profile.uid] == profile ||
            (!profile.allow && afterRead.receipt?.succeeded == true && after[profile.uid]?.allow != true)
        val globalApplied = wanted == observed && desired.values.all(::matches)
        val applied = if (targetUid == null) globalApplied else desired[targetUid]?.let(::matches) == true
        return if (applied) MirrorOutcome(true, last?.diagnosticSummary.orEmpty(), globalApplied = globalApplied)
            else MirrorOutcome.failure("SDK_UID_READBACK_MISMATCH ${last?.diagnosticSummary.orEmpty()}")
    }

    /**
     * The SDK's durable su_auth storage does not exist: deferred, not failed. The real
     * receipt/code stays in the detail and the caller keeps the pending watermark.
     */
    private fun writeDeferred(uid: Int, attempt: UltraAuthorizationAttempt): MirrorOutcome =
        MirrorOutcome.deferred("SDK_UID_APPLY_DEFERRED:$uid ${attempt.diagnosticSummary}")

    private fun uidDeferred(code: String, read: UltraAllowlistUidRead,
                            last: UltraAuthorizationAttempt? = null): MirrorOutcome =
        MirrorOutcome.deferred(buildString {
            append(code)
            last?.let { append(' ').append(it.diagnosticSummary) }
            if (read.current()) read.receipt?.let {
                append(" readReceipt=[").append(it.authorizationDiagnosticSummary()).append(']')
            }
        })

    private fun uidReadFailure(code: String, read: UltraAllowlistUidRead,
                               last: UltraAuthorizationAttempt? = null): MirrorOutcome =
        MirrorOutcome.failure(buildString {
            append(code)
            last?.let { append(' ').append(it.diagnosticSummary) }
            read.receipt?.takeIf { read.current() }?.let {
                append(" readReceipt=[").append(it.authorizationDiagnosticSummary()).append(']')
            }
        })

    companion object { const val BACKEND = "ULTRA_ALLOWLIST" }
}
