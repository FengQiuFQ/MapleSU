package dev.maplesu.manager.runtime.authorization

import android.content.Context
import com.maplesu.core.Natives
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.SuDelivery
import dev.maplesu.manager.runtime.SuPathWiring
import dev.maplesu.manager.runtime.SuPublication
import dev.maplesu.manager.runtime.PageReadDeadline
import dev.maplesu.manager.runtime.State
import dev.maplesu.manager.runtime.stateFor
import dev.maplesu.manager.runtime.ultra.UltraAuthorization
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.runtime.ultra.environmentStorageAbsent

/** App-private management API. Request adapters must capture the caller UID before consulting policy. */
internal object ManagerAuthorizations {
    /** A boot SDK is another transport for this same authority, including after restore. */
    fun usesManagerAuthority(context: Context): Boolean =
        dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.LITE

    /** No policy or authorization file is cached in the application process. */
    fun policy(context: Context): RemotePolicy = RemotePolicy(context.applicationContext)

    class RemotePolicy internal constructor(private val context: Context) {
        /** Policy and full Profile decisions use the same protected authority transaction. */
        val isEnabled: Boolean get() = SuperuserControl.snapshot(context)?.enabled ?: false

        fun setEnabled(enabled: Boolean) {
            SuperuserControl.setEnabled(context, enabled).requireApplied()
        }

        fun hasCurrentGrant(uid: Int): Boolean = DirectPolicy.hasGrantStrict(context, uid) == true

        fun grant(uid: Int) {
            SuperuserControl.grant(context, uid).requireApplied()
        }

        fun revoke(uid: Int) {
            val result = SuperuserControl.revoke(context, uid)
            result.requireApplied()
        }

        fun currentGrantCount(): Int =
            SuperuserControl.snapshot(context)?.let { snapshot ->
                val identities = AndroidApplicationIdentities(context)
                snapshot.grants.keys.count { uid ->
                    val identity = runCatching { identities.read(uid) }.getOrNull()
                    ManagerSuperuserPolicy.decide(snapshot, uid, identity).allowed
                }
            } ?: 0
    }

    @JvmOverloads
    fun profile(context: Context, name: String?, uid: Int, forceRefresh: Boolean = false): Natives.Profile? {
        val identity = AndroidApplicationIdentities(context).read(uid) ?: return null
        if (name !in identity.members.keys) return null
        // Short-lived root tool: reading one grant must not start the resident endpoint.
        val snapshot = SuperuserControl.snapshot(context) ?: return null
        return ManagerSuProfiles.read(snapshot, requireNotNull(name), identity)
    }

    /** One in-budget SDK result, kept current by its caller's live identity scope. */
    internal class CurrentDeliveryRead(
        val uidProfiles: UltraRuntimeClient.SuUidProfilesSnapshot?,
        val entryConfirmed: Boolean? = null,
        val entryCode: String? = null,
        val entryDetail: String = "",
        val authorityEnabled: Boolean? = null,
        private val current: () -> Boolean,
    ) {
        fun isCurrent(): Boolean = current()

        /**
         * The environment's durable storage does not exist yet, so the SDK has no
         * recorded profile to deliver: this is "nothing recorded", not a read
         * failure. The original receipt stays available on [uidProfiles].
         */
        val storageAbsent: Boolean get() = uidProfiles?.receipt?.environmentStorageAbsent == true

        fun confirms(uid: Int, packageName: String, allow: Boolean): Boolean = confirms(uid, setOf(packageName), allow)

        fun confirms(uid: Int, members: Set<String>, allow: Boolean): Boolean =
            isCurrent() && uidProfiles?.ok == true && uidProfiles.profiles.singleOrNull { it.uid == uid }
                ?.let { it.packageName in members && it.allow == allow } == true

        val code: String? get() = when {
            uidProfiles?.ok == false && !storageAbsent -> uidProfiles.receipt.sdkError
            !isCurrent() -> "SU_AUTH_SCOPE_CHANGED"
            uidProfiles == null -> "PROFILE_CURRENT_DELIVERY_UNCONFIRMED"
            else -> null
        }

        val detail: String get() = listOfNotNull(
            uidProfiles?.receipt?.raw?.takeUnless { storageAbsent },
            "SU_AUTH_SCOPE_CHANGED".takeUnless { isCurrent() }).joinToString("\n")
    }

    /** Read once for a whole page; a cached authorization list is never an input. */
    internal fun currentDeliveryRead(context: Context): CurrentDeliveryRead =
        PageReadDeadline.onWorker(PageReadDeadline.limitNanos(5_000L)) {
            val scope = UltraAuthorization.captureScope(context)
                ?: return@onWorker CurrentDeliveryRead(null, current = { false })
            if (!scope.current()) return@onWorker CurrentDeliveryRead(null, current = { false })
            currentDeliveryRead(scope, scope.client.suUidProfiles())
        }

    /** Reuse the caller's same live UID read, without issuing a second SDK request. */
    internal fun currentDeliveryRead(scope: UltraAuthorization.Scope,
                                     read: UltraRuntimeClient.SuUidProfilesSnapshot,
                                     authorityEnabled: Boolean? = null): CurrentDeliveryRead {
        val deadline = PageReadDeadline.limitNanos(5_000L)
        if (!read.ok) return CurrentDeliveryRead(read, current = scope.current)
        val completed = scope.current() && deadline - System.nanoTime() > 0L
        return CurrentDeliveryRead(read, authorityEnabled = authorityEnabled,
            current = { completed && scope.current() })
    }

    /** One fresh read keeps the stored decision separate from its mirror watermark. */
    internal fun profileDetailed(context: Context, name: String?, uid: Int): Natives.ProfileReadResult =
        PageReadDeadline.onWorker(PageReadDeadline.limitNanos(5_000L)) { profileDetailedCurrent(context, name, uid) }

    private fun profileDetailedCurrent(context: Context, name: String?, uid: Int): Natives.ProfileReadResult {
        if (name.isNullOrBlank() || uid < 0)
            return Natives.ProfileReadResult(null, code = "PROFILE_IDENTITY_MISMATCH")
        val scope = (SuperuserControl.resolve(context) as? SuperuserControl.Resolution.OwnerSdk)?.scope
        val identity = AndroidApplicationIdentities(context, scope).read(uid)
            ?: return Natives.ProfileReadResult(null, code = "PROFILE_IDENTITY_UNAVAILABLE")
        if (name !in identity.members)
            return Natives.ProfileReadResult(null, code = "PROFILE_IDENTITY_MISMATCH")
        val read = SuperuserControl.snapshotDetailed(context, scope)
        val snapshot = read.snapshot ?: return Natives.ProfileReadResult(null, code = read.code, detail = read.detail)
        if (scope != null)
            return profileDetailed(snapshot, name, identity, currentDeliveryRead(scope, scope.client.suUidProfiles()))
        val profile = ManagerSuProfiles.read(snapshot, name, identity)
        return profileDetailed(snapshot, name, identity,
            currentState = stateFor(context, name, profile.allowSu))
    }

    internal fun sdkProfileDetailed(name: String, uid: Int, members: Set<String>,
                                    current: CurrentDeliveryRead): Natives.ProfileReadResult {
        if (name !in members) return Natives.ProfileReadResult(null, code = "PROFILE_IDENTITY_MISMATCH")
        val read = current.uidProfiles
        if (read?.ok != true || !current.isCurrent()) {
            // Environment storage not installed yet: no stored decision exists, so the
            // original editable default is the honest answer (not a delivery failure).
            if (read != null && read.receipt.environmentStorageAbsent && current.isCurrent())
                return Natives.ProfileReadResult(Natives.Profile(name, currentUid = uid))
            return Natives.ProfileReadResult(null, code = current.code, detail = current.detail)
        }
        val row = read.profiles.singleOrNull { it.uid == uid }
        if (row == null) {
            // No stored decision keeps the original editable default; absence is no delivery proof.
            return Natives.ProfileReadResult(Natives.Profile(name, currentUid = uid))
        }
        if (row.packageName !in members) {
            if (!row.allow) return Natives.ProfileReadResult(Natives.Profile(name, currentUid = uid))
            return Natives.ProfileReadResult(null, deliveryConfirmed = false,
                code = "PROFILE_CURRENT_DELIVERY_MISMATCH", detail = current.detail)
        }
        val profile = Natives.Profile(name, currentUid = uid, allowSu = row.allow)
        val confirmed = current.confirms(uid, members, row.allow)
        val code = current.code
        val detail = listOf(current.detail, current.entryDetail).filter { it.isNotEmpty() }.joinToString("\n")
        val stillCurrent = current.isCurrent()
        return Natives.ProfileReadResult(profile, deliveryConfirmed = confirmed && stillCurrent,
            code = code ?: if (!stillCurrent) "SU_AUTH_SCOPE_CHANGED" else current.entryCode,
            detail = detail, entryConfirmed = current.entryConfirmed.takeIf { stillCurrent })
    }

    internal fun profileDetailed(snapshot: AuthorizationSnapshot, name: String,
                                 identity: ApplicationIdentity, current: CurrentDeliveryRead? = null,
                                 currentState: State? = null): Natives.ProfileReadResult {
        if (name !in identity.members)
            return Natives.ProfileReadResult(null, code = "PROFILE_IDENTITY_MISMATCH")
        val profile = ManagerSuProfiles.read(snapshot, name, identity)
        val latest = snapshot.applied.asReversed().maxByOrNull { it.rev }
        val uidConfirmed = current?.confirms(identity.uid, identity.members.keys, profile.allowSu) == true
        val targetReceipt = snapshot.applied.asReversed().firstOrNull {
            it.backend == UltraAllowlistMirror.BACKEND && it.targetUid == identity.uid
        }
        val targetRev = maxOf(snapshot.uidRevOf(identity.uid), snapshot.tombRev(identity.uid),
            snapshot.profileRev[identity.uid] ?: 0L)
        val targetApplied = uidConfirmed && !snapshot.switchPending &&
            latest?.backend == UltraAllowlistMirror.BACKEND && targetReceipt?.targetApplied == true &&
            targetRev > 0 && targetReceipt.targetRevision == targetRev && targetReceipt.targetFingerprint != null &&
            targetReceipt.targetFingerprint == SuperuserTargetReceipt.fingerprint(snapshot, identity.uid, identity)
        val applied = !snapshot.pendingApply() && latest?.ok == true && latest.rev >= snapshot.rev || targetApplied
        val runtimeConfirmed = uidConfirmed ||
            currentState == State.WIRED || currentState == State.DELIVERED
        val currentCode = current?.code
        val currentDetail = current?.detail
        val stillCurrent = current?.isCurrent() != false
        val uidRead = current?.uidProfiles
        // A new or reinstalled identity has no matching grant/profile to confirm; retain its editable default without claiming SU.
        val matchingGrant = snapshot.grantOf(identity.uid)?.matches(identity) == true
        val matchingProfile = snapshot.profileOf(identity.uid)?.identity?.matches(identity) == true
        val newDefault = !profile.allowSu && !matchingGrant && !matchingProfile &&
            snapshot.unresolved.none { it.uid == identity.uid || (it.uid == null && it.packageName in identity.members) }
        val kernelDeniedOrAbsent = uidRead?.ok == true &&
            uidRead.profiles.filter { it.uid == identity.uid }.all { !it.allow }
        if (newDefault && kernelDeniedOrAbsent && stillCurrent)
            return Natives.ProfileReadResult(profile, detail = listOfNotNull(currentDetail,
                current.entryDetail.takeIf { it.isNotEmpty() }).joinToString("\n"), authorityEnabled = snapshot.enabled)
        val confirmed = applied && runtimeConfirmed && stillCurrent
        val targetRows = uidRead?.profiles?.filter { it.uid == identity.uid }.orEmpty()
        val code = currentCode ?: when {
            !stillCurrent -> "SU_AUTH_SCOPE_CHANGED"
            current?.entryCode != null -> current.entryCode
            uidRead?.ok == true && (targetRows.size > 1 ||
                targetRows.any { it.packageName !in identity.members && (it.allow || profile.allowSu) }) ->
                "PROFILE_CURRENT_DELIVERY_MISMATCH"
            !applied -> SuCodes.SU_AUTH_APPLY_PENDING
            !runtimeConfirmed -> "PROFILE_CURRENT_DELIVERY_UNCONFIRMED"
            else -> null
        }
        return Natives.ProfileReadResult(profile, deliveryConfirmed = confirmed,
            code = code,
            detail = listOfNotNull(
                currentDetail?.takeIf { it.isNotEmpty() && code != null },
                current?.entryDetail?.takeIf { it.isNotEmpty() },
                "currentRuntimeProof=absent".takeIf { current == null && currentState == null },
                "decisionRev=${snapshot.rev}",
                latest?.let { "backend=${it.backend} appliedRev=${it.rev} appliedOk=${it.ok}" }
                    ?: "appliedReceipt=absent",
                latest?.detail?.takeIf { !applied && it.isNotEmpty() },
            ).takeUnless { code == null }?.joinToString("; ").orEmpty(),
            entryConfirmed = current?.entryConfirmed?.takeIf { current.isCurrent() }
                ?: (currentState == State.WIRED).takeIf { currentState != null },
            authorityEnabled = snapshot.enabled.takeIf { stillCurrent })
    }

    fun saveProfile(context: Context, profile: Natives.Profile): Boolean =
        saveProfileDetailed(context, profile).succeeded

    /** Explicit recovery of a confirmed decision, separate from read-only page refresh. */
    internal fun retryProfileApplyDetailed(context: Context, profile: Natives.Profile,
                                          previous: Natives.ProfileWriteResult): Natives.ProfileWriteResult {
        fun failed(code: String, detail: String = "") = previous.copy(pendingApply = true,
            code = code, detail = listOf("previousCode=${previous.code}", previous.detail, detail).filter { it.isNotEmpty() }.joinToString("\n"))
        if (!previous.decisionCommitted || !previous.pendingApply || previous.commitUnknown || previous.authorityRevision == null)
            return previous.copy(code = previous.code ?: "PROFILE_APPLY_RETRY_UNCONFIRMED")
        if (!usesManagerAuthority(context)) return failed("PROFILE_APPLY_RETRY_UNAVAILABLE")
        val scope = UltraAuthorization.captureScope(context) ?: return failed("SU_AUTH_SCOPE_CHANGED")
        val saved = try { ManagerSuProfiles.fromNative(profile) }
        catch (error: IllegalArgumentException) { return failed("PROFILE_INVALID", error.message.orEmpty()) }
        val applied = SuperuserControl.reconcileSavedProfile(context, scope, saved, previous.authorityRevision)
        return previous.copy(pendingApply = !applied.succeeded, commitUnknown = false,
            sessionDrainPending = applied.sessionDrainPending || (!applied.ok && previous.sessionDrainPending),
            code = applied.code, detail = listOf("previousCode=${previous.code}", previous.detail, applied.detail)
                .filter { it.isNotEmpty() }.joinToString("\n"))
    }

    internal fun saveProfileDetailed(context: Context, profile: Natives.Profile): Natives.ProfileWriteResult {
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        val managerAuthority = usesManagerAuthority(context)
        val scope = if (managerAuthority) when (val resolution = SuperuserControl.resolve(context)) {
            is SuperuserControl.Resolution.OwnerSdk -> resolution.scope
            SuperuserControl.Resolution.Unavailable -> return Natives.ProfileWriteResult(false,
                code = SuCodes.SU_TRANSPORT_UNAVAILABLE)
            else -> null
        } else null
        val identity = AndroidApplicationIdentities(context, scope).read(profile.currentUid)
        if (identity == null) {
            if (!profile.allowSu && ApplicationIdentity.validTargetUid(profile.currentUid)) {
                val revoked = SuperuserControl.revoke(context, profile.currentUid)
                return Natives.ProfileWriteResult(revoked.ok, revoked.pendingApply,
                    commitUnknown = !revoked.ok && !revoked.rejectedBeforeSubmission, code = revoked.code,
                    detail = revoked.detail, authorityRevision = revoked.rev.takeIf { revoked.ok },
                    sessionDrainPending = revoked.sessionDrainPending)
            }
            return Natives.ProfileWriteResult(false, code = "PROFILE_IDENTITY_UNAVAILABLE")
        }
        if (profile.name !in identity.members.keys) return Natives.ProfileWriteResult(false, code = "PROFILE_IDENTITY_MISMATCH")
        val stored = try { ManagerSuProfiles.fromNative(profile) }
        catch (error: IllegalArgumentException) {
            return Natives.ProfileWriteResult(false, code = "PROFILE_INVALID", detail = error.message.orEmpty())
        }
        val preparation = if (managerAuthority) UltraAuthorization.prepareExplicitMutation(context, scope) else null
        if (preparation?.blockedCode != null) return Natives.ProfileWriteResult(false,
            code = preparation.blockedCode, detail = preparation.diagnosticSummary)
        if (dev.maplesu.manager.workmode.ModeRuntime.activation !== activation || scope?.current?.invoke() == false)
            return Natives.ProfileWriteResult(false, code = "SU_AUTH_SCOPE_CHANGED")
        val written = SuperuserControl.saveProfile(context, stored, scope)
        val result = Natives.ProfileWriteResult(written.ok, written.pendingApply,
            commitUnknown = !written.ok && !written.rejectedBeforeSubmission, code = written.code,
            detail = listOfNotNull(preparation?.diagnosticSummary, written.detail)
                .filter { it.isNotEmpty() }.joinToString("; "),
            authorityRevision = written.rev.takeIf { written.ok }, sessionDrainPending = written.sessionDrainPending)
        if (!result.succeeded) return result
        // Ultra's selected transport already applied the saved authority; no Direct delivery follows it.
        if (managerAuthority) return result
        // SuperuserControl already queued Hook publication after the decision.
        if (HookRootExecutor.production(context).available()) return result
        // Plan A: the authorization change carries the delivery with it, but the delivery
        // must never run on the caller's thread - it starts root processes and the caller
        // may well be the UI, which would ANR. The authorization result is returned
        // immediately; the post is delivered on a serial worker and never undoes it.
        val packageName = profile.name
        val allow = profile.allowSu
        post.execute {
            runCatching {
                if (allow) {
                    val delivered = SuDelivery.deliver(context, packageName)
                    android.util.Log.i("MapleSU",
                        "SU_AUTH_DELIVER package=$packageName ok=${delivered.ok} detail=${delivered.detail}")
                    if (delivered.ok) {
                        // A closed application has no process for the PATH to live in. Ask for
                        // one for two seconds so the grant completes now instead of leaving
                        // the application "delivered but not wired" until it is opened.
                        SuPathWiring.ensureRunning(context, packageName)
                        val wired = SuPathWiring.wire(context, packageName)
                        android.util.Log.i("MapleSU",
                            "SU_AUTH_WIRE package=$packageName ok=${wired.ok} detail=${wired.detail}")
                        // An application with no JNI library has nothing to implant, so the
                        // grant would look complete while a bare `su` still failed. PATH
                        // injection is the mechanism for exactly that case.
                        if (!wired.ok && (wired.reason == SuPathWiring.Reason.NO_CANDIDATES ||
                                wired.reason == SuPathWiring.Reason.NO_PATCHABLE ||
                                SuPathWiring.hasNoNativeLibraries(context, packageName))) {
                            val injected = SuPathWiring.injectPath(context, packageName)
                            android.util.Log.i("MapleSU",
                                "SU_AUTH_INJECT package=$packageName ok=${injected.ok} " +
                                    "detail=${injected.detail}")
                        }
                    }
                } else {
                    val withdrawn = SuDelivery.withdraw(context, packageName)
                    android.util.Log.i("MapleSU",
                        "SU_AUTH_WITHDRAW package=$packageName ok=${withdrawn.ok} detail=${withdrawn.detail}")
                }
            }.onFailure {
                android.util.Log.w("MapleSU", "SU_AUTH_POST_FAILED package=$packageName ${it.javaClass.simpleName}")
            }
            // The shared client carries the uid list, so a grant or a revoke has to be
            // reflected there immediately: otherwise the new grant cannot use the shared
            // client until the next Manager start, and a revoked application keeps its
            // access for just as long.
            runCatching<Boolean> { SuPublication.publish(context) }
                .onFailure { android.util.Log.w("MapleSU", "SU_PUBLISH_FAILED ${it.javaClass.simpleName}") }
        }
        return result
    }

    /** Serial worker so two authorizations cannot deliver/wire the same application at once. */
    private val post = java.util.concurrent.Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "maplesu-auth-post").apply { isDaemon = true }
    }
}
