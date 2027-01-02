package dev.maplesu.manager.runtime.authorization

import android.content.Context
import dev.maplesu.manager.jailbreak.JailbreakRequest
import dev.maplesu.manager.jailbreak.JailbreakStatus
import dev.maplesu.manager.jailbreak.carrierBindsAttempt
import dev.maplesu.manager.runtime.DirectRoot
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.runtime.HookSuCompat
import dev.maplesu.manager.runtime.SU_AUTH_LOCK_DEADLINE_EXCEEDED
import dev.maplesu.manager.runtime.SU_AUTH_LOCK_INTERRUPTED
import dev.maplesu.manager.runtime.withPageDeadline
import dev.maplesu.manager.runtime.PageReadDeadline

import dev.maplesu.manager.runtime.JailbreakGrantStore
import dev.maplesu.manager.runtime.NativeSu
import dev.maplesu.manager.runtime.SuAuditLog
import dev.maplesu.manager.runtime.SuGate
import dev.maplesu.manager.runtime.ultra.UltraAuthorization
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.runtime.ultra.UltraSdkSession
import dev.maplesu.manager.runtime.ultra.UltraSdkCredentials
import dev.maplesu.manager.runtime.ultra.UltraBootSdkSession
import dev.maplesu.manager.runtime.UltraRootCommandReceipt
import dev.maplesu.manager.workmode.superuser.SuperuserMirrors
import java.io.File
import java.util.Base64
import java.util.concurrent.locks.ReentrantLock

internal val superuserTransactionLock = ReentrantLock()

/**
 * The Manager's side of the authorization transaction (design §3.2).
 *
 * <p>One place decides *how* the root-side work is reached, and nothing about *what* it
 * does - the semantics are the transaction's and the policy's. The transport is chosen
 * by mode, exactly as the design divides it:
 *
 *  - **Ultra (hook)**: a one-shot `app_process` child behind the L3 gate. There is no
 *    resident root transport on this route, and inventing one is out of scope; if the
 *    gate is not armed the operation answers `SU_TRANSPORT_UNAVAILABLE` and the UI shows
 *    a failure. It never reports a success it did not get.
 *  - **Normal**: `DirectRoot`'s one-shot privileged process (the same mechanism
 *    `DirectPolicy` already uses to read and write the store).
 *  - **Current boot SDK**: SDK `runRootCommand` executes this same authority tool when
 *    the original Hook gate is absent, including after a same-boot manager restore.
 *  - **Ultra SDK**: the same authority tool runs through the selected SDK scope.
 *
 * <p>Mirroring is orchestrated here - on the app side - because the kernel backends
 * (`KsuSuperuserAdapter`) are app-process JNI, not something the one-shot root tool may
 * assume. The order is still the design's: decision transaction first, mirror second,
 * `applied` watermark third. A failing mirror never rolls the decision back; it turns
 * into `PENDING_APPLY` and is retried (also once per boot, from the boot receiver).
 */
object SuperuserControl {
    const val TOOL = "dev.maplesu.manager.runtime.authorization.SuperuserTool"

    data class Result(
        val ok: Boolean,
        val rev: Long = 0,
        val code: String? = null,
        val pendingApply: Boolean = false,
        val detail: String = "",
        val sessionDrainPending: Boolean = false,
        internal val submissionPrevented: Boolean = false,
        /**
         * The selected mirror could not run because its environment storage is absent
         * (-19964 / environment not installed). On the hook route the decision is still
         * applied there; the mirror keeps its pending watermark. Never a success claim for
         * the mirror itself.
         */
        val mirrorDeferred: Boolean = false,
    ) {
        val succeeded: Boolean get() = ok && !pendingApply && !sessionDrainPending
        internal val rejectedBeforeSubmission: Boolean get() =
            !ok && rev == 0L && !pendingApply &&
                (submissionPrevented || code == SU_AUTH_LOCK_DEADLINE_EXCEEDED || code == SU_AUTH_LOCK_INTERRUPTED)

        fun requireApplied() {
            if (!succeeded) throw IllegalStateException(listOfNotNull(
                code ?: if (pendingApply) SuCodes.SU_AUTH_APPLY_PENDING else SuCodes.SU_STORE_WRITE_FAILED,
                "rev=$rev", detail.takeIf { it.isNotEmpty() },
            ).joinToString("; "))
        }

        companion object {
            @JvmStatic
            fun failure(code: String, detail: String = ""): Result =
                Result(false, 0, code, detail = detail)
        }
    }

    private fun RootToolOutcome.Failed.result(): Result =
        Result(false, rev, code, pendingApply, detail, submissionPrevented = submissionPrevented)

    /** The authority as the current process may see it; null means "no root transport". */
    @JvmStatic
    fun snapshot(context: Context): AuthorizationSnapshot? = snapshot(context, null)

    internal data class SnapshotReadResult(val snapshot: AuthorizationSnapshot?, val code: String? = null,
                                          val detail: String = "")

    private data class SnapshotCache(
        val activation: Any,
        val bootId: String?,
        val atElapsedMs: Long,
        val snapshot: AuthorizationSnapshot,
    )
    private data class CrossUserCache(
        val activation: Any,
        val atElapsedMs: Long,
        val result: Pair<List<Int>, List<android.content.pm.PackageInfo>>,
    )

    @Volatile private var snapshotCache: SnapshotCache? = null
    @Volatile private var crossUserCache: CrossUserCache? = null
    @Volatile private var deferredHookMirrorScope: Triple<String?, Any, Long>? = null

    internal fun invalidateSnapshotCache() {
        snapshotCache = null
        deferredHookMirrorScope = null
    }

    internal fun invalidateCrossUserCache() {
        crossUserCache = null
    }

    private fun snapshot(context: Context, scope: UltraAuthorization.Scope?): AuthorizationSnapshot? =
        snapshotDetailed(context, scope).snapshot

    internal fun snapshotDetailed(
        context: Context,
        scope: UltraAuthorization.Scope? = null,
        force: Boolean = false,
    ): SnapshotReadResult {
        if (!scopeCurrent(scope)) return SnapshotReadResult(null, "SU_AUTH_SCOPE_CHANGED")
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        val bootId = dev.maplesu.manager.runtime.BootId.read()
        if (!force) {
            val cached = snapshotCache
            val now = android.os.SystemClock.elapsedRealtime()
            if (cached != null &&
                cached.activation === activation &&
                cached.bootId == bootId &&
                now - cached.atElapsedMs in 0L until 15_000L
            ) {
                return SnapshotReadResult(cached.snapshot)
            }
        }
        val reply = runTool(context, scope, "snapshot")
        if (!scopeCurrent(scope)) return SnapshotReadResult(null, "SU_AUTH_SCOPE_CHANGED")
        val result = when (reply) {
            is RootToolOutcome.Ok -> snapshotOf(reply)?.let { snap ->
                if (!snap.corrupt) {
                    snapshotCache = SnapshotCache(activation, bootId, android.os.SystemClock.elapsedRealtime(), snap)
                }
                SnapshotReadResult(snap)
            } ?: SnapshotReadResult(null, SuCodes.SU_STORE_READ_FAILED, "invalid-snapshot")
            is RootToolOutcome.Failed -> SnapshotReadResult(null, reply.code, reply.detail)
        }
        if (scope == null) dev.maplesu.manager.runtime.NativeSuAdmission.update(context, result.snapshot)
        return if (scopeCurrent(scope)) result else SnapshotReadResult(null, "SU_AUTH_SCOPE_CHANGED")
    }

    /** Minted only from the root tool's fresh same-revision identity observation. */
    internal class CurrentIdentityRead private constructor(
        val rev: Long,
        val grants: Map<Int, ApplicationIdentity>,
        private val owner: UltraAuthorization.Scope,
    ) {
        internal fun matches(scope: UltraAuthorization.Scope, revision: Long, uid: Int,
                             packageName: String, allow: Boolean): Boolean =
            currentIdentityReadMatches(owner, scope, rev, revision, grants, uid, packageName, allow, owner.current)

        companion object {
            internal fun read(context: Context, scope: UltraAuthorization.Scope): CurrentIdentityRead? {
                if (!scope.current()) return null
                val reply = SuperuserControl.runTool(context, scope, "current-identities") as? RootToolOutcome.Ok ?: return null
                val encoded = reply.payload.substringAfter("identities=", "").substringBefore(' ')
                if (encoded.isEmpty() || !scope.current()) return null
                val observed = SuperuserWire.decode(encoded)
                    ?.takeIf { !it.corrupt && !it.enabled && scope.current() } ?: return null
                return CurrentIdentityRead(observed.rev, observed.grants, scope)
            }
        }
    }

    internal fun currentIdentities(context: Context, scope: UltraAuthorization.Scope? = null): CurrentIdentityRead? {
        val owner = scope ?: UltraAuthorization.captureScope(context) ?: return null
        return CurrentIdentityRead.read(context, owner)
    }

    internal fun readIdentity(
        context: Context,
        uid: Int,
        scope: UltraAuthorization.Scope? = null,
    ): ApplicationIdentity? {
        if (!ApplicationIdentity.validTargetUid(uid) || !scopeCurrent(scope)) return null
        val reply = runTool(context, scope, "identity", uid.toString()) as? RootToolOutcome.Ok ?: return null
        if (!scopeCurrent(scope)) return null
        return snapshotOf(reply)?.grants?.get(uid)
    }

    internal fun readCrossUserPackages(
        context: Context,
        scope: UltraAuthorization.Scope? = null,
        hasCrossUserEntries: Boolean = false,
        force: Boolean = false,
    ): Pair<List<Int>, List<android.content.pm.PackageInfo>>? {
        if (!scopeCurrent(scope)) return null
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        val myUserId = context.applicationInfo.uid / 100_000
        if (!force) {
            val cached = crossUserCache
            val now = android.os.SystemClock.elapsedRealtime()
            if (cached != null && cached.activation === activation && now - cached.atElapsedMs in 0L until 60_000L) {
                return cached.result
            }
            // Fast path: single-user devices with no secondary profiles or cross-user grants
            // do not need to boot an app_process ART VM to enumerate nonexistent users.
            val profileCount = runCatching {
                context.getSystemService(android.os.UserManager::class.java)?.userProfiles?.size
            }.getOrNull()
            if (!hasCrossUserEntries && profileCount != null && profileCount <= 1) {
                val single = listOf(myUserId) to emptyList<android.content.pm.PackageInfo>()
                crossUserCache = CrossUserCache(activation, now, single)
                return single
            }
        }
        val reply = runTool(context, scope, "cross-user-packages") as? RootToolOutcome.Ok ?: return null
        if (!scopeCurrent(scope)) return null
        val usersToken = reply.payload.substringAfter("users=", "").substringBefore(' ')
        val packagesToken = reply.payload.substringAfter("packages=", "").substringBefore(' ')
        val users = usersToken.split(',').mapNotNull { it.trim().toIntOrNull() }.distinct().sorted()
        val packages = CrossUserPackagesWire.decode(packagesToken)
        if (!scopeCurrent(scope)) return null
        val result = users.ifEmpty { listOf(0) } to packages
        crossUserCache = CrossUserCache(activation, android.os.SystemClock.elapsedRealtime(), result)
        return result
    }

    @JvmStatic
    fun grant(context: Context, uid: Int): Result = commit(context, "grant", uid.toString(), targetUid = uid)

    internal fun grant(context: Context, uid: Int, scope: UltraAuthorization.Scope): Result =
        commit(context, scope, "grant", uid.toString(), targetUid = uid)

    /** Only an explicit install may initialize a truly absent authority. */
    fun initializeForInstallationIfAbsent(context: Context): Result = commit(context, "initialize-installation")

    internal fun initializeForInstallationIfAbsent(context: Context, scope: UltraAuthorization.Scope): Result =
        commit(context, scope, "initialize-installation")

    /** Manager startup may create its first entry, but never undo a disable or revocation. */
    internal fun ensureManagerGrant(context: Context, scope: UltraAuthorization.Scope): Result {
        if (!scopeCurrent(scope)) return Result(false, code = "SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
        val app = context.applicationContext
        val ownUid = app.applicationInfo.uid
        val snap = snapshotDetailed(app, scope).snapshot
        if (snap != null && !snap.corrupt && snap.enabled && !snap.revoked(ownUid)) {
            val live = runCatching {
                PackageIdentityReader(ContextPackageSnapshotSource(app)).read(ownUid)
            }.getOrNull()
            val hookRoute = runCatching { HookRootExecutor.production(app).available() }.getOrDefault(false)
            if (live != null && snap.grantOf(ownUid)?.matches(live) == true && (hookRoute || !snap.pendingApply())) {
                return Result(true, snap.rev, detail = "manager-grant-already-current")
            }
        }
        return commit(context, scope, "ensure-manager-grant")
    }

    @JvmStatic
    fun saveProfile(context: Context, profile: SuProfile): Result = saveProfile(context, profile, null)

    internal fun saveProfile(context: Context, profile: SuProfile, scope: UltraAuthorization.Scope?): Result {
        val encoded = try { SuperuserProfileWire.encode(profile) }
        catch (error: IllegalArgumentException) { return Result.failure("PROFILE_INVALID", error.message.orEmpty()) }
        val (result, captured) = commitWithScope(context, scope, "save-profile", encoded, targetUid = profile.currentUid)
        return if (profile.allowSu) result else completeSessionRevocation(context, profile.currentUid, result, captured)
    }

    @JvmStatic
    fun revoke(context: Context, uid: Int): Result {
        val (decision, scope) = commitWithScope(context, null, "revoke", uid.toString(), targetUid = uid)
        return completeSessionRevocation(context, uid, decision, scope)
    }

    @JvmStatic
    fun setEnabled(context: Context, enabled: Boolean): Result {
        val (result, scope) = commitWithScope(context, null, "set-enabled:$enabled")
        return finishEnabledSessions(context, enabled, result, scope)
    }

    private fun finishEnabledSessions(context: Context, enabled: Boolean, result: Result,
                                      scope: UltraAuthorization.Scope?): Result {
        if (enabled || result.rejectedBeforeSubmission) return result
        if (!scopeCurrent(scope)) return withSessionReceipt(result,
            SessionRevocation(false, 0, null, "global-session-uids-unknown:scope-changed"))
        val current = snapshot(context, scope)
        if (current == null || current.corrupt) return withSessionReceipt(result,
            SessionRevocation(false, 0, null, "global-session-uids-unknown"))
        val uids = current.grants.keys + current.profiles.keys + current.tombs.map { it.uid }
        return uids.sorted().fold(result) { receipt, uid -> completeSessionRevocation(context, uid, receipt, scope) }
    }

    internal suspend fun setEnabledAndAwait(context: Context, enabled: Boolean,
                                            current: () -> Boolean, onReceipt: (Result) -> Unit): Result =
        kotlinx.coroutines.withContext(PageReadDeadline.context(5_000L)) {
            val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
            val owner = dev.maplesu.manager.modules.UltraRootKeyStore.captureOwnerMarker(context)
            val session = UltraSdkSession.captureOwnerMarker(context)
            val boot = dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.currentBootId()
            var scope: UltraAuthorization.Scope? = null
            fun active() = current() && dev.maplesu.manager.workmode.ModeRuntime.activation === activation &&
                owner() && session() && scopeCurrent(scope) &&
                dev.maplesu.manager.runtime.ultra.UltraEnvironmentAutoSetup.currentBootId() == boot
            SuperuserEnabledOperation.await(
                submit = {
                    val submitted = commitWithScope(context, null, "set-enabled:$enabled")
                    scope = submitted.second
                    finishEnabledSessions(context, enabled, submitted.first, scope)
                },
                reconcile = { revision -> finishEnabledSessions(context, enabled,
                    reconcilePendingResult(context, scope, false, revision), scope) },
                read = { snapshotDetailed(context, scope) },
                enabled = enabled, current = ::active, onReceipt = onReceipt,
                deadlineNanos = checkNotNull(PageReadDeadline.currentNanos()),
            )
        }

    /**
     * One-shot import of the legacy stores (design §3.1). Sources that are not present
     * in this mode are **not** marked as migrated, so they are imported when they do
     * appear instead of being silently skipped forever.
     */
    @JvmStatic
    fun migrate(context: Context): Result = migrateInternal(context, null)

    internal fun migrate(context: Context, scope: UltraAuthorization.Scope): Result = migrateInternal(context, scope)

    private fun migrateInternal(context: Context, scope: UltraAuthorization.Scope?): Result =
        superuserTransactionLock.withPageDeadline({ Result.failure(it) }) {
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        val current = when (val reply = runTool(context, scope, "snapshot")) {
            is RootToolOutcome.Ok -> snapshotOf(reply)
                ?: return@withPageDeadline Result.failure(SuCodes.SU_TRANSPORT_UNAVAILABLE)
            is RootToolOutcome.Failed -> return@withPageDeadline reply.result()
        }
        // The status read is the transport probe the old code performed inside
        // legacySources(); it must not be collapsed into "no legacy sources", or a
        // seccomp-blocked tool would look like a clean no-op.
        when (val status = runTool(context, scope, "status")) {
            is RootToolOutcome.Failed -> return@withPageDeadline status.result()
            is RootToolOutcome.Ok -> Unit
        }
        val sources = legacySources(context, current, scope)
            ?: return@withPageDeadline Result.failure(
                if (scopeCurrent(scope)) SuCodes.SU_TRANSPORT_UNAVAILABLE else "SU_AUTH_SCOPE_CHANGED")
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        if (sources.isEmpty()) return@withPageDeadline Result(true, current.rev, detail = "no-legacy-sources")
        val identities = AndroidApplicationIdentities(context)
        val packageManager = context.packageManager
        val plan = SuperuserMigration.plan(
            journal = journalOf(current),
            sources = sources,
            identityOfUid = { uid -> runCatching { identities.read(uid) }.getOrNull() },
            uidOfPackage = { name ->
                runCatching { packageManager.getApplicationInfo(name, 0).uid }.getOrNull()
            },
        )
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        if (plan.empty) return@withPageDeadline Result(true, current.rev, detail = "already-migrated")
        val payload = SuperuserWire.encodePlan(plan)
            ?: return@withPageDeadline Result.failure(SuCodes.SU_TRANSPORT_UNAVAILABLE)
        val reply = when (val outcome = runTool(context, scope, "migrate", payload)) {
            is RootToolOutcome.Ok -> outcome.payload
            is RootToolOutcome.Failed -> return@withPageDeadline outcome.result()
        }
        invalidateSnapshotCache()
        val outcome = parseOutcome(reply, defaultRev = current.rev)
        if (!outcome.ok) return@withPageDeadline outcome
        if (!scopeCurrent(scope)) return@withPageDeadline outcome.copy(pendingApply = true)
        snapshot(context)
        if (scopeCurrent(scope)) outcome else outcome.copy(pendingApply = true)
    }

    /**
     * Revocation's third leg: terminate the caller's live sessions. The registry lives in
     * the `:root_directory` process, so this is an in-app `ContentProvider.call` (same
     * application, manager-uid check on the other side) - not a new exported component.
     */
    data class SessionRevocation(
        val receiptKnown: Boolean,
        val killed: Int,
        val pendingCount: Int?,
        val detail: String,
    ) {
        val pending: Boolean get() = !receiptKnown || pendingCount != 0
    }

    @JvmStatic
    fun killSessionsDetailed(context: Context, uid: Int): SessionRevocation {
        return killSessionsDetailed(context, uid, null)
    }

    /**
     * A scoped revoke must not cross an Ultra activation boundary while draining sessions.
     * The provider is still the session registry's real receipt source; the scope checks
     * bracket that call so a stale request never acts on the next activation.
     */
    private fun killSessionsDetailed(
        context: Context,
        uid: Int,
        scope: UltraAuthorization.Scope?,
    ): SessionRevocation {
        if (!scopeCurrent(scope)) {
            return SessionRevocation(false, 0, null, "uid=$uid receipt=unknown:scope-changed")
        }
        val deadline = PageReadDeadline.currentNanos()
        if (deadline?.let { it - System.nanoTime() <= 0 } == true)
            return SessionRevocation(false, 0, null, "uid=$uid receipt=unknown:deadline-exceeded")
        return try {
        require(uid >= 0) { "SU_SESSION_UID_INVALID" }
        val resolver = context.contentResolver
        val extras = android.os.Bundle().apply {
            putInt("uid", uid)
            deadline?.let { putLong("deadlineNanos", it) }
        }
        if (!scopeCurrent(scope)) return SessionRevocation(false, 0, null, "uid=$uid receipt=unknown:scope-changed")
        val reply = com.maplesu.core.ui.util.ProviderCall.call(resolver,
            android.net.Uri.parse("content://dev.maplesu.manager.root_directory"), "revokeSessions", null, extras,
        ) ?: throw IllegalStateException("SU_SESSION_RECEIPT_MISSING")
        val killed = reply.getInt("killed", -1)
        val pending = reply.getInt("pendingCount", -1)
        if (!scopeCurrent(scope)) {
            SessionRevocation(false, killed.coerceAtLeast(0), null, "uid=$uid receipt=unknown:scope-changed")
        } else if (!reply.containsKey("pending") || killed < 0 || pending < 0 ||
            reply.getBoolean("pending", true) != (pending > 0)) {
            SessionRevocation(false, killed.coerceAtLeast(0), null, "uid=$uid receipt=invalid")
        } else SessionRevocation(true, killed, pending, "uid=$uid killed=$killed pendingCount=$pending")
    } catch (error: Exception) {
        SessionRevocation(false, 0, null, "uid=$uid receipt=unknown:" + error.javaClass.simpleName + ":" +
            error.message.orEmpty().take(512))
        }
    }

    /** Legacy count API never represents an unobserved/pending drain as completed. */
    @JvmStatic
    fun killSessions(context: Context, uid: Int): Int {
        val result = killSessionsDetailed(context, uid)
        check(!result.pending) { "SU_SESSION_DRAIN_PENDING; " + result.detail }
        return result.killed
    }

    internal fun completeSessionRevocation(context: Context, uid: Int, decision: Result): Result =
        if (decision.rejectedBeforeSubmission) decision
        else withSessionReceipt(decision, killSessionsDetailed(context, uid))

    internal fun completeSessionRevocation(
        context: Context,
        uid: Int,
        decision: Result,
        scope: UltraAuthorization.Scope?,
    ): Result {
        if (decision.rejectedBeforeSubmission) return decision
        if (!scopeCurrent(scope)) return withSessionReceipt(decision,
            SessionRevocation(false, 0, null, "uid=$uid receipt=unknown:scope-changed"))
        return withSessionReceipt(decision, killSessionsDetailed(context, uid, scope))
    }

    private fun withSessionReceipt(decision: Result, sessions: SessionRevocation): Result = decision.copy(
        pendingApply = decision.pendingApply || sessions.pending,
        sessionDrainPending = sessions.pending,
        code = decision.code ?: if (sessions.pending) "SU_SESSION_DRAIN_PENDING" else null,
        // Mirror watermark and session reap/drain are separate facts; do not rewrite the journal here.
        detail = listOf(decision.detail, "sessionDrain=" + if (sessions.pending) "pending; " else "complete; ",
            sessions.detail).filter { it.isNotEmpty() }.joinToString("; "),
    )

    /**
     * Re-runs a failed mirror (P2 `pendingApply`). Returns true when nothing is pending
     * afterwards. Called from the boot receiver and after a failed commit.
     */
    @JvmStatic
    @JvmOverloads
    fun reconcilePending(context: Context, force: Boolean = false): Boolean =
        reconcilePendingResult(context, null, force).succeeded

    internal fun reconcilePending(context: Context, scope: UltraAuthorization.Scope, force: Boolean = false): Boolean =
        reconcilePendingResult(context, scope, force).succeeded

    /** Reapply a freshly verified saved profile; this never submits a decision transaction. */
    internal fun reconcileSavedProfile(context: Context, scope: UltraAuthorization.Scope,
                                       profile: SuProfile, profileRevision: Long): Result =
        superuserTransactionLock.withPageDeadline({ Result.failure(it) }) {
        val read = snapshotDetailed(context, scope)
        val observed = read.snapshot ?: return@withPageDeadline Result.failure(
            read.code ?: SuCodes.SU_STORE_READ_FAILED, read.detail)
        if (observed.corrupt) return@withPageDeadline Result.failure(SuCodes.SU_STORE_READ_FAILED)
        if (observed.profileRev[profile.currentUid] != profileRevision)
            return@withPageDeadline Result.failure("PROFILE_SAVED_DECISION_CHANGED")
        val identity = AndroidApplicationIdentities(context).read(profile.currentUid)
            ?: return@withPageDeadline Result.failure(SuCodes.AUTH_IDENTITY_UNAVAILABLE)
        val saved = runCatching { ManagerSuProfiles.fromNative(ManagerSuProfiles.read(observed, profile.name, identity)) }
            .getOrNull()
        if (profile.name !in identity.members || saved != profile || observed.profileOf(profile.currentUid)?.profile != profile)
            return@withPageDeadline Result.failure("PROFILE_SAVED_DECISION_CHANGED")
        if (!scope.current()) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        fun complete(result: Result): Result {
            if (profile.allowSu) return result
            if (!scope.current()) return result.copy(pendingApply = true, sessionDrainPending = true,
                code = result.code ?: "SU_AUTH_SCOPE_CHANGED")
            val drained = completeSessionRevocation(context, profile.currentUid, result, scope)
            return if (scope.current()) drained else drained.copy(pendingApply = true,
                code = drained.code ?: "SU_AUTH_SCOPE_CHANGED")
        }
        if (!observed.pendingApply() && !hasPendingMarker(context)) return@withPageDeadline complete(
            Result(true, observed.rev, detail = "saved-profile-current"))
        val applied = reconcilePendingResult(context, scope, false, observed.rev, profile.currentUid)
        val after = snapshotDetailed(context, scope)
        val current = after.snapshot
        val confirmed = applied.succeeded && current?.rev == observed.rev && scope.current()
        complete(Result(true, observed.rev, pendingApply = !confirmed,
            code = if (confirmed) null else applied.code ?: after.code ?: SuCodes.SU_AUTH_APPLY_PENDING,
            detail = listOfNotNull("savedProfileRev=$profileRevision",
                current?.let { "observedRev=${it.rev}" }, applied.detail.takeIf { it.isNotEmpty() }, after.detail.takeIf { it.isNotEmpty() },
                current?.applied?.asReversed()?.maxByOrNull { it.rev }?.detail?.takeIf { it.isNotEmpty() })
                .joinToString("; ")))
    }

    private fun reconcilePendingResult(
        context: Context,
        scope: UltraAuthorization.Scope?,
        force: Boolean,
        expectedRevision: Long? = null,
        targetUid: Int? = null,
    ): Result = superuserTransactionLock.withPageDeadline({ Result.failure(it) }) {
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        val read = snapshotDetailed(context, scope)
        val current = read.snapshot ?: return@withPageDeadline Result.failure(
            read.code ?: SuCodes.SU_STORE_READ_FAILED, read.detail)
        if (expectedRevision != null && current.rev != expectedRevision)
            return@withPageDeadline Result.failure("SU_AUTH_REVISION_CHANGED")
        if (!force && !hasPendingMarker(context) && !current.pendingApply()) {
            if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
            clearPending(context)
            return@withPageDeadline if (scopeCurrent(scope)) Result(true, current.rev)
                else Result.failure("SU_AUTH_SCOPE_CHANGED")
        }
        val hookRoute = runCatching { HookRootExecutor.production(context).available() }.getOrDefault(false)
        val bootId = dev.maplesu.manager.runtime.BootId.read()
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        if (!force && hookRoute && targetUid == null &&
            deferredHookMirrorScope == Triple(bootId, activation, current.rev)
        ) {
            return@withPageDeadline Result(true, current.rev, detail = "hookRouteApplied=true mirrorPending=DEFERRED_CACHED")
        }
        val sdkTargetUid = targetUid.takeIf { scope != null }
        val mirror = if (scope == null) SuperuserMirrors.current(context)
            else SuperuserMirrors.forSdkScope(context, scope, sdkTargetUid)
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        val hookError = if (hookRoute) syncHookAllowlist(
            context, scope, current.rev, grantUidsForDecision(current, targetUid),
        ) else null
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED")
        val mirrored = runCatching { mirror.apply(current) }
            .getOrElse { MirrorOutcome.failure(it.javaClass.simpleName) }
        val outcome = targetMirrorWatermark(current, mirror.backend, sdkTargetUid, current.rev,
            SuperuserAppliedDelivery.withHookPublication(mirrored, hookError))
        if (!scopeCurrent(scope)) return@withPageDeadline Result.failure("SU_AUTH_SCOPE_CHANGED", outcome.detail)
        val recorded = markApplied(context, mirror.backend, current.rev, outcome, scope,
            targetUid = sdkTargetUid,
            targetRevision = sdkTargetUid?.let { SuperuserTargetReceipt.revision(current, it) })
        val recordedCurrent = recorded.ok && recorded.code == null && recorded.rev == current.rev &&
            recorded.pendingApply == !outcome.globalApplied
        // A deferred mirror (-19964: environment storage absent) is still in force on the
        // Hook route once its kernel allowlist is current. Keep the pending watermark so
        // the mirror is retried when storage exists, but do not report the committed
        // decision as unapplied where the route enforces it.
        val applied = SuperuserAppliedDelivery.decisionApplied(
            completed = outcome, recordedCurrent = recordedCurrent,
            // recordedCurrent already binds the applied record to current.rev.
            decisionRevMatches = true, hookRoute = hookRoute)
        if (!scopeCurrent(scope)) return@withPageDeadline recorded.copy(pendingApply = true,
            code = recorded.code ?: "SU_AUTH_SCOPE_CHANGED")
        if (recordedCurrent && outcome.globalApplied) {
            deferredHookMirrorScope = null
            clearPending(context)
        } else if (hookRoute && applied) {
            // Hook route enforces this revision; avoid repeating -19964 SDK mirror + markApplied
            // app_process spawns on every resume for the exact same revision in this boot.
            deferredHookMirrorScope = Triple(bootId, activation, current.rev)
            clearPending(context)
        } else {
            deferredHookMirrorScope = null
            markPending(context)
        }
        recorded.copy(pendingApply = !applied,
            code = recorded.code ?: SuCodes.SU_AUTH_APPLY_PENDING.takeUnless { applied },
            detail = listOf(outcome.detail, recorded.detail,
                SuperuserAppliedDelivery.detail(outcome, applied))
                .filter { it.isNotEmpty() }.joinToString("; "))
    }

    /**
     * A small app-private marker so the boot receiver can answer "is there anything to
     * retry?" without starting a root process on every boot. It is written only when a
     * mirror actually failed and cleared when one succeeds; it is never a decision input.
     */
    @JvmStatic
    fun hasPendingMarker(context: Context): Boolean = pendingMarker(context).isFile

    @JvmStatic
    fun markPending(context: Context) {
        runCatching {
            val file = pendingMarker(context)
            file.parentFile?.mkdirs()
            file.writeText(System.currentTimeMillis().toString())
        }
    }

    @JvmStatic
    fun clearPending(context: Context) {
        runCatching { pendingMarker(context).delete() }
    }

    private fun pendingMarker(context: Context): File {
        val protected = context.createDeviceProtectedStorageContext().dataDir
            ?: context.filesDir.parentFile ?: context.filesDir
        return File(protected, "superuser-pending-apply")
    }

    // --- internals ---------------------------------------------------------

    /** Decision transaction (root-side), then mirror (app-side), then the watermark. */
    private fun commit(context: Context, vararg arguments: String, targetUid: Int? = null): Result =
        commitWithScope(context, null, *arguments, targetUid = targetUid).first

    private fun commitWithScope(context: Context, scope: UltraAuthorization.Scope?, vararg arguments: String, targetUid: Int? = null):
        Pair<Result, UltraAuthorization.Scope?> {
        val activation = dev.maplesu.manager.workmode.ModeRuntime.activation
        return superuserTransactionLock.withPageDeadline({ Result.failure(it) to scope }) {
            if (dev.maplesu.manager.workmode.ModeRuntime.activation !== activation)
                return@withPageDeadline Result(false, code = "SU_AUTH_SCOPE_CHANGED", submissionPrevented = true) to scope
            val captured = scope ?: when (val resolution = resolve(context)) {
                is Resolution.OwnerSdk -> resolution.scope
                Resolution.Unavailable -> return@withPageDeadline Result(false,
                    code = SuCodes.SU_TRANSPORT_UNAVAILABLE, submissionPrevented = true) to null
                else -> null
            }
            if (dev.maplesu.manager.workmode.ModeRuntime.activation !== activation)
                return@withPageDeadline Result(false, code = "SU_AUTH_SCOPE_CHANGED", submissionPrevented = true) to captured
            commit(context, captured, *arguments, targetUid = targetUid) to captured
        }
    }

    private fun commit(context: Context, scope: UltraAuthorization.Scope?, vararg arguments: String, targetUid: Int? = null): Result =
        superuserTransactionLock.withPageDeadline({ Result.failure(it) }) {
        val transactionScope = scope
        if (!scopeCurrent(transactionScope)) return@withPageDeadline Result(false,
            code = "SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
        invalidateSnapshotCache()
        val reply = when (val outcome = runTool(context, transactionScope, *arguments)) {
            is RootToolOutcome.Ok -> outcome.payload
            is RootToolOutcome.Failed -> return@withPageDeadline outcome.result()
        }
        val kind = if (arguments.firstOrNull()?.startsWith("set-enabled:") == true) {
            OutcomeKind.SET_ENABLED
        } else OutcomeKind.TRANSACTION
        val outcome = parseOutcome(reply, kind = kind)
        if (!outcome.ok) return@withPageDeadline outcome
        if (arguments.firstOrNull() == "ensure-manager-grant" && outcome.detail == "manager-grant-current")
            return@withPageDeadline if (scopeCurrent(transactionScope)) outcome
                else Result.failure("SU_AUTH_SCOPE_CHANGED")
        DirectPolicy.invalidate()
        val snapshot = snapshot(context, transactionScope)
        val hookRoute = runCatching { HookRootExecutor.production(context).available() }.getOrDefault(false)
        val hookError = if (hookRoute && snapshot != null)
            syncHookAllowlist(context, transactionScope, snapshot.rev, grantUidsForDecision(snapshot, targetUid))
        else null
        // Every committed Hook decision, including WebUI writes, refreshes live
        // entry readiness. SDK synchronization is a separate transport step.
        runCatching {
            if (hookRoute) {
                dev.maplesu.manager.runtime.RuntimeDeployment.start(context)
            }
        }.onFailure {
            android.util.Log.w("MapleSU", "SU_AUTH_POST_FAILED ${it.javaClass.simpleName}")
        }
        val sdkTargetUid = targetUid.takeIf { transactionScope != null }
        val mirror = if (transactionScope == null) SuperuserMirrors.current(context)
            else SuperuserMirrors.forSdkScope(context, transactionScope, sdkTargetUid)
        if (snapshot == null) {
            val recorded = markApplied(context, mirror.backend, outcome.rev, MirrorOutcome.failure("snapshot-unavailable"),
                scope = transactionScope, decision = outcome, mirrorDetail = "snapshot-unavailable",
                targetUid = sdkTargetUid, targetRevision = sdkTargetUid?.let { outcome.rev })
            markPending(context)
            if (!recorded.ok) return@withPageDeadline recorded
            return@withPageDeadline outcome.copy(pendingApply = true, code = recorded.code ?: outcome.code,
                detail = listOf(outcome.detail, "snapshot-unavailable",
                    recorded.detail.takeUnless { recorded.succeeded }.orEmpty())
                    .filter { it.isNotEmpty() }.joinToString("; "))
        }
        val mirrored = runCatching { mirror.apply(snapshot) }
            .getOrElse { MirrorOutcome.failure(it.javaClass.simpleName + ":" + it.message) }
        val completed = targetMirrorWatermark(snapshot, mirror.backend, sdkTargetUid, outcome.rev,
            SuperuserAppliedDelivery.withHookPublication(mirrored, hookError))
        val recorded = markApplied(context, mirror.backend, snapshot.rev, completed,
            scope = transactionScope, decision = outcome, mirrorDetail = completed.detail,
            targetUid = sdkTargetUid,
            targetRevision = sdkTargetUid?.let { SuperuserTargetReceipt.revision(snapshot, it) })
        val recordedCurrent = recorded.ok && recorded.code == null && recorded.rev == snapshot.rev &&
            recorded.pendingApply == !completed.globalApplied && scopeCurrent(transactionScope)
        // A deferred mirror (-19964: no durable su_auth storage, environment not installed)
        // does not fail the decision on the hook route; the mirror watermark stays pending
        // and the boot reconcile retries it when the environment is Running.
        val applied = SuperuserAppliedDelivery.decisionApplied(
            completed = completed,
            recordedCurrent = recordedCurrent,
            decisionRevMatches = snapshot.rev == outcome.rev,
            hookRoute = hookRoute,
        )
        if (recordedCurrent && completed.globalApplied) clearPending(context) else markPending(context)
        if (!recorded.ok) return@withPageDeadline recorded
        outcome.copy(
            pendingApply = !applied,
            mirrorDeferred = completed.deferred,
            code = recorded.code ?: "SU_AUTH_SCOPE_CHANGED".takeUnless { scopeCurrent(transactionScope) }
                ?: "SU_AUTH_REVISION_CHANGED".takeUnless { snapshot.rev == outcome.rev }
                ?: outcome.code ?: SuCodes.SU_AUTH_APPLY_PENDING.takeUnless { applied },
            detail = listOf(outcome.detail, completed.detail,
                SuperuserAppliedDelivery.detail(completed, applied),
                recorded.detail.takeUnless { recorded.succeeded }.orEmpty())
                .filter { it.isNotEmpty() }.joinToString("; "),
        )
    }

    /** Active granted UIDs whose client delivery must succeed for this decision to apply. */
    internal fun grantUidsForDecision(snapshot: AuthorizationSnapshot, targetUid: Int? = null): Set<Int> {
        if (!snapshot.enabled || snapshot.switchPending) return emptySet()
        val active = snapshot.grants.keys.filterNot(snapshot::revoked).toHashSet()
        if (targetUid != null) return if (targetUid in active) setOf(targetUid) else emptySet()
        return snapshot.uidRev.entries.mapNotNullTo(LinkedHashSet()) { (uid, rev) ->
            uid.takeIf { rev == snapshot.rev && it in active }
        }
    }

    /** The kernel admits exec-redirected SU from its allowlist alone, so it must carry this decision. */
    private fun syncHookAllowlist(
        context: Context,
        scope: UltraAuthorization.Scope?,
        revision: Long,
        grantUids: Set<Int> = emptySet(),
    ): String? {
        return runCatching {
            // Never the cached snapshot: another process may have committed since.
            HookSuCompat.publishDetailed(context, revision) {
                snapshotDetailed(context, scope, force = true).snapshot
            }.failureForGrant(grantUids)
        }.getOrElse { "HOOK_SU_COMPAT_NATIVE_FAILED:${it.javaClass.simpleName}" }
            ?.also {
                deferredHookMirrorScope = null
                markPending(context)
            }
    }

    /** A target receipt cannot clear older backend work or cover another decision. */
    internal fun targetMirrorWatermark(snapshot: AuthorizationSnapshot, backend: String, targetUid: Int?,
                                       decisionRev: Long, outcome: MirrorOutcome): MirrorOutcome {
        if (!outcome.ok || targetUid == null) return outcome
        val previous = snapshot.applied.asReversed().firstOrNull {
            it.backend == backend && it.rev < decisionRev
        }
        val targetPackage = snapshot.grants[targetUid]?.packageName
            ?: snapshot.profiles[targetUid]?.identity?.packageName
        val priorRev = previous?.rev ?: 0L
        val onlyTargetTouched = previous?.ok == true &&
            snapshot.uidRev.entries.all { (uid, rev) -> uid == targetUid || rev <= priorRev } &&
            snapshot.profileRev.entries.all { (uid, rev) -> uid == targetUid || rev <= priorRev } &&
            snapshot.tombs.all { tomb ->
                tomb.uid == targetUid || tomb.rev <= priorRev ||
                    (targetPackage != null && tomb.uid !in snapshot.grants && tomb.packageName == targetPackage)
            }
        val targetRev = maxOf(snapshot.uidRevOf(targetUid), snapshot.tombRev(targetUid),
            snapshot.profileRev[targetUid] ?: 0L)
        val complete = outcome.globalApplied && decisionRev > 0 && snapshot.rev == decisionRev && targetRev == decisionRev &&
            !snapshot.switchPending && snapshot.pendingApplyRev == decisionRev &&
            onlyTargetTouched
        return if (complete) outcome else outcome.copy(globalApplied = false,
            detail = "SDK_UID_TARGET_APPLIED_GLOBAL_PENDING:$targetUid ${outcome.detail}".trimEnd())
    }

    private fun markApplied(
        context: Context,
        backend: String,
        rev: Long,
        outcome: MirrorOutcome,
        scope: UltraAuthorization.Scope? = null,
        decision: Result? = null,
        mirrorDetail: String = "",
        targetUid: Int? = null,
        targetRevision: Long? = null,
    ): Result {
        fun failedMark(failed: Result, known: Boolean): Result {
            if (decision == null) return failed
            val markState = when {
                failed.submissionPrevented -> "not-submitted"
                known -> "failed"
                else -> "unknown"
            }
            val detail = listOf(failed.detail,
                "decisionRev=${decision.rev} markApplied=$markState",
                if (known) "markRev=${failed.rev} markPending=${failed.pendingApply}" else "",
                decision.detail, mirrorDetail).filter { it.isNotEmpty() }.joinToString("; ")
            // A later delivery receipt does not erase this invocation's confirmed decision.
            return failed.copy(ok = decision.ok, rev = decision.rev, pendingApply = true, detail = detail)
        }
        val detail = Base64.getEncoder().encodeToString(outcome.detail.toByteArray(Charsets.UTF_8))
        val arguments = mutableListOf("mark-applied", backend, rev.toString(),
            if (outcome.globalApplied) "1" else "0", detail)
        if (targetUid != null && targetRevision != null) {
            arguments += listOf(targetUid.toString(), targetRevision.toString(), if (outcome.ok) "1" else "0")
        }
        val reply = when (val reply = runTool(context, scope, *arguments.toTypedArray())) {
            is RootToolOutcome.Ok -> reply
            is RootToolOutcome.Failed -> return failedMark(reply.result(), reply.receiptKnown)
        }
        val recorded = parseOutcome(reply.payload)
        if (!recorded.ok) return failedMark(recorded, known = false)
        val checked = if (recorded.rev == rev && recorded.pendingApply == !outcome.globalApplied) recorded
        else recorded.copy(ok = false, code = recorded.code ?: SuCodes.SU_TRANSPORT_UNAVAILABLE,
            detail = "expectedRev=$rev observedRev=${recorded.rev} pending=${recorded.pendingApply} ${recorded.detail}")
        if (!checked.ok) return failedMark(checked, known = true)
        return if (checked.ok && !scopeCurrent(scope)) checked.copy(pendingApply = true) else checked
    }

    /**
     * Collects the legacy stores that currently exist. `null` means "the question could
     * not be answered" (no transport); an empty list means "nothing to import now".
     */
    private fun legacySources(
        context: Context,
        snapshot: AuthorizationSnapshot,
        scope: UltraAuthorization.Scope?,
    ): List<SuperuserLegacySource>? {
        if (!scopeCurrent(scope)) return null
        val sources = ArrayList<SuperuserLegacySource>()
        val migrated = snapshot.migrated
        if (!migrated.containsKey(SuperuserMigration.SOURCE_JAILBREAK)) {
            val uids = JailbreakGrantStore.grantedUids(context)
            if (uids.isNotEmpty()) {
                sources += SuperuserLegacySource(SuperuserMigration.SOURCE_JAILBREAK, uids = uids)
            }
        }
        if (!scopeCurrent(scope)) return null
        if (!migrated.containsKey(SuperuserMigration.SOURCE_ULTRA) &&
            (scope != null || UltraAuthorization.isActive(context))) {
            val packages = runCatching {
                val refreshed = if (scope == null) UltraAuthorization.refresh(context) else UltraAuthorization.refresh(scope)
                if (!refreshed) return null
                UltraAuthorization.grantedPackages().also { if (!scopeCurrent(scope)) return null }
            }.getOrElse { if (scope != null) return null else emptySet() }
            if (packages.isNotEmpty()) {
                sources += SuperuserLegacySource(SuperuserMigration.SOURCE_ULTRA, packages = packages)
            }
        }
        if (!scopeCurrent(scope)) return null
        if (!migrated.containsKey(SuperuserMigration.SOURCE_KSU)) {
            val packages = SuperuserMirrors.ksuAllowlistedPackages(context)
            if (!packages.isNullOrEmpty()) {
                sources += SuperuserLegacySource(SuperuserMigration.SOURCE_KSU, packages = packages)
            }
        }
        return sources.takeIf { scopeCurrent(scope) }
    }

    private fun journalOf(snapshot: AuthorizationSnapshot): SuperuserJournal = SuperuserJournal(
        rev = snapshot.rev,
        uidRev = snapshot.uidRev.mapKeys { it.key.toString() },
        tombs = snapshot.tombs,
        applied = snapshot.applied,
        migrated = snapshot.migrated,
        unresolved = snapshot.unresolved,
        pendingApplyRev = snapshot.pendingApplyRev,
        profileRev = snapshot.profileRev.mapKeys { it.key.toString() },
    )

    /**
     * Runs one tool operation and classifies its answer once.
     *
     * <p>Every failure is fail-closed: no gate / no root / an `ERR` line maps to
     * [SuCodes.SU_TRANSPORT_UNAVAILABLE], and a child killed by the App's inherited
     * seccomp filter (`SIGSYS`, exit 159) maps to
     * [SuCodes.SU_PRIVILEGED_PATH_SECCOMP_BLOCKED]. There is no path here that invents a
     * successful revision.
     */
    internal fun runTool(context: Context, vararg arguments: String): RootToolOutcome =
        runTool(context, null, *arguments)

    private fun runTool(context: Context, scope: UltraAuthorization.Scope?, vararg arguments: String): RootToolOutcome {
        if (!scopeCurrent(scope)) return RootToolOutcome.Failed("SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
        val outcome = if (scope != null) {
            val command = command(context, *arguments, hook = false)
            if (!scope.current()) return RootToolOutcome.Failed("SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
            runSdkTool(scope.client, command)
        } else {
            val resolution = resolve(context)
            val command = command(context, *arguments, hook = resolution is Resolution.Hook)
            when (resolution) {
                is Resolution.Hook -> {
                    val result = NativeSu.executeScript(
                        resolution.gate,
                        command,
                        File(context.filesDir, NativeSu.FALLBACK_NAME),
                    )
                    RootToolOutcome.parse(result.code, result.out)
                }
                is Resolution.BootSdk -> runSdkTool(UltraSdkSession.client(context, resolution.session), command)
                is Resolution.OwnerSdk -> {
                    if (!resolution.scope.current()) RootToolOutcome.Failed("SU_AUTH_SCOPE_CHANGED", submissionPrevented = true)
                    else runSdkTool(resolution.scope.client, command).let {
                        if (resolution.scope.current()) it else RootToolOutcome.Failed("SU_AUTH_SCOPE_CHANGED")
                    }
                }
                Resolution.Direct -> {
                    val result = DirectRoot.run(context, command)
                    RootToolOutcome.parse(result.code, result.output)
                }
                Resolution.Unavailable -> RootToolOutcome.Failed(SuCodes.SU_TRANSPORT_UNAVAILABLE)
            }
        }
        if (outcome is RootToolOutcome.Failed &&
            outcome.code == SuCodes.SU_PRIVILEGED_PATH_SECCOMP_BLOCKED
        ) {
            // Name the failure once. The operation name is safe; arguments (a migration
            // plan) are never logged.
            android.util.Log.w(
                "MapleSU",
                "SU_PRIVILEGED_PATH_SECCOMP_BLOCKED op=" + (arguments.firstOrNull() ?: "-"),
            )
        }
        return outcome
    }

    private fun runSdkTool(client: UltraRuntimeClient, command: String): RootToolOutcome {
        val wrapped = UltraRootCommandReceipt(command)
        val receipt = client.runRootCommand(wrapped.command)
        val result = wrapped.decodeSdk(receipt, client::decodeText)
        if (!receipt.succeeded) return RootToolOutcome.Failed(
            SuCodes.SU_TRANSPORT_UNAVAILABLE, detail = result.detail,
        )
        return RootToolOutcome.parse(result.code, result.output)
    }

    private fun scopeCurrent(scope: UltraAuthorization.Scope?): Boolean = scope?.current?.invoke() != false

    /**
     * The exact `app_process` invocation, the same shape `DirectPolicy` already uses.
     *
     * <p>The audit path is an argument because the root tool no longer creates a
     * `Context`; it is the same device-protected file `SuAuditLog.file(context)` names,
     * so the root tool and the app still append to one log.
     */
    internal fun command(context: Context, vararg arguments: String, hook: Boolean = false): String {
        val application = context.applicationContext
        val legacy = File(application.noBackupFilesDir, "authorizations.bin").absolutePath
        val audit = SuAuditLog.file(application).absolutePath
        return buildString {
            append("CLASSPATH=").append(quote(application.applicationInfo.sourceDir))
            // ServiceManager evaluates the caller's SELinux domain in its own process.
            // The Hook kernel domain cannot find package_service there. Scope the shell
            // domain to this UID-0 tool so it can verify package identities through Binder.
            append(" exec ")
            if (hook) append("/system/bin/runcon u:r:shell:s0 ")
            append("/system/bin/app_process /system/bin ")
            append(TOOL).append(' ')
            append(application.applicationInfo.uid).append(' ')
            append(quote(legacy)).append(' ')
            append(quote(audit)).append(' ')
            arguments.joinTo(this, " ") { quote(it) }
        }
    }

    private fun snapshotOf(reply: RootToolOutcome.Ok): AuthorizationSnapshot? {
        val wire = reply.payload.substringAfter("wire=", "").substringBefore(' ')
        if (wire.isEmpty()) return null
        return SuperuserWire.decode(wire)
    }

    internal enum class OutcomeKind { TRANSACTION, SET_ENABLED }

    // Keep the existing entry point; a prior revision is never proof of a new receipt.
    @Suppress("UNUSED_PARAMETER")
    internal fun parseOutcome(payload: String, defaultRev: Long = 0): Result =
        parseOutcome(payload, OutcomeKind.TRANSACTION)

    internal fun parseOutcome(payload: String, kind: OutcomeKind): Result {
        val fields = LinkedHashMap<String, String>()
        fun invalid(reason: String): Result = Result.failure(
            SuCodes.SU_STORE_WRITE_FAILED,
            listOf("invalid-result:$reason", fields["detail"].orEmpty(),
                fields["code"]?.takeUnless { it == "OK" }?.let { "code=$it" }.orEmpty())
                .filter { it.isNotEmpty() }.joinToString("; "),
        )
        var fieldError: String? = null
        for (token in payload.split(' ').filter { it.isNotEmpty() }) {
            val separator = token.indexOf('=')
            if (separator <= 0) {
                fieldError = fieldError ?: "field"
                continue
            }
            val key = token.substring(0, separator)
            if (key in fields) fieldError = fieldError ?: "duplicate-field"
            else fields[key] = token.substring(separator + 1)
        }
        fieldError?.let { return invalid(it) }
        val allowed = when (kind) {
            OutcomeKind.TRANSACTION -> setOf("rev", "pending", "detail", "code")
            OutcomeKind.SET_ENABLED -> setOf("enabled", "rev", "pending", "detail", "code")
        }
        if (fields.keys.any { it !in allowed }) return invalid("unexpected-field")
        val revision = fields["rev"] ?: return invalid("missing-rev")
        val rev = revision.toLongOrNull()?.takeIf { it >= 0 } ?: return invalid("invalid-rev")
        val pending = when (kind) {
            OutcomeKind.TRANSACTION -> when (fields["pending"]) {
                "0" -> false
                "1" -> true
                null -> return invalid("missing-pending")
                else -> return invalid("invalid-pending")
            }
            OutcomeKind.SET_ENABLED -> {
                if (fields["enabled"] !in setOf("true", "false")) return invalid("invalid-enabled")
                when (fields["pending"]) {
                    null -> if (fields.keys == setOf("enabled", "rev")) false
                        else return invalid("missing-pending")
                    "0" -> false
                    "1" -> true
                    else -> return invalid("invalid-pending")
                }
            }
        }
        if (fields["code"] == "") return invalid("invalid-code")
        return Result(
            ok = true,
            rev = rev,
            code = fields["code"]?.takeUnless { it == "OK" },
            pendingApply = pending,
            detail = fields["detail"].orEmpty(),
        )
    }

    /** Which transport this mode offers; pure, so the host test can assert the table. */
    internal enum class Transport { HOOK, BOOT_SDK, DIRECT, NONE }

    internal fun transportOf(
        hookBackend: Boolean,
        ultraActive: Boolean,
        bootSdk: Boolean = false,
    ): Transport = when {
        hookBackend -> Transport.HOOK
        bootSdk -> Transport.BOOT_SDK
        // The Ultra kernel restarts if the one-shot root runtime is started; refusing by
        // name is the honest answer and keeps the "no faked success" rule.
        ultraActive -> Transport.NONE
        else -> Transport.DIRECT
    }

    /**
     * One resolved transport: the gate travels with the decision, so "which transport"
     * and "which token" cannot be answered from two different reads.
     */
    internal sealed interface Resolution {
        data class Hook(val gate: SuGate.Gate) : Resolution
        data class BootSdk(val session: UltraBootSdkSession) : Resolution
        data class OwnerSdk(val scope: UltraAuthorization.Scope) : Resolution
        object Direct : Resolution
        object Unavailable : Resolution
    }

    /**
     * Resolves the transport *and* the gate for one command.
     *
     * <p>On the hook route the authority is the helper's own record, not anything this
     * process remembers: the live attempt must be [JailbreakStatus.STAGE_DAEMON_READY],
     * its published state must be [SuGate.ARMED], and [SuGate.read] must yield an armed
     * gate bound to *this* attempt and boot. The status record alone is observability -
     * it can never arm anything - which is why both conditions are required.
     *
     * <p>Every missing part answers [Resolution.Unavailable]: there is deliberately no
     * fallback to [Resolution.Direct] when the mode says hook, so a broken L3 gate
     * cannot silently reach a different root path.
     */
    internal fun resolve(context: Context): Resolution {
        val status = runCatching { JailbreakStatus.read(context) }.getOrNull()
        val ultraMode = dev.maplesu.manager.workmode.ModeRuntime.active == dev.maplesu.manager.workmode.WorkMode.LITE
        if (ultraMode && !UltraSdkCredentials.hookWithoutSdk(context)) {
            if (UltraSdkCredentials.suspended(context)) return Resolution.Unavailable
            val scope = UltraAuthorization.captureScope(context) ?: return Resolution.Unavailable
            return Resolution.OwnerSdk(scope)
        }
        if (status?.rootBackend != JailbreakRequest.BACKEND_HOOK) {
            val ultraActive = ultraMode || runCatching { UltraAuthorization.isActive(context) }.getOrDefault(false)
            return if (transportOf(false, ultraActive) == Transport.DIRECT) {
                Resolution.Direct
            } else {
                Resolution.Unavailable
            }
        }
        val gate = hookGate(status, SuGate.read(context, status.attemptId, status.bootId))
        return when {
            gate.armed -> Resolution.Hook(gate)
            else -> Resolution.Unavailable
        }
    }

    /**
     * The one predicate that turns "hook mode" into a usable transport.
     *
     * <p>All three facts are required and each is checked against the binding, not a
     * default: the attempt reached `DAEMON_READY` for this boot, the record mirrored
     * `suGate=ARMED`, and the root-owned daemon record is bound to the same attempt and
     * boot with a non-zero 64-bit token ([SuGate.Gate.armed]). Pure, so the whole
     * fail-closed table is host-testable without a device or a root-owned file.
     */
    internal fun hookGate(status: JailbreakStatus?, gate: SuGate.Gate): SuGate.Gate {
        if (status == null) return SuGate.Gate.UNAVAILABLE_GATE
        if (status.stage != JailbreakStatus.STAGE_DAEMON_READY) return SuGate.Gate.UNAVAILABLE_GATE
        if (status.suGate != SuGate.ARMED) return SuGate.Gate.UNAVAILABLE_GATE
        // §6.2: a carrier proof must describe this attempt and boot; a stale proof is
        // treated exactly like no proof at all.
        if (!carrierBindsAttempt(status)) return SuGate.Gate.UNAVAILABLE_GATE
        val attempt = status.attemptId
        val bootId = status.bootId
        if (attempt.isNullOrBlank() || bootId.isNullOrBlank()) return SuGate.Gate.UNAVAILABLE_GATE
        // The record and the status must describe the same attempt and boot; a gate read
        // for another binding is not this attempt's gate even if it says ARMED.
        if (gate.attempt != attempt || gate.bootId != bootId) return SuGate.Gate.UNAVAILABLE_GATE
        return if (gate.armed) gate else SuGate.Gate.UNAVAILABLE_GATE
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}

/** The token's tested acceptance predicate; transport creation remains root-read-only. */
internal fun currentIdentityReadMatches(owner: Any, scope: Any, observedRevision: Long, revision: Long,
                                       identities: Map<Int, ApplicationIdentity>, uid: Int, packageName: String,
                                       allow: Boolean, current: () -> Boolean): Boolean =
    scope === owner && observedRevision == revision && current() &&
        (!allow || identities[uid]?.members?.containsKey(packageName) == true)
