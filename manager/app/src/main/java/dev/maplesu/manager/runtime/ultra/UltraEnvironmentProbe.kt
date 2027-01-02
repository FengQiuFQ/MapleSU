package dev.maplesu.manager.runtime.ultra

import android.content.Context
import android.os.Looper
import android.os.Process
import android.os.SystemClock
import android.util.Log
import dev.maplesu.manager.workmode.ModeActivation
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import dev.maplesu.manager.modules.webui.ModuleWebUiSessions
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock

/** Bounded off-main observations; reads never install, pair, or change global policy. */
object UltraEnvironmentProbe {
    enum class State { Running, NotInstalled, Fault, Unknown, NoKey }
    data class Snapshot(
        val state: State = State.Unknown,
        val observedAtElapsedMs: Long = -1,
        val observedAtWallClockMs: Long = 0,
        val detail: String? = null,
        val kernelRootVerified: Boolean = false,
        val kernelChannelAbsent: Boolean = false,
        val managerOwnerIdentity: UltraRuntimeClient.ManagerOwnerIdentity? = null,
        internal val modeActivation: ModeActivation = ModeRuntime.activation,
        val sdkChannelAvailable: Boolean = false,
        val legacyCredentialFingerprint: String? = null,
        val rootProbeDetail: String? = null,
        val ownerProbeDetail: String? = null,
        val managerSuFailureDetail: String? = null,
        internal val observedBootId: String? = null,
        val environmentProbeDetail: String? = null,
    ) {
        val rootAvailable: Boolean get() = kernelRootVerified &&
            state in setOf(State.Running, State.Fault, State.Unknown, State.NotInstalled)
    }

    private const val TAG = "MapleSUUltraProbe"
    private const val CACHE_TTL_MS = 15_000L
    private val ADMISSION_FAILURES = setOf("MAPLESU_SDK_BUSY", "MAPLESU_SDK_INTERRUPTED", "MAPLESU_SDK_DEADLINE_EXCEEDED")
    private val snapshots = MutableStateFlow(Snapshot())
    private val snapshot: Snapshot get() = snapshots.value
    private val lock = Any()
    private val probeLock = ReentrantLock()
    private var revision = 0L
    private var snapshotBootId: String? = null
    @Volatile private var ownerAbsentScope: Pair<String?, ModeActivation>? = null
    @Volatile private var legacyRootVerifiedScope: Triple<String?, String, ModeActivation>? = null
    private val refreshing = AtomicBoolean(false)
    private val executor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "maplesu-ultra-probe").apply { isDaemon = true }
    }

    val observations: Flow<Snapshot> = combine(snapshots, ModeRuntime.detectionRevision) { observation, _ ->
        if (observation.modeActivation === ModeRuntime.activation) observation else Snapshot()
    }.distinctUntilChanged()
    val states: Flow<State> = observations.map { it.state }.distinctUntilChanged()
    val rootAvailability: Flow<Boolean> = observations.map { it.rootAvailable }.distinctUntilChanged()

    fun current(): State = currentSnapshot().state
    fun currentSnapshot(): Snapshot = snapshot.takeIf { it.modeActivation === ModeRuntime.activation } ?: Snapshot()
    internal fun currentSnapshot(context: Context): Snapshot = synchronized(lock) {
        val owner = snapshot.managerOwnerIdentity
        scopeOwnerSnapshot(currentSnapshot(), snapshot.managerOwnerIdentity,
            UltraEnvironmentAutoSetup.currentBootId(), snapshotBootId,
            UltraSdkCredentials.suspended(context), UltraSdkCredentials.hookWithoutSdk(context),
            if (owner == null) UltraLegacyCredential.read(context)?.fingerprint else null)
    }

    /** Export the existing observation before diagnostic collection makes any SDK calls. */
    internal fun diagnostics(observation: Snapshot): String = buildString {
        appendLine("environment.snapshotBoot=${observation.observedBootId}")
        appendLine("environment.snapshotElapsedMs=${observation.observedAtElapsedMs}")
        appendLine("environment.snapshotWallClockMs=${observation.observedAtWallClockMs}")
        appendLine("environment.state=${observation.state}")
        appendLine("environment.sdkChannelAvailable=${observation.sdkChannelAvailable}")
        appendLine("environment.kernelRootVerified=${observation.kernelRootVerified}")
        appendLine("environment.kernelChannelAbsent=${observation.kernelChannelAbsent}")
        appendLine("environment.detail=${UltraSdkLogging.redact(observation.detail)}")
        appendLine("managerOwnerIdentity=${observation.managerOwnerIdentity}")
        for ((label, detail) in listOf("environment" to observation.environmentProbeDetail,
            "rootProbe" to observation.rootProbeDetail, "managerSu" to observation.managerSuFailureDetail)) {
            detail?.let { appendLine("$label.rawReceipt=${UltraSdkLogging.redact(it)}") }
        }
        observation.ownerProbeDetail?.let {
            appendLine("ownerProbe.role=retained_failed_queries; current_snapshot_is_separate")
            appendLine("ownerProbe.snapshotBoot=${observation.observedBootId} snapshotElapsedMs=${observation.observedAtElapsedMs}")
            appendLine("ownerProbe.rawReceipt=${UltraSdkLogging.redact(it)}")
        }
    }

    internal fun publishManagerSuDiagnostic(context: Context, expected: Snapshot, detail: String?): Boolean = synchronized(lock) {
        val current = currentSnapshot(context)
        val boot = UltraEnvironmentAutoSetup.currentBootId()
        if (!managerSuDiagnosticScopeCurrent(expected, current, boot)) return@synchronized false
        snapshots.value = current.copy(managerSuFailureDetail = detail?.takeIf(String::isNotBlank))
        true
    }

    internal fun managerSuDiagnosticScopeCurrent(expected: Snapshot, current: Snapshot, boot: String?): Boolean =
        !boot.isNullOrBlank() && expected.observedBootId == boot && current.observedBootId == boot &&
            expected.modeActivation === ModeRuntime.activation && current.modeActivation === expected.modeActivation &&
            if (expected.managerOwnerIdentity != null) {
                expected.managerOwnerIdentity.fullUid == Process.myUid() &&
                    current.managerOwnerIdentity == expected.managerOwnerIdentity
            } else {
                current.managerOwnerIdentity == null && expected.legacyCredentialFingerprint != null &&
                    current.legacyCredentialFingerprint == expected.legacyCredentialFingerprint
            }
    internal fun webUiOwnerScope(context: Context): ModuleWebUiSessions.OwnerScope? =
        currentSnapshot(context).managerOwnerIdentity?.takeIf { ModeRuntime.active != WorkMode.KSU }?.let {
            ModuleWebUiSessions.OwnerScope(it.fullUid, it.epoch, it.hostInstance)
        }
    internal fun scopeOwnerSnapshot(observation: Snapshot, owner: UltraRuntimeClient.ManagerOwnerIdentity?,
                                   bootId: String?, observedBootId: String?, suspended: Boolean,
                                   hookActive: Boolean = false,
                                   legacyCredentialFingerprint: String? = null): Snapshot = when {
        bootId.isNullOrBlank() || bootId != observedBootId || suspended || hookActive -> Snapshot()
        owner != null && owner.fullUid == Process.myUid() && observation.managerOwnerIdentity == owner -> observation
        owner == null && observation.managerOwnerIdentity == null && legacyCredentialFingerprint != null &&
            observation.legacyCredentialFingerprint == legacyCredentialFingerprint -> observation
        owner == null && observation.managerOwnerIdentity == null && legacyCredentialFingerprint == null &&
            observation.legacyCredentialFingerprint == null ->
            observation.copy(kernelRootVerified = false)
        else -> Snapshot()
    }

    fun isRootAvailable(context: Context): Boolean = usesUltraBackend(context) && currentSnapshot(context).rootAvailable
    fun isKernelRootVerified(context: Context): Boolean = ModeRuntime.active != WorkMode.KSU && currentSnapshot(context).kernelRootVerified
    internal fun hasCurrentRootProof(context: Context): Boolean = rootProofCurrent(currentSnapshot(context), SystemClock.elapsedRealtime())
    internal fun rootProofCurrent(observation: Snapshot, nowElapsedMs: Long): Boolean = observation.rootAvailable &&
        observation.observedAtElapsedMs >= 0 && nowElapsedMs - observation.observedAtElapsedMs in 0 until CACHE_TTL_MS
    fun isRunning(): Boolean = current() == State.Running
    fun isSafeMode(): Boolean = ModeRuntime.active != WorkMode.KSU && current() == State.Fault
    fun isSafeMode(context: Context): Boolean = usesUltraBackend(context) && currentSnapshot(context).state == State.Fault
    fun usesUltraBackend(context: Context): Boolean = ModeRuntime.active == WorkMode.LITE &&
        !UltraSdkCredentials.hookWithoutSdk(context)

    fun invalidateAvailability() = synchronized(lock) {
        revision++
        ownerAbsentScope = null
        legacyRootVerifiedScope = null
        // A failed command invalidates health, not the authenticated caller identity.
        publishSnapshot(if (snapshot.modeActivation === ModeRuntime.activation) {
            if (snapshot.state == State.Fault) snapshot.copy(observedAtElapsedMs = -1)
            else Snapshot(managerOwnerIdentity = snapshot.managerOwnerIdentity, observedBootId = snapshot.observedBootId)
        } else Snapshot())
    }

    fun requestRefresh(context: Context) {
        if (!refreshing.compareAndSet(false, true)) return
        val app = context.applicationContext
        executor.execute {
            try { refresh(app, force = false) }
            catch (error: Exception) { Log.w(TAG, "Ultra observation deferred", error) }
            finally { refreshing.set(false) }
        }
    }

    fun refresh(context: Context, force: Boolean = true): State = observe(context, force, fresh = false).state

    /** The returned value belongs to this read; retained runtime observations are never substituted. */
    internal fun refresh(context: Context, expectedCurrent: () -> Boolean): State =
        observe(context, force = true, fresh = false, expectedCurrent = expectedCurrent).state

    internal fun observeFresh(context: Context, priorOwnerObservation: Snapshot? = null,
                              expectedCurrent: () -> Boolean = { true }): Snapshot =
        observe(context, force = true, fresh = true, expectedCurrent = expectedCurrent,
            priorOwnerObservation = priorOwnerObservation)

    /** Identity discovery never waits for a health worker or starts a Root operation. */
    internal fun observeFreshIdentity(context: Context): Snapshot {
        check(Looper.myLooper() != Looper.getMainLooper()) { "ULTRA_PROBE_BACKGROUND_THREAD_REQUIRED" }
        val app = context.applicationContext
        val activation = ModeRuntime.activation
        val boot = UltraEnvironmentAutoSetup.currentBootId()
        val removalCurrent = dev.maplesu.manager.modules.UltraRootKeyStore.captureOwnerMarker(app)
        fun current(): Boolean {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            return ModeRuntime.activation === activation &&
                (boot == null || observedBoot == null || observedBoot == boot) && removalCurrent()
        }
        val client = UltraRuntimeClient().scoped(::current)
        val observed = observeFreshIdentity(::current, client::queryManagerOwnerIdentity, activation,
            installationKnown = { UltraEnvironmentUpgrade.installedKernelKnown(app) ||
                UltraEnvironmentUpgrade.inProgress })
        val result = observed.copy(observedBootId = boot, ownerProbeDetail = observed.ownerProbeDetail?.let {
            ownerProbeDiagnostic(it, boot, activation, observed.observedAtElapsedMs)
        })
        if (result.managerOwnerIdentity != null || result.kernelChannelAbsent) {
            synchronized(lock) {
                if (current() && (snapshot.modeActivation !== activation || snapshotBootId != boot ||
                        (snapshot.managerOwnerIdentity == null && result.managerOwnerIdentity != null))) {
                    snapshotBootId = boot
                    publishSnapshot(result, activation)
                }
            }
        }
        return result
    }

    internal fun observeFreshIdentity(
        current: () -> Boolean,
        queryOwner: () -> UltraRuntimeClient.ManagerOwnerIdentityResult,
        activation: ModeActivation = ModeRuntime.activation,
        installationKnown: () -> Boolean = { false },
    ): Snapshot {
        fun unknown(detail: String) = Snapshot(detail = detail, modeActivation = activation)
        fun allowed() = !Thread.currentThread().isInterrupted && current()
        if (!allowed()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
        return try {
            val observed = queryOwner()
            if (!allowed()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
            val owner = observed.identity?.takeIf { observed.receipt.succeeded && it.fullUid == Process.myUid() }
            val channelAbsent = !observed.receipt.succeeded && observed.receipt.sdkError == "ERR_MODULE_NO_BOOT" &&
                observed.receipt.sdkErrorCode == -19998 && observed.identity == null
            val notInstalled = channelAbsent && !installationKnown()
            if (!allowed()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
            Snapshot(
                state = if (notInstalled) State.NotInstalled else State.Unknown,
                kernelChannelAbsent = channelAbsent,
                observedAtElapsedMs = SystemClock.elapsedRealtime(),
                observedAtWallClockMs = System.currentTimeMillis(),
                detail = observationDetail(observed.receipt, invalidIdentity = owner == null && observed.receipt.succeeded),
                ownerProbeDetail = observed.receipt.raw.takeIf { owner == null },
                managerOwnerIdentity = owner,
                modeActivation = activation,
            )
        } catch (error: Exception) {
            if (error is java.util.concurrent.CancellationException) throw error
            if (error is InterruptedException) {
                Thread.currentThread().interrupt()
                return unknown("MAPLESU_SDK_INTERRUPTED")
            }
            unknown("ULTRA_PROBE_FAILED:${error.message ?: error.javaClass.simpleName}")
        }
    }

    private fun observe(context: Context, force: Boolean, fresh: Boolean,
                        expectedCurrent: () -> Boolean = { true },
                        priorOwnerObservation: Snapshot? = null): Snapshot {
        check(Looper.myLooper() != Looper.getMainLooper()) { "ULTRA_PROBE_BACKGROUND_THREAD_REQUIRED" }
        val app = context.applicationContext
        val activation = ModeRuntime.activation
        fun unknown(detail: String) = Snapshot(detail = detail, modeActivation = activation)
        val boot = UltraEnvironmentAutoSetup.currentBootId()
        val removalCurrent = dev.maplesu.manager.modules.UltraRootKeyStore.captureOwnerMarker(app)
        fun current(): Boolean {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            return expectedCurrent() && !Thread.currentThread().isInterrupted && ModeRuntime.activation === activation &&
                (fresh || ModeRuntime.active != WorkMode.KSU) &&
                (boot == null || observedBoot == null || observedBoot == boot) && removalCurrent()
        }
        if (!current()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
        // Lock-free fast path for concurrent passive readers: reuse a fresh scoped
        // snapshot (owner OR legacy/jailbreak) without blocking on probeLock or firing
        // redundant queryManagerOwnerIdentity / environmentState / id -u calls.
        if (!force && !fresh) {
            val fast = currentSnapshot(app)
            val fastAge = if (fast.observedAtElapsedMs >= 0) SystemClock.elapsedRealtime() - fast.observedAtElapsedMs else Long.MAX_VALUE
            if (fast.observedBootId == boot &&
                canReuse(fast.state, fastAge, fast.kernelRootVerified || fast.kernelChannelAbsent) &&
                (fast.kernelRootVerified || fast.kernelChannelAbsent || fast.state == State.Running)
            ) {
                return fast
            }
        }
        val acquired = if (fresh) {
            probeLock.tryLock()
        } else {
            val deadlineNanos = dev.maplesu.manager.runtime.PageReadDeadline.currentNanos()
            val waitMs = if (deadlineNanos == null) 1_500L
                else ((deadlineNanos - System.nanoTime()) / 1_000_000L).coerceIn(0L, 1_500L)
            if (probeLock.tryLock()) true
            else if (waitMs <= 0L) false
            else try {
                probeLock.tryLock(waitMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                false
            }
        }
        if (!acquired) return if (fresh) unknown("MAPLESU_SDK_BUSY") else currentSnapshot(app)
        val expectedRevision = synchronized(lock) { revision }
        try {
            // Double-check cache after acquiring probeLock so waiting concurrent callers
            // immediately reuse the snapshot just populated by the previous holder.
            if (!force && !fresh) {
                val cachedNow = currentSnapshot(app)
                val cachedAge = if (cachedNow.observedAtElapsedMs >= 0) SystemClock.elapsedRealtime() - cachedNow.observedAtElapsedMs else Long.MAX_VALUE
                if (cachedNow.observedBootId == boot &&
                    canReuse(cachedNow.state, cachedAge, cachedNow.kernelRootVerified || cachedNow.kernelChannelAbsent) &&
                    (cachedNow.kernelRootVerified || cachedNow.kernelChannelAbsent || cachedNow.state == State.Running)
                ) {
                    return cachedNow
                }
            }
            val priorOwnerProbeDetail = priorOwnerObservation?.takeIf {
                it.modeActivation === activation && boot != null && it.observedBootId == boot
            }?.ownerProbeDetail
            val client = UltraRuntimeClient().scoped(::current)
            val skipOwnerQuery = !force && !fresh && ownerAbsentScope?.let { it.first == boot && it.second === activation } == true
            val ownerResult = if (skipOwnerQuery) null else client.queryManagerOwnerIdentity()
            if (ownerResult != null) {
                if (ownerResult.identity != null) {
                    ownerAbsentScope = null
                } else if (isKernelChannelAbsent(ownerResult.receipt)) {
                    ownerAbsentScope = boot to activation
                }
            }
            val owner = ownerResult?.identity
            val ownerProbeDetail = listOfNotNull(priorOwnerProbeDetail,
                ownerResult?.receipt?.raw?.takeIf { owner == null }?.let {
                    ownerProbeDiagnostic(it, boot, activation)
                }).joinToString("\n").takeIf(String::isNotBlank)
            if (!current()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
            val legacy = if (owner == null) UltraLegacyCredential.read(app) else null
            if (legacy != null) {
                val legacyClient = UltraRuntimeClient().withLegacyCredential(legacy).scoped(::current)
                val receipt = legacyClient.environmentState()
                val scopeTriple = Triple(boot, legacy.fingerprint, activation)
                val reuseVerifiedRoot = !force && !fresh &&
                    receipt.succeeded && receipt.string("state") == "Running" &&
                    legacyRootVerifiedScope == scopeTriple
                val root = if (reuseVerifiedRoot) {
                    NativeReceipt.rootCommand(SuExecResult(0, "0"))
                } else if (current()) {
                    legacyClient.runRootCommand("/system/bin/id -u")
                } else null
                val rootUid = if (reuseVerifiedRoot) 0 else root?.takeIf { it.succeeded }?.let {
                    legacyClient.decodeText(it.string("result"))?.trim()?.toIntOrNull()
                }
                if (root?.succeeded == true && rootUid == 0) legacyRootVerifiedScope = scopeTriple
                val measured = legacyHealthSnapshot(receipt, root, rootUid, legacy.fingerprint, activation,
                    installationKnown = UltraEnvironmentUpgrade.installedKernelKnown(app) || UltraEnvironmentUpgrade.inProgress)
                    .copy(observedBootId = boot, ownerProbeDetail = ownerProbeDetail)
                return synchronized(lock) {
                    if (expectedRevision != revision || !current() || !legacy.isCurrent(app))
                        return@synchronized unknown("ULTRA_PROBE_SCOPE_CHANGED")
                    snapshotBootId = boot
                    publishSnapshot(measured, activation)
                    measured
                }
            }
            if (!current()) return unknown("ULTRA_PROBE_SCOPE_CHANGED")
            val cached = if (fresh) null else currentSnapshot(app)
            val sameOwner = owner != null && cached?.managerOwnerIdentity == owner && snapshotBootId == boot
            val age = cached?.let { SystemClock.elapsedRealtime() - it.observedAtElapsedMs } ?: Long.MAX_VALUE
            if (!force && cached != null && sameOwner &&
                canReuse(cached.state, age, cached.kernelRootVerified || cached.kernelChannelAbsent) &&
                cached.kernelRootVerified) return cached
            val receipt = client.environmentState()
            val root = if (current()) client.probeManagerOwnerRoot() else null
            val confirmedResult = if (current() && (owner != null || root?.verified == true)) client.queryManagerOwnerIdentity() else null
            val confirmed = confirmedResult?.identity
            val measured = healthSnapshot(receipt, root, owner, confirmed, activation,
                installationKnown = UltraEnvironmentUpgrade.installedKernelKnown(app) || UltraEnvironmentUpgrade.inProgress,
                ownerReceipt = ownerResult?.receipt)
                .copy(observedBootId = boot, ownerProbeDetail = listOfNotNull(ownerProbeDetail,
                    confirmedResult?.receipt?.raw?.takeIf { confirmed == null }?.let {
                        ownerProbeDiagnostic(it, boot, activation)
                    })
                    .joinToString("\n").takeIf(String::isNotBlank))
            return synchronized(lock) {
                if (expectedRevision != revision || !current()) return@synchronized unknown("ULTRA_PROBE_SCOPE_CHANGED")
                snapshotBootId = boot
                val observed = if (cached != null && sameOwner && measured.managerOwnerIdentity == owner) {
                    measured.copy(state = stateAfterAdmission(cached.state, measured.state, receipt.sdkError, true))
                } else measured
                publishSnapshot(observed, activation)
                observed
            }
        } catch (error: Exception) {
            if (error is java.util.concurrent.CancellationException) throw error
            Log.w(TAG, "Ultra observation failed", error)
            return unknown("ULTRA_PROBE_FAILED:${error.message ?: error.javaClass.simpleName}")
        } finally { probeLock.unlock() }
    }

    internal fun canReuse(state: State, age: Long, kernelResolved: Boolean = false): Boolean =
        (state != State.Unknown || kernelResolved) && age in 0 until CACHE_TTL_MS

    internal fun verifyKernelRoot(state: State, receiptSucceeded: Boolean, rootUid: () -> Int?): Boolean =
        (receiptSucceeded || state == State.Unknown) &&
            (state == State.Running || state == State.Unknown || state == State.NotInstalled) &&
            runCatching(rootUid).getOrNull() == 0

    private fun ownerProbeDiagnostic(raw: String, boot: String?, activation: ModeActivation,
                                     observedAtElapsedMs: Long = SystemClock.elapsedRealtime()): String =
        "ownerProbe.boot=$boot;observedAtElapsedMs=$observedAtElapsedMs;activation=$activation\n$raw"

    internal fun observationDetail(receipt: NativeReceipt, invalidIdentity: Boolean = false): String =
        "operation=${receipt.operation};sdkError=${receipt.sdkError};sdkErrorCode=${receipt.sdkErrorCode}" +
            if (invalidIdentity) ";identity=invalid_reply" else ""

    private fun isKernelChannelAbsent(receipt: NativeReceipt?): Boolean = receipt != null &&
        !receipt.succeeded && receipt.sdkError == "ERR_MODULE_NO_BOOT" && receipt.sdkErrorCode == -19998

    private fun isRootProbeChannelAbsent(root: ManagerOwnerRootResult?): Boolean {
        val receipt = root?.receipt ?: return false
        if (isKernelChannelAbsent(receipt)) return true
        if (receipt.succeeded || root.verified) return false
        val data = runCatching { org.json.JSONObject(receipt.raw).optJSONObject("data") }.getOrNull() ?: return false
        return data.opt("ownerBound") == false && (data.opt("channelError") as? String) == "-19998"
    }

    internal fun legacyHealthSnapshot(
        receipt: NativeReceipt,
        root: NativeReceipt?,
        rootUid: Int?,
        credentialFingerprint: String,
        activation: ModeActivation = ModeRuntime.activation,
        installationKnown: Boolean = false,
    ): Snapshot {
        val rootVerified = root?.succeeded == true && rootUid == 0
        val absent = !rootVerified && isKernelChannelAbsent(receipt) && isKernelChannelAbsent(root) && !installationKnown
        val state = if (absent) State.NotInstalled else if (!receipt.succeeded) State.Unknown else when (receipt.string("state")) {
            "Running" -> State.Running
            "NotInstalled" -> State.NotInstalled
            "Fault" -> State.Fault
            else -> State.Unknown
        }
        return Snapshot(
            state = state,
            observedAtElapsedMs = SystemClock.elapsedRealtime(),
            observedAtWallClockMs = System.currentTimeMillis(),
            detail = observationDetail(receipt),
            kernelRootVerified = rootVerified,
            kernelChannelAbsent = isKernelChannelAbsent(receipt) || isKernelChannelAbsent(root),
            modeActivation = activation,
            sdkChannelAvailable = receipt.succeeded || rootVerified,
            legacyCredentialFingerprint = credentialFingerprint,
            rootProbeDetail = root?.raw?.takeUnless { rootVerified },
            environmentProbeDetail = receipt.raw,
        )
    }

    internal fun healthSnapshot(
        receipt: NativeReceipt,
        root: ManagerOwnerRootResult?,
        owner: UltraRuntimeClient.ManagerOwnerIdentity?,
        confirmed: UltraRuntimeClient.ManagerOwnerIdentity?,
        activation: ModeActivation = ModeRuntime.activation,
        installationKnown: Boolean = false,
        ownerReceipt: NativeReceipt? = null,
    ): Snapshot {
        val retained = confirmed ?: owner
        val sameOwner = owner != null && owner == confirmed
        val ownerChanged = owner != null && confirmed != null && owner != confirmed
        val rootVerified = sameOwner && root?.proof?.owner == retained
        // Interpret the actual environment, Owner, and Root replies together;
        // get_maplesu_environment_state returns ok=true + state="Unknown" when no kernel channel exists.
        val envAbsentOrUnknown = isKernelChannelAbsent(receipt) ||
            (receipt.succeeded && receipt.string("state") == "Unknown" &&
                (ownerReceipt == null || isKernelChannelAbsent(ownerReceipt)))
        val rootAbsent = isRootProbeChannelAbsent(root)
        val absent = owner == null && confirmed == null && envAbsentOrUnknown &&
            rootAbsent && !installationKnown
        // The SDK authenticates this environment read. A separate Owner query failure
        // does not invalidate its reply; an observed identity change still does.
        val state = if (absent) State.NotInstalled else if (ownerChanged || !receipt.succeeded) State.Unknown else when (receipt.string("state")) {
            "Running" -> State.Running
            "NotInstalled" -> if (sameOwner) State.NotInstalled else State.Unknown
            "Fault" -> State.Fault
            else -> State.Unknown
        }
        return Snapshot(
            state = state,
            observedAtElapsedMs = SystemClock.elapsedRealtime(),
            observedAtWallClockMs = System.currentTimeMillis(),
            detail = (if (ownerChanged) "ULTRA_PROBE_OWNER_CHANGED:" else "") + observationDetail(receipt),
            kernelRootVerified = rootVerified,
            kernelChannelAbsent = isKernelChannelAbsent(receipt) || isKernelChannelAbsent(ownerReceipt) || rootAbsent,
            managerOwnerIdentity = retained,
            modeActivation = activation,
            sdkChannelAvailable = !ownerChanged && (rootVerified ||
                (receipt.succeeded && (retained != null || receipt.string("state") != "Unknown"))),
            rootProbeDetail = root?.receipt?.raw?.takeUnless { rootVerified },
            environmentProbeDetail = receipt.raw,
        )
    }

    internal fun recoveryFingerprint(state: State, safeMode: Boolean, kernelRootVerified: Boolean = false,
                                     kernelChannelAbsent: Boolean = false, detail: String? = null,
                                     managerOwnerBound: Boolean = false): String? = when {
        state == State.Running -> "ultra:running"
        state == State.Fault && safeMode -> "ultra:fault"
        kernelRootVerified && (state == State.Unknown || state == State.NotInstalled) -> "ultra:kernel"
        // A scoped signed Owner proves installation, independently of runtime readiness.
        managerOwnerBound -> "ultra:owner"
        state == State.Unknown -> throw IllegalStateException("ULTRA_RECOVERY_PROBE_UNKNOWN" +
            ((detail?.takeIf(String::isNotBlank) ?: "ERR_MODULE_NO_BOOT".takeIf { kernelChannelAbsent })
                ?.let { ":$it" } ?: ""))
        state == State.NoKey -> throw IllegalStateException("ULTRA_RECOVERY_IDENTITY_UNKNOWN")
        else -> null
    }

    internal fun stateAfterAdmission(previous: State, next: State, sdkError: String?, sameIdentity: Boolean): State =
        if (sameIdentity && sdkError in ADMISSION_FAILURES) previous else next

    internal fun suEnabledState(state: State): Boolean? = when (state) {
        State.Running -> true
        State.Fault, State.NotInstalled -> false
        State.Unknown, State.NoKey -> null
    }

    internal fun publishSnapshot(observation: Snapshot, activation: ModeActivation = ModeRuntime.activation) = synchronized(lock) {
        if (activation === ModeRuntime.activation && ModeRuntime.active != WorkMode.KSU) {
            observation.managerOwnerIdentity?.let {
                ModuleWebUiSessions.observedOwner(ModuleWebUiSessions.OwnerScope(it.fullUid, it.epoch, it.hostInstance))
            }
        }
        val previous = snapshot
        val sameDiagnosticScope = managerSuDiagnosticScopeCurrent(previous, observation, observation.observedBootId)
        snapshots.value = observation.copy(modeActivation = activation,
            ownerProbeDetail = observation.ownerProbeDetail ?: previous.ownerProbeDetail.takeIf {
                previous.modeActivation === activation && previous.observedBootId != null &&
                    previous.observedBootId == observation.observedBootId &&
                    previous.managerOwnerIdentity == observation.managerOwnerIdentity &&
                    previous.legacyCredentialFingerprint == observation.legacyCredentialFingerprint
            },
            managerSuFailureDetail = observation.managerSuFailureDetail ?:
                previous.managerSuFailureDetail.takeIf { sameDiagnosticScope })
    }

}
