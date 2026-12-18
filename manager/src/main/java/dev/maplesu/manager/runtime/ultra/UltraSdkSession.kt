package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.compat.ultraPreferences

import android.content.Context
import android.os.Looper
import android.util.Log
import dev.maplesu.manager.runtime.HookRootExecutor
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import java.io.File

/** Boot-local installation state; authorization is always checked by the current task channel. */
internal object UltraSdkSession {
    private const val PREFS = "maplesu-boot-sdk"
    private const val RECORD = "session"
    private const val BOOTSTRAP_SUBMITTED = "bootstrapSubmitted"
    private val installReservations = UltraBootSdkReservations()

    /** Explicit startup path; availability/page reads never initialize a gateway. */
    fun bootstrap(context: Context, bootId: String): UltraBootSdkGateway.Result =
        bootstrap(context, bootId) { true }

    @Synchronized
    internal fun bootstrap(context: Context, bootId: String, isCurrent: () -> Boolean): UltraBootSdkGateway.Result {
        check(Looper.myLooper() != Looper.getMainLooper()) { "BOOT_SDK_BACKGROUND_THREAD_REQUIRED" }
        if (UltraHookAutoSetupGate.blocked(context)) {
            return UltraBootSdkGateway.Result(false, false,
                UltraHookAutoSetupGate.note(context, "sdk-session:bootstrap", "bootId=$bootId"))
        }
        val hook = HookRootExecutor.production(context)
        val preferences = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        fun allowed() = isCurrent() && UltraEnvironmentAutoSetup.currentBootId() == bootId &&
            !Thread.currentThread().isInterrupted &&
            UltraEnvironmentAutoSetup.blockedReason(context, bootSession = true) == null
        if (!isCurrent()) return UltraBootSdkGateway.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        val result = UltraBootSdkGateway.connect(preferences.all[BOOTSTRAP_SUBMITTED] == bootId,
            object : UltraBootSdkGateway.Port {
                override fun current() = allowed()
                override fun query() = gateway(context, bootId, isCurrent)
                override fun markSubmitted() = allowed() && preferences.edit()
                    .putString(BOOTSTRAP_SUBMITTED, bootId).commit()
                override fun start(): String? {
                    if (!allowed()) return "SESSION_CHANGED"
                    val result = hook.run(gatewayCommand(context, start = true))
                    return if (!isCurrent()) "SDK_IDENTITY_SCOPE_CHANGED" else if (result.ok) null else UltraBootSdkGateway.commandFailure(result.code,
                        result.output + "\n" + result.detail)
                }
                override fun bind(receipt: UltraBootSdkGateway.Receipt) =
                    allowed() && bind(context, bootId, receipt.kernelBase, receipt.key, isCurrent)
            })
        return if (isCurrent()) result else result.copy(bound = false, reason = "SDK_IDENTITY_SCOPE_CHANGED")
    }

    private fun gatewayCommand(context: Context, start: Boolean): String {
        val source = File(context.applicationInfo.nativeLibraryDir, "libmaplesu_policy.so")
        val quoted = "'${source.absolutePath.replace("'", "'\\''")}'"
        return "exec $quoted " + if (start) "boot-sdk-start" else "boot-sdk-info"
    }

    private fun gateway(context: Context, bootId: String, isCurrent: () -> Boolean = { true }): UltraBootSdkGateway.Receipt? {
        if (!isCurrent() || Thread.currentThread().isInterrupted || UltraEnvironmentAutoSetup.currentBootId() != bootId ||
            UltraEnvironmentAutoSetup.blockedReason(context, bootSession = true) != null) return null
        val hook = HookRootExecutor.production(context)
        val result = hook.run(gatewayCommand(context, start = false))
        return if (result.ok && isCurrent() && UltraEnvironmentAutoSetup.currentBootId() == bootId)
            UltraBootSdkGateway.parse(result.output, bootId) else null
    }

    fun current(context: Context): UltraBootSdkSession? {
        val saved = UltraBootSdkSession.parse(context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
            .all[RECORD] as? String) ?: return null
        return saved.takeIf { it.current(UltraEnvironmentAutoSetup.currentBootId()) }
    }

    internal fun captureOwnerMarker(@Suppress("UNUSED_PARAMETER") context: Context): () -> Boolean {
        val bootId = UltraEnvironmentAutoSetup.currentBootId()
        val activation = ModeRuntime.activation
        return {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            (bootId == null || observedBoot == null || observedBoot == bootId) && ModeRuntime.activation === activation
        }
    }

    fun bind(context: Context, bootId: String, expectedKernelBase: String, gatewayKey: String? = null): Boolean =
        bind(context, bootId, expectedKernelBase, gatewayKey) { true }

    @Synchronized
    private fun bind(context: Context, bootId: String, @Suppress("UNUSED_PARAMETER") expectedKernelBase: String,
                     gatewayKey: String?, isCurrent: () -> Boolean): Boolean {
        check(Looper.myLooper() != Looper.getMainLooper()) { "BOOT_SDK_BACKGROUND_THREAD_REQUIRED" }
        val candidate = UltraBootSdkSession.create(bootId) ?: return false
        fun allowed() = isCurrent() && candidate.current(UltraEnvironmentAutoSetup.currentBootId()) &&
            !Thread.currentThread().isInterrupted && UltraEnvironmentAutoSetup.blockedReason(context, bootSession = true) == null
        if (!allowed()) return false
        val previous = current(context)
        if (previous != null) {
            // A gateway from an earlier pass in this boot may still carry the credential.
            if (previous.bootId == bootId) adoptBootCredential(context, gatewayKey, ::allowed)
            return previous.bootId == bootId
        }
        val committed = context.ultraPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString(RECORD, candidate.encode()).commit() && allowed()
        if (committed) adoptBootCredential(context, gatewayKey, ::allowed)
        return committed
    }

    /**
     * A temporary-jailbreak boot has no boot-installed SDK host, so the kernel answers the
     * Owner protocol with ERR_MODULE_NO_BOOT. The READY gateway receipt carries the boot
     * SDK's own credential on the protected root pipe; the existing legacy transport uses
     * exactly that credential. A provisioned owner keeps the Owner protocol unchanged.
     */
    private fun adoptBootCredential(context: Context, gatewayKey: String?, isCurrent: () -> Boolean) {
        if (gatewayKey == null) return
        if (UltraEnvironmentProbe.currentSnapshot(context).managerOwnerIdentity != null) return
        if (UltraLegacyCredential.read(context) != null) return
        val credential = UltraLegacyCredential.fromKernelClaim(gatewayKey) ?: return
        if (credential.storeVerified(context, isCurrent)) {
            UltraSdkLogging.logSafely(Log.INFO, "boot credential adopted for the legacy transport")
        }
    }

    /** Read-only probes do not call this. It belongs to an explicit bootstrap operation. */
    fun ensure(context: Context): UltraBootSdkInstall.Result = ensure(context) { true }

    internal fun ensure(context: Context, isCurrent: () -> Boolean): UltraBootSdkInstall.Result {
        check(Looper.myLooper() != Looper.getMainLooper()) { "BOOT_SDK_BACKGROUND_THREAD_REQUIRED" }
        if (UltraHookAutoSetupGate.blocked(context)) {
            return UltraBootSdkInstall.Result(false, false,
                UltraHookAutoSetupGate.note(context, "sdk-session:ensure"))
        }
        if (!isCurrent()) return UltraBootSdkInstall.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        val session = current(context) ?: return UltraBootSdkInstall.Result(false, false, "SDK_SESSION_ABSENT")
        return ensure(context, session, isCurrent)
    }

    @Synchronized
    internal fun ensure(context: Context, session: UltraBootSdkSession,
                        isCurrent: () -> Boolean): UltraBootSdkInstall.Result {
        check(Looper.myLooper() != Looper.getMainLooper()) { "BOOT_SDK_BACKGROUND_THREAD_REQUIRED" }
        if (UltraHookAutoSetupGate.blocked(context)) {
            return UltraBootSdkInstall.Result(false, false,
                UltraHookAutoSetupGate.note(context, "sdk-session:ensure-session", "bootId=${session.bootId}"))
        }
        val hadUnsubmittedCleanup = installReservations.hasPendingCleanup()
        installReservations.retryPendingCleanup()?.let {
            return UltraBootSdkInstall.Result(false, false, it)
        }
        fun allowed() = isCurrent() && usable(context, session)
        if (!allowed()) return UltraBootSdkInstall.Result(false, false, "SDK_IDENTITY_SCOPE_CHANGED")
        val client = client(context, session).scoped(isCurrent)
        // The protected boot-gateway credential selects this attempt's Hook
        // transport. SDK health and cached Running/Owner do not grant admission.
        val hook = HookRootExecutor.production(context)
        val preparationClient = if (UltraLegacyCredential.read(context) != null) {
            UltraRuntimeClient(RootScriptRunner { script ->
                val executed = hook.run(script)
                SuExecResult(executed.code, executed.output,
                    timedOut = executed.code == 124,
                    failure = executed.detail.takeIf { !executed.ok && it.isNotEmpty() })
            }).scoped(isCurrent)
        } else client
        var preparationReason: String? = null
        val preferences = context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
        val original = preferences.all[RECORD] as? String
            ?: return UltraBootSdkInstall.Result(false, false, "SDK_SESSION_ABSENT")
        val alreadySubmitted = (!hadUnsubmittedCleanup && session.installSubmitted) ||
            UltraBootSdkSession.parse(original)?.let { it.bootId == session.bootId && it.installSubmitted } == true
        val reservation = installReservations.reserve(object : UltraBootSdkReservations.Store {
            override fun read() = preferences.all[RECORD] as? String
            override fun write(value: String) = preferences.edit().putString(RECORD, value).commit()
        }, original)
        val receipts = mutableListOf<NativeReceipt>()
        return UltraBootSdkInstall.ensure(alreadySubmitted, object : UltraBootSdkInstall.Port {
            override fun current() = allowed()
            override fun environmentState(): String? = client.environmentState().also { receipts += it }
                .takeIf { it.succeeded }?.string("state")
            override fun prepare(): Boolean {
                if (!allowed()) return false
                val failure = UltraPolicyBackendDeployment.prepare(context, preparationClient)
                preparationReason = failure?.takeIf {
                    Regex("(?:MODULE_(?:POLICY_)?TOOLS|POLICY_BACKEND)_[A-Z_]+" +
                        "(?::(?:ERR_|MAPLESU_)[A-Z0-9_]{1,64}|:-?[0-9]{1,10}(?::[a-z-]{1,32})?)?")
                        .matches(it)
                }
                return failure == null && allowed()
            }
            override fun markSubmitted(): Boolean = allowed() && reservation.markSubmitted()
            override fun clearUnsubmitted() = reservation.clearUnsubmitted()
            override fun receipts(): List<NativeReceipt> = receipts.toList()
            override fun submit() = client.installEnvironment("HotLoad", "").also { receipt ->
                receipts += receipt
                UltraSdkLogging.logSafely(if (receipt.succeeded) Log.INFO else Log.WARN,
                    "HotLoad operation=${receipt.operation} sdkError=${receipt.sdkError} code=${receipt.sdkErrorCode}")
            }
            override fun rootVerified() = UltraIdentityRecovery.uid(client) == 0
            override fun whitelistVerified(): Boolean {
                val result = UltraSelfWhitelist.ensureCurrentAuthority(context, client, ::allowed)
                receipts.addAll(listOfNotNull(result.receipt,
                    result.readReceipt?.takeUnless { it === result.receipt }))
                return result.succeeded
            }
            override fun managerSuVerified(): Boolean {
                // Temporary-jailbreak/Hook route: the live Hook root channel is the
                // enforcing transport (no standard su binary / su-redirect kernel
                // module exists yet). Probe `id -u` through it with a short bounded
                // budget; keep the standard su probe for KSU/native/installed-SU
                // routes. A real uid==0 observation is still required either way.
                val appContext = context.applicationContext
                val hook = runCatching {
                    HookRootExecutor.production(appContext, UltraManagerRoot.HOOK_PROBE_TIMEOUT_MS)
                }.getOrNull()
                val hookArmed = hook != null &&
                    runCatching { hook.available() }.getOrDefault(false)
                val su = if (hookArmed) null else UltraSuChannel()
                fun managerRootProbe(): Boolean {
                    if (!allowed()) return false
                    val root = if (hookArmed) {
                        val executor = requireNotNull(hook)
                        UltraManagerRoot.verified(true,
                            UltraManagerRoot.hookUid { script -> executor.run(script) }, null)
                    } else {
                        UltraManagerRoot.verified(false, null, su?.rootUid())
                    }
                    return root && allowed()
                }
                return UltraSelfWhitelist.verifyExec(
                    current = ::allowed,
                    probe = ::managerRootProbe,
                    refresh = { UltraSelfWhitelist.ensureCurrentAuthority(context, client, ::allowed)
                        .also { result -> receipts.addAll(listOfNotNull(result.receipt,
                            result.readReceipt?.takeUnless { it === result.receipt })) }.succeeded },
                )
            }
            override fun moduleListVerified(): Boolean {
                val receipt = client.moduleList().also { receipts += it }
                return receipt.succeeded && receipt.array("modules") != null
            }
        }).let { result ->
            if (!allowed()) result.copy(ready = false, reason =
                if (result.reason.contains(";cleanup=")) "${result.reason};scope=SDK_IDENTITY_SCOPE_CHANGED"
                else "SDK_IDENTITY_SCOPE_CHANGED")
            else if (result.reason == "HOTLOAD_PREPARATION_FAILED" && preparationReason != null)
                result.copy(reason = "${result.reason}:$preparationReason")
            else result
        }.also { UltraEnvironmentProbe.invalidateAvailability() }
    }

    fun client(context: Context, @Suppress("UNUSED_PARAMETER") session: UltraBootSdkSession? = current(context)): UltraRuntimeClient =
        UltraSdkCredentials.client(context)

    /** Ordinary-UID failure permits one guarded UID refresh, followed by a fresh exec. */
    fun verifyManagerSu(context: Context, session: UltraBootSdkSession, probe: () -> Boolean): Boolean {
        check(Looper.myLooper() != Looper.getMainLooper()) { "BOOT_SDK_BACKGROUND_THREAD_REQUIRED" }
        val client = client(context, session)
        return UltraSelfWhitelist.verifyExec(
            current = { usable(context, session) },
            probe = probe,
            refresh = {
                val refreshed = UltraSelfWhitelist.ensureCurrentAuthority(context, client) {
                    usable(context, session)
                }
                refreshed.succeeded
            },
        )
    }

    private fun same(context: Context, session: UltraBootSdkSession): Boolean {
        val saved = UltraBootSdkSession.parse(context.ultraPreferences(PREFS, Context.MODE_PRIVATE)
            .all[RECORD] as? String) ?: return false
        val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
        return saved.bootId == session.bootId && (observedBoot == null || observedBoot == session.bootId)
    }

    private fun usable(context: Context, session: UltraBootSdkSession): Boolean =
        same(context, session) && !Thread.currentThread().isInterrupted &&
            UltraEnvironmentAutoSetup.blockedReason(context, bootSession = true) == null

    /** Reacquire current task identity; no application-owned credential survives this path. */
    @Synchronized
    fun restore(context: Context): String? {
        if (UltraHookAutoSetupGate.blocked(context)) {
            UltraHookAutoSetupGate.note(context, "sdk-session:restore")
            return null
        }
        if (current(context) != null) return "BOOT_SDK_CURRENT"
        if (UltraEnvironmentAutoSetup.blockedReason(context, bootSession = true) != null) return null
        val boot = UltraEnvironmentAutoSetup.currentBootId() ?: return null
        val receipt = gateway(context, boot) ?: return null
        return if (receipt.ready && bind(context, boot, receipt.kernelBase, receipt.key)) "BOOT_SDK_RESTORED" else null
    }

    fun prepareRecovery(context: Context): Boolean =
        current(context)?.let { usable(context, it) } == true
}

/** Caller lifecycle markers do not use cached SDK health or Owner observations. */
internal object UltraSdkCredentials {
    fun captureOwnerMarker(context: Context): () -> Boolean {
        val app = context.applicationContext
        val boot = UltraEnvironmentAutoSetup.currentBootId()
        val activation = ModeRuntime.activation
        val removalCurrent = dev.maplesu.manager.modules.UltraRootKeyStore.captureOwnerMarker(app)
        return {
            val observedBoot = UltraEnvironmentAutoSetup.currentBootId()
            !Thread.currentThread().isInterrupted &&
                (boot == null || observedBoot == null || observedBoot == boot) && ModeRuntime.activation === activation &&
                removalCurrent()
        }
    }

    /**
     * A boot without a provisioned owner has no Owner-protocol host; the boot SDK gateway
     * issues its own credential instead (adopted in [UltraSdkSession.bind]). Use the
     * legacy transport for that credential and keep Owner v3 for a provisioned SDK.
     */
    fun client(context: Context): UltraRuntimeClient {
        val owner = UltraEnvironmentProbe.currentSnapshot(context).managerOwnerIdentity
        val legacy = if (owner == null) UltraLegacyCredential.read(context) else null
        val transport = if (legacy == null) UltraRuntimeClient() else UltraRuntimeClient().withLegacyCredential(legacy)
        return transport.scoped(captureOwnerMarker(context))
    }
    fun client(context: Context, current: () -> Boolean): UltraRuntimeClient = client(context).scoped(current)
    fun hookWithoutSdk(context: Context): Boolean =
        HookRootExecutor.production(context).available() && UltraSdkSession.current(context) == null
    fun suspended(context: Context): Boolean = dev.maplesu.manager.modules.UltraRootKeyStore.isSuspended(context)
}
