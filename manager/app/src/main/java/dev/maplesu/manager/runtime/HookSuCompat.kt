package dev.maplesu.manager.runtime

import android.content.Context
import android.util.Log
import dev.maplesu.manager.runtime.authorization.AuthorizationSnapshot
import dev.maplesu.manager.runtime.authorization.SuperuserControl
import java.io.File
import java.io.RandomAccessFile

/**
 * Publishes the kernel-side standard-SU allowlist of the Hook route.
 *
 * <p>**Why this exists.** Device evidence from the temporary-jailbreak route:
 * `/system/bin/su`, `/system/xbin/su`, `/vendor/bin/su` and every other standard
 * candidate are absent, the manager's own SDK UID-redirect is a native kernel
 * component the provider-hosted HotLoad cannot create, and the Manager's own
 * root channel works. So a grant produced no usable standard `su` for an
 * ordinary application, while the UI had nothing to report either.
 *
 * <p>**What is published.** For every UID that holds a current grant, the
 * Manager delivers the shipped client image into that application's own library
 * directory (the existing, tested [SuDelivery] contract) and pushes
 * `(uid, delivered path)` to the kernel's in-memory allowlist through the
 * resident control channel ([NativeSuControl]). The kernel's exec hooks
 * (`__arm64_sys_execve` and the path-based `__arm64_sys_execveat`, ABI v2) then
 * redirect only those UIDs' standard `su` exec to their own delivered image;
 * every other process executes the original pathname, so an ungranted
 * application observes the device baseline `ENOENT` with no file, mount, label
 * or path change anywhere.
 *
 * <p>**Path and executability.** ABI v2 carries the real per-app
 * `nativeLibraryDir/su` path (about 120 bytes; v1's 96-byte field could not).
 * The entry is only published when the delivered link resolves to this
 * installation's client **and that image is executable**: an unexecutable target
 * fails a kernel redirect exactly like a missing entry, so it is re-delivered
 * instead of being reported ready.
 *
 * <p>**Who decides.** [HookSuEndpoint] checks the authority before fork and at
 * commit, but the kernel admits an exec-redirected caller from this list alone.
 * A revoke is therefore pending until the replacement reaches `COMMIT`, and
 * every publication reads the authority fresh under the publication lock.
 *
 * <p>**Failure is never silent.** A grant whose client cannot be delivered, an
 * authority that cannot be read, an unrepresentable list and a kernel refusal
 * all return a named reason; the caller turns that into the publication error
 * instead of claiming the entry is ready. Delivery failures additionally name
 * the failing stage (`SU_DELIVER_FAILED stage=...`) and the kernel's own answer
 * is reported (`-EINVAL` on a v1 artifact becomes `HOOK_SU_COMPAT_UNSUPPORTED`).
 * The previous complete kernel list stays in force until a `COMMIT` succeeds.
 */
internal object HookSuCompat {
    private const val TAG = "MapleSU"
    private const val RECORD = "hook-su-compat.list"

    /** Reasons the caller reports as the publication failure. */
    const val REASON_UNSUPPORTED = "HOOK_SU_COMPAT_UNSUPPORTED"
    const val REASON_AUTH_UNREADABLE = "HOOK_SU_COMPAT_AUTH_UNREADABLE"
    const val REASON_LIST_INVALID = "HOOK_SU_COMPAT_LIST_INVALID"
    const val REASON_TOKEN_UNAVAILABLE = "HOOK_SU_COMPAT_TOKEN_UNAVAILABLE"

    data class Published(val uid: Int, val packageName: String, val path: String)

    data class Publication(
        val error: String? = null,
        val failedDeliveries: Map<Int, String> = emptyMap(),
        val publishedCount: Int = 0,
    ) {
        /** Returns a list-replacement error, or a delivery failure for any UID being granted. */
        fun failureForGrant(grantUids: Set<Int>): String? {
            if (error != null) return error
            for ((uid, reason) in failedDeliveries) {
                if (uid in grantUids) return reason
            }
            return null
        }
    }

    /** Only one publication at a time; an older one may never win the record. */
    private val lock = Any()

    /** Size of the last list the kernel accepted; audit/visibility only, never a decision. */
    @Volatile
    var lastPublishedCount: Int = 0
        private set

    /**
     * Reconciles delivered clients and the kernel allowlist for the current
     * authority. Returns `null` only when the published list matches the current
     * grants, otherwise a stable `HOOK_SU_COMPAT_*` reason.
     */
    fun publish(context: Context, expectedRevision: Long? = null,
                // Never the cached snapshot: a publication must not replay a pre-revoke list.
                read: () -> AuthorizationSnapshot? = {
                    SuperuserControl.snapshotDetailed(context, force = true).snapshot
                }): String? {
        val result = publishDetailed(context, expectedRevision, read)
        if (result.error != null) return result.error
        if (result.publishedCount == 0 && result.failedDeliveries.isNotEmpty()) {
            return REFUSAL(result.failedDeliveries.values.first())
        }
        return null
    }

    /**
     * Same publication pass as [publish], separating list-replacement errors from
     * per-UID delivery failures so callers only hold grants of failed UIDs pending.
     */
    fun publishDetailed(context: Context, expectedRevision: Long? = null,
                        // Never the cached snapshot: a publication must not replay a pre-revoke list.
                        read: () -> AuthorizationSnapshot? = {
                            SuperuserControl.snapshotDetailed(context, force = true).snapshot
                        }): Publication {
        val app = context.applicationContext
        return publishCurrentResult(File(app.noBackupFilesDir, "$RECORD.lock"), expectedRevision, read) { snapshot, granted ->
            val ownUid = app.applicationInfo.uid
            val previous = readRecord(app)
            val wanted = ArrayList<HookSuCompatCodec.Entry>(granted.size)
            val current = ArrayList<Published>(granted.size)
            if (!snapshot.enabled || snapshot.switchPending) {
                // Grants are disabled: the kernel list ends up empty, delivered images stay.
                previous.filterTo(current) { it.uid in snapshot.grants && !snapshot.revoked(it.uid) }
            }
            val failedDeliveries = LinkedHashMap<Int, String>()
            for (uid in granted) {
                if (uid == ownUid) continue // the Manager is not delivered to itself
                if (!HookSuCompatCodec.acceptedUid(uid)) {
                    Log.w(TAG, "HOOK_SU_COMPAT_SKIP_UID_INVALID:$uid")
                    continue
                }
                val installedPackages = packagesForUid(app, uid)
                val packageName = resolvePackageForUid(installedPackages, snapshot.grants[uid]?.packageName)
                if (packageName == null) {
                    // Uninstalled or stale UID still present in durable store: skip it instead of
                    // aborting publication for all currently installed granted apps.
                    Log.w(TAG, "HOOK_SU_COMPAT_SKIP_UNINSTALLED:$uid")
                    continue
                }
                val info = runCatching { app.packageManager.getApplicationInfo(packageName, 0) }.getOrNull()
                if (info == null || info.uid != uid) {
                    Log.w(TAG, "HOOK_SU_COMPAT_SKIP_UID_MISMATCH:$uid:$packageName")
                    continue
                }
                var path = SuDelivery.deliveredPath(app, packageName)
                if (path == null) {
                    Log.w(TAG, "HOOK_SU_COMPAT_SKIP_PATH_UNAVAILABLE:$uid:$packageName")
                    continue
                }
                if (!SuDelivery.executablePresent(app, packageName)) {
                    // Missing, dangling, or present-but-not-executable: the exec redirect
                    // would fail exactly like a missing entry, so (re)deliver, which also
                    // sets the client image's execute bit.
                    val delivered = SuDelivery.deliver(app, packageName)
                    if (!delivered.ok || delivered.path == null) {
                        val reason = "HOOK_SU_COMPAT_DELIVER_FAILED:$uid:${delivered.detail}"
                        Log.w(TAG, reason)
                        failedDeliveries[uid] = reason
                        continue
                    }
                    path = delivered.path
                } else if (!resolvesToCurrentClient(app, path)) {
                    // A Manager update installs a new native library directory, so a
                    // symlink delivered by the previous installation would point at a
                    // replacing inode. Re-deliver instead of redirecting into ENOENT.
                    val delivered = SuDelivery.deliver(app, packageName)
                    if (!delivered.ok || delivered.path == null) {
                        val reason = "HOOK_SU_COMPAT_REDELIVER_FAILED:$uid:${delivered.detail}"
                        Log.w(TAG, reason)
                        failedDeliveries[uid] = reason
                        continue
                    }
                    path = delivered.path
                }
                val entry = HookSuCompatCodec.Entry(uid, path)
                if (!HookSuCompatCodec.validEntry(entry)) {
                    Log.w(TAG, "HOOK_SU_COMPAT_SKIP_PATH_INVALID:$uid")
                    continue
                }
                wanted += entry
                current += Published(uid, packageName, path)
            }

            // The replacement runs even when every delivery failed: a failed
            // delivery must not keep an already revoked UID in the kernel list.
            val token = suToken(app) ?: return@publishCurrentResult Publication(error = REASON_TOKEN_UNAVAILABLE)
            replaceKernelList(wanted) { NativeSuControl.apply(token.first, token.second, it) }
                ?.let { return@publishCurrentResult Publication(error = it) }

            // Only after the kernel published the new list: withdraw images for
            // grants that are gone, then commit the bookkeeping record.
            withdrawRemoved(app, previous, current)
            writeRecord(app, current)
            lastPublishedCount = wanted.size
            Log.i(TAG, "HOOK_SU_COMPAT uid=${wanted.size} enabled=${snapshot.enabled}")
            Publication(failedDeliveries = failedDeliveries, publishedCount = wanted.size)
        }.let { if (it.error != null) it.copy(error = REFUSAL(it.error)) else it }
    }

    // The app and :root_directory share one RESET/ADD/COMMIT staging bank.
    // Read under both locks so a queued deployment cannot replay a pre-revoke snapshot.
    internal fun publishCurrent(file: File, expectedRevision: Long?, read: () -> AuthorizationSnapshot?,
                                publish: (AuthorizationSnapshot, List<Int>) -> String?): String? =
        publishCurrentResult(file, expectedRevision, read) { snapshot, granted ->
            Publication(error = publish(snapshot, granted))
        }.error

    internal fun publishCurrentResult(file: File, expectedRevision: Long?, read: () -> AuthorizationSnapshot?,
                                      publish: (AuthorizationSnapshot, List<Int>) -> Publication): Publication =
        synchronized(lock) {
            RandomAccessFile(file, "rw").use { handle ->
                handle.channel.lock().use {
                    val snapshot = read()?.takeUnless { it.corrupt }
                        ?: return Publication(error = REASON_AUTH_UNREADABLE)
                    if (expectedRevision != null && snapshot.rev != expectedRevision) {
                        return Publication(error = "HOOK_SU_COMPAT_REVISION_CHANGED")
                    }
                    val granted = if (snapshot.enabled && !snapshot.switchPending) {
                        snapshot.grants.keys.filterNot(snapshot::revoked).sorted()
                    } else emptyList()
                    publish(snapshot, granted)
                }
            }
        }

    internal fun replaceKernelList(wanted: List<HookSuCompatCodec.Entry>, send: (ByteArray) -> Int): String? {
        val requests = HookSuCompatCodec.replace(wanted) ?: return REASON_LIST_INVALID
        for (request in requests) {
            val result = runCatching { send(request) }
                .getOrElse { return "HOOK_SU_COMPAT_NATIVE_FAILED:${it.javaClass.simpleName}" }
            if (result == -22) return REASON_UNSUPPORTED
            if (!NativeSuControl.applied(result)) return "HOOK_SU_COMPAT_SYNC_FAILED:$result"
        }
        return null
    }

    /** A named refusal: logged with its exact token and returned to publication. */
    private fun REFUSAL(reason: String): String {
        Log.i(TAG, "HOOK_SU_COMPAT_REFUSED " + reason.take(160))
        return reason
    }

    /** Installed packages for [uid], or empty when the UID is uninstalled/stale. */
    private fun packagesForUid(context: Context, uid: Int): List<String> = runCatching {
        context.packageManager.getPackagesForUid(uid)?.toList().orEmpty()
    }.getOrDefault(emptyList())

    /**
     * Resolves the delivery package for [uid]:
     * - empty installed list -> null (uninstalled/stale grant, caller skips)
     * - single package -> that package
     * - shared UID -> prefer the explicitly granted package when installed, else first installed
     */
    internal fun resolvePackageForUid(installedPackages: List<String>, grantedPackageName: String?): String? {
        if (installedPackages.isEmpty()) return null
        if (installedPackages.size == 1) return installedPackages[0]
        val preferred = grantedPackageName?.takeIf { it.isNotBlank() && it in installedPackages }
        return preferred ?: installedPackages.first()
    }

    /**
     * The delivered entry must still resolve to this installation's client image.
     * Delivery is a symlink to `<manager nativeLibraryDir>/libmaplesu_su.so`; after
     * a Manager update that target changes, and a stale link would turn the
     * kernel redirect into an exec of a replaced image (ENOENT, or worse, a
     * different build). The readlink is cheap and needs no root.
     */
    private fun resolvesToCurrentClient(context: Context, path: String): Boolean = runCatching {
        val expected = File(context.applicationInfo.nativeLibraryDir, "libmaplesu_su.so").absolutePath
        File(path).canonicalPath == File(expected).canonicalPath
    }.getOrDefault(false)

    /**
     * The current boot's armed L3 token, split into the ABI's two 32-bit words.
     * A missing, stale or unowned record returns null - never a default token.
     * The binding lives in [L3ControlChannel] so the module-mount publication
     * uses the exact same authenticated channel.
     */
    private fun suToken(context: Context): Pair<Long, Long>? =
        L3ControlChannel.token(context)?.let { it.lo to it.hi }

    private fun recordFile(context: Context) = File(context.noBackupFilesDir, RECORD)

    private fun readRecord(context: Context): List<Published> = runCatching {
        recordFile(context).takeIf { it.isFile }?.readLines().orEmpty().mapNotNull { line ->
            val parts = line.trim().split(' ')
            if (parts.size != 3) return@mapNotNull null
            val uid = parts[0].toIntOrNull() ?: return@mapNotNull null
            val packageName = parts[1].takeIf { it.isNotEmpty() } ?: return@mapNotNull null
            val path = parts[2].takeIf { it.startsWith("/") } ?: return@mapNotNull null
            Published(uid, packageName, path)
        }
    }.getOrDefault(emptyList())

    private fun writeRecord(context: Context, entries: List<Published>) {
        runCatching {
            recordFile(context).writeText(entries.joinToString("") {
                "${it.uid} ${it.packageName} ${it.path}\n"
            })
        }
    }

    /**
     * Removes exactly the images this pass no longer publishes - a revoked
     * grant or a UID that changed package. Never touches a path this record did
     * not name.
     */
    private fun withdrawRemoved(context: Context, previous: List<Published>, current: List<Published>) {
        val keep = current.mapTo(HashSet()) { it.uid }
        for (old in previous) {
            if (old.uid in keep) continue
            val delivered = runCatching { SuDelivery.deliveredPath(context, old.packageName) }.getOrNull()
            if (delivered != old.path) continue
            runCatching { SuDelivery.withdraw(context, old.packageName) }
        }
    }
}
