package dev.maplesu.manager.liteweb.daemon

import dev.maplesu.manager.litehidden.RecoveryIdentity
import dev.maplesu.manager.runtime.authorization.*
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import dev.maplesu.manager.runtime.ultra.UltraAuthorizationAttempt
import dev.maplesu.manager.runtime.ultra.UltraAuthorizationState
import dev.maplesu.manager.runtime.ultra.UltraSelfWhitelist
import dev.maplesu.manager.runtime.ultra.SuUidProfile
import java.io.File
import java.nio.file.Paths
import java.util.Base64

/** The independent daemon uses the same store and mirror as the installed boot-session manager. */
internal class DaemonBootSuperuserAuthority(
    private val execute: (String, List<String>) -> String,
    private val identityOf: (Int) -> ApplicationIdentity?,
    private val uidOfPackage: (String) -> Int?,
    private val mirror: SuperuserMirror,
    private val mirrorForTarget: (Int) -> SuperuserMirror = { mirror },
    private val liveUidProfiles: () -> UltraRuntimeClient.SuUidProfilesSnapshot? = { null },
) {
    private fun snapshot(): AuthorizationSnapshot? = runCatching {
        val wire = execute("snapshot", emptyList()).substringAfter("wire=", "").substringBefore(' ')
        SuperuserWire.decode(wire)?.takeUnless { it.corrupt }
    }.getOrNull()

    fun packages(): Set<String>? {
        val current = snapshot() ?: return null
        val last = current.appliedOf(mirror.backend)
        if (mirror !is NoSuperuserMirror &&
            (current.pendingApply() || last == null || !last.ok || last.rev != current.rev)) {
            runCatching { sync(current) }
        }
        return current.grants.values.filter { record ->
            ManagerSuperuserPolicy.decide(current, record.uid, identityOf(record.uid)).allowed
        }.flatMap { it.members.keys }.toSet()
    }

    fun setAllowed(packageName: String, allowed: Boolean): Boolean = setAllowedDetailed(packageName, allowed).ok

    fun setAllowedDetailed(packageName: String, allowed: Boolean): MirrorOutcome {
        val receipts = mutableListOf<String>()
        fun failed(detail: String) = MirrorOutcome.failure((receipts + detail).joinToString("; "))
        return runCatching {
            val before = snapshot() ?: return MirrorOutcome.failure("AUTHORITY_UNREADABLE")
            val installedUid = uidOfPackage(packageName)
            val targets = if (allowed) {
                val uid = installedUid ?: return MirrorOutcome.failure("AUTHORITY_TARGET_UID_UNAVAILABLE")
                if (identityOf(uid)?.members?.containsKey(packageName) != true)
                    return MirrorOutcome.failure("AUTHORITY_TARGET_IDENTITY_MISMATCH")
                listOf(uid)
            } else {
                (listOfNotNull(installedUid) +
                    before.grants.values.filter { packageName in it.members }.map { it.uid } +
                    before.tombs.filter { it.packageName == packageName }.map { it.uid }).distinct()
            }
            val authorityHasActiveGrant = before.grants.values.any { record ->
                (packageName in record.members || record.uid in targets) && !before.revoked(record.uid)
            }
            if (!allowed && !authorityHasActiveGrant) {
                val runtimeProfiles = runCatching { liveUidProfiles() }.getOrNull()
                if (runtimeProfiles != null && runtimeProfiles.ok &&
                    runtimeProfiles.profiles.none { it.allow && (it.packageName == packageName || it.uid in targets) }) {
                    return@runCatching MirrorOutcome(
                        ok = true,
                        detail = "already_absent;rev=${before.rev};sdk=ok;code=${runtimeProfiles.receipt.sdkErrorCode}",
                    )
                }
            }
            var current = before
            var applied = MirrorOutcome.success()
            for (uid in targets) {
                val opArgs = if (allowed) listOf(uid.toString()) else listOf(uid.toString(), packageName)
                val reply = execute(if (allowed) "grant" else "revoke", opArgs)
                receipts += "uid=$uid authorityReceipt=$reply"
                val result = SuperuserControl.parseOutcome(reply)
                if (!result.ok) return failed("AUTHORITY_DECISION_FAILED")
                current = snapshot() ?: return failed("AUTHORITY_READBACK_UNREADABLE")
                if (current.rev != result.rev) return failed("AUTHORITY_REVISION_CHANGED expected=${result.rev} observed=${current.rev}")
                if (allowed) {
                    if (!ManagerSuperuserPolicy.decide(current, uid, identityOf(uid)).allowed)
                        return failed("AUTHORITY_GRANT_READBACK_MISMATCH uid=$uid")
                } else if (current.grantOf(uid) != null && !current.revoked(uid)) {
                    return failed("AUTHORITY_REVOKE_READBACK_MISMATCH uid=$uid")
                }
                applied = sync(current, uid)
                receipts += applied.detail
                if (!applied.ok) return failed("AUTHORITY_TARGET_SYNC_FAILED uid=$uid")
            }
            if (targets.isEmpty()) sync(current) else applied.copy(detail = receipts.joinToString("; "))
        }.getOrElse { failed("${it.javaClass.simpleName}: ${it.message.orEmpty()}") }
    }

    private fun sync(current: AuthorizationSnapshot, targetUid: Int? = null): MirrorOutcome {
        val receipts = mutableListOf<String>()
        return runCatching {
            val selected = targetUid?.let(mirrorForTarget) ?: mirror
            val mirrored = runCatching { selected.apply(current) }
                .getOrElse { MirrorOutcome.failure("${it.javaClass.simpleName}: ${it.message.orEmpty()}") }
            val outcome = SuperuserControl.targetMirrorWatermark(current, selected.backend, targetUid, current.rev, mirrored)
            val args = mutableListOf(selected.backend, current.rev.toString(), if (outcome.globalApplied) "1" else "0",
                Base64.getEncoder().encodeToString(outcome.detail.toByteArray(Charsets.UTF_8)))
            if (targetUid != null) {
                args += listOf(targetUid.toString(), SuperuserTargetReceipt.revision(current, targetUid).toString(),
                    if (outcome.ok) "1" else "0")
            }
            receipts += "targetUid=$targetUid globalPending=${!outcome.globalApplied}; ${outcome.detail}"
            val reply = execute("mark-applied", args)
            receipts += "markReceipt=$reply"
            val recorded = SuperuserControl.parseOutcome(reply)
            val detail = receipts.joinToString("; ")
            if (outcome.ok && recorded.ok && recorded.code == null && recorded.rev == current.rev &&
                recorded.pendingApply == !outcome.globalApplied) outcome.copy(detail = detail)
            else MirrorOutcome.failure(detail)
        }.getOrElse {
            MirrorOutcome.failure((receipts + "${it.javaClass.simpleName}: ${it.message.orEmpty()}").joinToString("; "))
        }
    }

    companion object {
        fun production(shell: DaemonShell, root: String, managerPackage: String, client: UltraRuntimeClient): DaemonBootSuperuserAuthority? {
            val savedIdentity = runCatching { RecoveryIdentity.parse(File(root, "identity.json").readText()) }.getOrNull()
                ?.takeIf { it.packageName == managerPackage }
            val resolvedUid = savedIdentity?.uid ?: runCatching {
                val pm = shell.run("/system/bin/pm list packages -U --user 0 '$managerPackage' 2>/dev/null || " +
                    "/system/bin/cmd package list packages -U --user 0 '$managerPackage' 2>/dev/null")
                if (pm.code == 0) DaemonSuPackageCatalog.parse(pm.output)
                    ?.firstOrNull { it.packageName == managerPackage }?.uid
                else null
            }.getOrNull() ?: DaemonManagerUninstall.retainedUid("$root/manager-uninstall.receipt")
                ?: return null
            val user = resolvedUid / 100000
            val primaryAppDir = Paths.get("/data/user/$user/$managerPackage")
            val mirrorAppDir = Paths.get("/data_mirror/data_ce/null/$user/$managerPackage")
            val primaryStore = primaryAppDir.resolve("no_backup/authorizations.bin")
            val mirrorStore = mirrorAppDir.resolve("no_backup/authorizations.bin")
            val rootAuthorityDir = Paths.get("/data/adb/maplesu/authorization")
            val authStore = when {
                primaryStore.parent.toFile().isDirectory -> primaryStore
                mirrorStore.parent.toFile().isDirectory -> mirrorStore
                mirrorAppDir.toFile().isDirectory -> mirrorStore
                primaryAppDir.toFile().isDirectory || rootAuthorityDir.toFile().isDirectory -> primaryStore
                else -> return null
            }
            val identities = PackageIdentityReader(SystemPackageSnapshotSource(resolvedUid))
            fun execute(op: String, args: List<String>) = SuperuserOps.run(resolvedUid,
                authStore,
                Paths.get(root, "superuser-audit.log"), op, args)
            val catalog by lazy {
                val result = shell.run("pm list packages -U --user all")
                if (result.code == 0) DaemonSuPackageCatalog.parse(result.output) else null
            }
            val port = object : UltraAllowlistPort {
                override val supportsUidProfiles: Boolean = true
                private var observedIdentities: Map<Int, ApplicationIdentity>? = null
                override fun beginIdentityRead(revision: Long): Boolean {
                    val encoded = execute("current-identities", emptyList())
                        .substringAfter("identities=", "").substringBefore(' ')
                    val observed = SuperuserWire.decode(encoded)
                        ?.takeIf { !it.corrupt && !it.enabled && it.rev == revision } ?: return false
                    observedIdentities = observed.grants
                    return true
                }
                override fun uidProfiles(): Map<Int, SuUidProfile>? = uidProfilesRead().profiles
                override fun uidProfilesRead(): UltraAllowlistUidRead {
                    val read = client.suUidProfiles()
                    return UltraAllowlistUidRead(
                        read.profiles.takeIf { read.ok }?.associateBy { it.uid },
                        read.receipt,
                    )
                }
                override fun reconcileUidMapping(): Boolean {
                    if (client.suUidProfiles().receipt.sdkErrorCode != -21001) return false
                    return UltraAuthorizationAttempt.from(client.refreshSuAuthList()).succeeded
                }
                override fun setAllowed(uid: Int, packageName: String, allowed: Boolean): UltraAuthorizationAttempt {
                    val uidAttempt = UltraAuthorizationState().setUidGranted(
                        UltraSelfWhitelist.clientPort(client), uid, packageName, allowed,
                        durableDecisionCommitted = true,
                    )
                    if (uidAttempt.succeeded) return uidAttempt
                    // When Manager is uninstalled, UID-0 daemon cannot use Owner-only uid_prepare/uid_commit;
                    // su_auth_transaction (addSuAuth/removeSuAuth) works natively as UID 0.
                    return setAllowed(packageName, allowed)
                }
                override fun identity(uid: Int) = observedIdentities?.get(uid)
                override fun uniquelyMapped(packageName: String, uid: Int): Boolean =
                    catalog?.filter { it.packageName == packageName }?.singleOrNull()?.uid == uid
                override fun packages(): Set<String>? {
                    val result = client.suAuthSnapshot()
                    return if (result.receipt.succeeded && result.receipt.array("packages") != null)
                        result.packages.toSet() else null
                }
                override fun setAllowed(packageName: String, allowed: Boolean): UltraAuthorizationAttempt =
                    UltraAuthorizationAttempt.from(if (allowed) client.addSuAuth(packageName) else client.removeSuAuth(packageName))
            }
            val protectedPackages = setOf(managerPackage, "android", "com.android.shell")
            return DaemonBootSuperuserAuthority(
                execute = ::execute,
                identityOf = identities::read,
                uidOfPackage = { pkg ->
                    val result = shell.run("pm list packages -U --user $user")
                    if (result.code != 0) null else DaemonSuPackageCatalog.parse(result.output)
                        ?.filter { it.packageName == pkg }?.singleOrNull()?.uid
                },
                mirror = UltraAllowlistMirror(port, protectedPackages),
                mirrorForTarget = { UltraAllowlistMirror(port, protectedPackages, targetUid = it) },
                liveUidProfiles = client::suUidProfiles,
            )
        }
    }
}
