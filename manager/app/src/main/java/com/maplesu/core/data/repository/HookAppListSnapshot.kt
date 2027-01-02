package com.maplesu.core.data.repository

import com.maplesu.core.Natives
import dev.maplesu.manager.runtime.authorization.ApplicationIdentity
import dev.maplesu.manager.runtime.authorization.AuthorizationSnapshot
import dev.maplesu.manager.runtime.authorization.ManagerSuProfiles

/** One read-only authority revision per Hook page, not a time-limited lookup per row. */
internal class HookAppListSnapshot private constructor(
    private val authority: AuthorizationSnapshot,
    private val identities: Map<Int, ApplicationIdentity?>,
) {
    val pendingApply: Boolean get() = authority.pendingApply()
    val authorityEnabled: Boolean get() = authority.enabled

    fun hasCrossUserEntries(myUserId: Int): Boolean =
        authority.grants.keys.any { it / 100_000 != myUserId } ||
            authority.profiles.keys.any { it / 100_000 != myUserId }

    // Keep a stored grant visible while the master switch is off, only when the live
    // installation still matches. Uninstalled or reinstalled UIDs never display active SU.
    fun isGranted(packageName: String, uid: Int): Boolean {
        val live = identities[uid] ?: return false
        return !authority.revoked(uid) &&
            authority.grantOf(uid)?.let { it.members.containsKey(packageName) && it.matches(live) } == true
    }

    fun profile(packageName: String, uid: Int): Natives.Profile {
        val record = authority.profileOf(uid)
        check((uid in authority.profileRev) == (record != null)) { "AUTH_STORE_PROFILE_MISSING" }
        val live = identities[uid] ?: return Natives.Profile(packageName, currentUid = uid)
        if (!live.members.containsKey(packageName)) return Natives.Profile(packageName, currentUid = uid)
        return ManagerSuProfiles.read(authority, packageName, live)
    }

    fun isStale(packageName: String, uid: Int): Boolean {
        val live = identities[uid] ?: return false
        val record = authority.profileOf(uid)
        val profileStale = record?.identity?.members?.containsKey(packageName) == true &&
            record.profile.allowSu && !record.identity.matches(live)
        val grantStale = !authority.revoked(uid) &&
            authority.grantOf(uid)?.let { it.members.containsKey(packageName) && !it.matches(live) } == true
        return profileStale || grantStale
    }

    companion object {
        fun read(
            snapshot: () -> AuthorizationSnapshot?,
            identityOf: (Int) -> ApplicationIdentity?,
        ): HookAppListSnapshot {
            val authority = checkNotNull(snapshot()) { "HOOK_AUTHORITY_UNAVAILABLE" }
            check(!authority.corrupt) { "HOOK_AUTHORITY_CORRUPT" }
            val identities = (authority.grants.keys.filterNot(authority::revoked) + authority.profiles.keys)
                .distinct().associateWith(identityOf)
            return HookAppListSnapshot(authority, identities)
        }
    }
}
