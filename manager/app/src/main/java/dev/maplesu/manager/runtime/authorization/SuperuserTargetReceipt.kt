package dev.maplesu.manager.runtime.authorization

import java.security.MessageDigest

/** A target receipt binds the complete stored Profile and its installation identity. */
internal object SuperuserTargetReceipt {
    fun revision(snapshot: AuthorizationSnapshot, uid: Int): Long =
        maxOf(snapshot.uidRevOf(uid), snapshot.tombRev(uid), snapshot.profileRev[uid] ?: 0L)

    fun fingerprint(snapshot: AuthorizationSnapshot, uid: Int,
                    current: ApplicationIdentity? = null): String? {
        val stored = snapshot.profileOf(uid)
        val identity = stored?.identity ?: snapshot.grantOf(uid) ?: return null
        // Match the existing policy: full membership, signers and first-install epoch.
        // A same-signer update may change the current APK path/update timestamp.
        if (current != null && !identity.matches(current)) return null
        // Encode the stored Profile, not the UI's member-name projection. The existing
        // wire encoder sorts members/signers and carries every custom Profile field.
        val target = AuthorizationSnapshot(snapshot.enabled,
            grants = snapshot.grantOf(uid)?.let { mapOf(uid to it) }.orEmpty(),
            rev = revision(snapshot, uid),
            uidRev = snapshot.uidRev.filterKeys { it == uid },
            tombs = snapshot.tombs.filter { it.uid == uid },
            profiles = stored?.let { mapOf(uid to it) }.orEmpty(),
            profileRev = snapshot.profileRev.filterKeys { it == uid })
        return MessageDigest.getInstance("SHA-256")
            .digest(SuperuserWire.encode(target).toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
    }
}
