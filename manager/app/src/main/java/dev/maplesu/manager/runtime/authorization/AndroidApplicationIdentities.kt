package dev.maplesu.manager.runtime.authorization

import android.content.Context

/**
 * Service-side package snapshots for the supplied Context's Android user.
 * The caller UID must be captured by a Binder/peer-credential adapter before clearing its identity.
 * This provider resolves that UID; it does not authenticate a UID supplied in a client request.
 *
 * <p>The validation lives in [PackageIdentityReader] so the one-shot root tool - which
 * must not create a `Context` - uses exactly the same rule through
 * [SystemPackageSnapshotSource]. This class is now only the App-side source binding.
 */
internal class AndroidApplicationIdentities(
    context: Context,
    private val scope: dev.maplesu.manager.runtime.ultra.UltraAuthorization.Scope? = null,
) : AuthorizationPolicy.TrustedIdentityProvider {
    private val appContext = context.applicationContext ?: context
    private val myUserId = SystemPackageSnapshotSource.userIdOf(appContext.applicationInfo.uid)
    private val localReader = PackageIdentityReader(ContextPackageSnapshotSource(appContext))

    override fun read(callingUid: Int): ApplicationIdentity? {
        if (!ApplicationIdentity.validTargetUid(callingUid)) return null
        if (SystemPackageSnapshotSource.userIdOf(callingUid) == myUserId) {
            // PackageManager in the current Android user already sees all installed apps
            // for myUserId; an uninstalled UID must not spawn a root app_process fallback.
            return localReader.read(callingUid)
        }
        return SuperuserControl.readIdentity(appContext, callingUid, scope)
    }
}
