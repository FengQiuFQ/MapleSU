package com.maplesu.core.ui

import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.IBinder
import android.os.UserManager
import android.util.Log
import com.topjohnwu.superuser.ipc.RootService
import com.maplesu.core.IKsuInterface
import dev.maplesu.manager.runtime.ManagerCallerVerifier
import dev.maplesu.manager.runtime.authorization.SystemPackageSnapshotSource
import org.lsposed.hiddenapibypass.HiddenApiBypass
import rikka.parcelablelist.ParcelableListSlice
import java.io.File

/**
 * @author weishu
 * @date 2023/4/18.
 */

class KsuService : RootService() {

    private lateinit var callerVerifier: ManagerCallerVerifier

    override fun onCreate() {
        super.onCreate()
        runCatching {
            HiddenApiBypass.addHiddenApiExemptions(
                "Landroid/os/UserManager;",
                "Landroid/app/ApplicationPackageManager;",
                "Landroid/content/pm/IPackageManager;",
                "Landroid/content/pm/UserInfo;",
            )
        }
        callerVerifier = ManagerCallerVerifier(this)
    }

    companion object {
        private const val TAG = "KsuService"
    }

    override fun onBind(intent: Intent): IBinder {
        return Stub()
    }

    /**
     * The caller unbinds as soon as its query finishes, and this service exists only to
     * answer that query.
     *
     * <p>libsu keeps the remote process alive after the last binder reference unless the
     * service asks to stop, which left `:root:0` running while the application sat idle -
     * an idle root executor that the non-resident requirements forbid. Stopping here ties
     * the process lifetime to the operation.
     */
    override fun onUnbind(intent: Intent): Boolean {
        stopSelf()
        return super.onUnbind(intent)
    }

    private fun getAllUserIds(): IntArray {
        val ids = linkedSetOf(0)
        val um = getSystemService(USER_SERVICE) as? UserManager
        if (um != null) {
            val users = runCatching {
                um.javaClass.getMethod("getAliveUsers").invoke(um) as? List<*>
            }.getOrNull() ?: runCatching {
                um.javaClass.getMethod("getUsers").invoke(um) as? List<*>
            }.getOrNull()
            extractUserIds(users).forEach { if (it >= 0) ids += it }
        }
        for (dirPath in arrayOf("/data/user_de", "/data/user")) {
            runCatching {
                File(dirPath).listFiles()?.forEach { child ->
                    val id = child.name.toIntOrNull()
                    if (id != null && id >= 0 && child.isDirectory) ids += id
                }
            }
        }
        runCatching { SystemPackageSnapshotSource(0).allUserIds().forEach { ids += it } }
        return ids.sorted().toIntArray()
    }

    private fun extractUserIds(users: List<*>?): IntArray {
        if (users.isNullOrEmpty()) return intArrayOf(0)

        return try {
            users.map { user ->
                user!!.javaClass.getField("id").getInt(user)
            }.toIntArray()
        } catch (e: Exception) {
            Log.e(TAG, "Error extracting ID from UserInfo", e)
            intArrayOf(0)
        }
    }

    private fun getInstalledPackagesAll(flags: Int): ArrayList<PackageInfo> {
        val packages = ArrayList<PackageInfo>()
        for (userId in getAllUserIds()) {
            Log.i(TAG, "getInstalledPackagesAll: $userId")
            packages.addAll(getInstalledPackagesAsUser(flags, userId))
        }
        return packages
    }

    @Suppress("UNCHECKED_CAST")
    private fun getInstalledPackagesAsUser(flags: Int, userId: Int): List<PackageInfo> {
        val effectiveFlags = flags or
            PackageManager.MATCH_DIRECT_BOOT_AWARE or
            PackageManager.MATCH_DIRECT_BOOT_UNAWARE
        val reflected = try {
            val pm: PackageManager = packageManager
            val method = pm.javaClass.getDeclaredMethod(
                "getInstalledPackagesAsUser",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType
            )
            (method.invoke(pm, effectiveFlags, userId) as? List<PackageInfo>).orEmpty()
        } catch (e: Throwable) {
            Log.w(TAG, "getInstalledPackagesAsUser failed for user $userId, falling back to IPackageManager", e)
            emptyList()
        }
        if (reflected.isNotEmpty()) return reflected
        return runCatching {
            SystemPackageSnapshotSource(0).installedPackagesForUser(userId, flags)
        }.getOrDefault(emptyList())
    }

    private inner class Stub : IKsuInterface.Stub() {
        override fun getPackages(flags: Int): ParcelableListSlice<PackageInfo> = callerVerifier.withCallingManager {
            val list = getInstalledPackagesAll(flags)
            Log.i(TAG, "getPackages: ${list.size}")
            ParcelableListSlice(list)
        }

        override fun getUserIds(): IntArray = callerVerifier.withCallingManager {
            val ids = getAllUserIds()
            Log.i(TAG, "getUserIds: ${ids.contentToString()}")
            ids
        }
    }
}
