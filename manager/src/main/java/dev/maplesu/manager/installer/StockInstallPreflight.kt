package dev.maplesu.manager.installer

import android.content.Context

/** Actual SU read result; a failed slot discovery remains a failure with its original output. */
internal class InstallerSourceReadFailure(
    val command: String,
    val exitCode: Int,
    val output: String,
    val stderr: String,
) : IllegalStateException("INSTALLER_READ_FAILED: $command:exit=$exitCode")

/** Called only when the execution needs to discover an unspecified installation target. */
internal object StockInstallPreflight {
    fun discoverTarget(context: Context, rootTarget: InstallTargetMode? = null): InstallerBootTarget {
        if (rootTarget == InstallTargetMode.ULTRA) {
            val snapshot = InstallerServiceClient.observeBootChain(context, rootTarget = rootTarget)
            return InstallerBootTarget(snapshot.slotSuffix, snapshot.partitions.keys)
        }
        return InstallerRootSession.open(context, RootSource.EXPLICIT_SU).use { session ->
            fun read(command: String): String {
                val result = session.execute(command)
                if (!result.isSuccess) throw InstallerSourceReadFailure(command, result.code,
                    result.out.joinToString("\n"), result.err.joinToString("\n"))
                return result.out.joinToString("\n").trim()
            }
            val slot = InstallerSnapshotParser.slot(read("getprop ro.boot.slot_suffix"))
            InstallerBootTarget.fromOutput(slot, read(InstallerBootTarget.discoveryCommand(slot)))
        }
    }
}
