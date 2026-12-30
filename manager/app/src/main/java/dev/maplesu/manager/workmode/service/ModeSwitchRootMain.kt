package dev.maplesu.manager.workmode.service

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.Process
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import dev.maplesu.manager.liteweb.daemon.UltraSdkLibrary
import dev.maplesu.manager.runtime.ultra.UltraRuntimeClient
import java.io.File
import java.io.FileInputStream
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Independent app_process entry. No HTTP surface, root key file, or runtime activation. */
object ModeSwitchRootMain {
    internal const val IDLE_TIMEOUT_MS = 60_000
    private const val ACTIVE_LEASE_IDLE_TIMEOUT_MS = 300_000

    @JvmStatic
    fun main(args: Array<String>) {
        if (Process.myUid() != 0 || args.size != 4) return
        val managerUid = args[1].toIntOrNull() ?: return
        val configuration = ModeSwitchRootLaunch(managerUid, System.getenv("CLASSPATH").orEmpty(), args[3], args[2])
        if (runCatching { configuration.validate() }.isFailure || args[0] != configuration.socketPath) return
        val socketPath = configuration.socketPath
        val parentPath = socketPath.substringBeforeLast('/')
        val parentStat = runCatching { Os.lstat(parentPath) }.getOrNull() ?: return
        if (!OsConstants.S_ISDIR(parentStat.st_mode) || parentStat.st_uid != managerUid ||
            parentStat.st_mode and 0x12 != 0) return
        runCatching {
            val existing = Os.lstat(socketPath)
            if (!OsConstants.S_ISDIR(existing.st_mode)) Os.remove(socketPath)
        }
        val listener = LocalSocket(LocalSocket.SOCKET_STREAM)
        val server = runCatching {
            listener.bind(LocalSocketAddress(socketPath, LocalSocketAddress.Namespace.FILESYSTEM))
            Os.chmod(socketPath, 0x180)
            Os.chown(socketPath, managerUid, managerUid)
            LocalServerSocket(listener.fileDescriptor)
        }.getOrElse {
            runCatching { listener.close() }
            runCatching { Os.remove(socketPath) }
            return
        }
        val commands = ModeSwitchRootCommandRunner()
        val lease = ModeSwitchRootLease()
        val requests = ModeSwitchRootRequests(
            execute = commands::execute,
            uninstall = { uninstall(configuration.nativeDirectory) },
            acquire = lease::acquire,
            release = lease::release,
            isHeld = lease::isHeld,
        )
        try {
            server.use {
                while (true) {
                    val timeout = if (lease.isHeld()) ACTIVE_LEASE_IDLE_TIMEOUT_MS else IDLE_TIMEOUT_MS
                    val pollFd = StructPollfd().apply {
                        fd = listener.fileDescriptor
                        events = OsConstants.POLLIN.toShort()
                    }
                    val ready = runCatching { Os.poll(arrayOf(pollFd), timeout) }.getOrDefault(-1)
                    if (ready <= 0) return
                    if ((pollFd.revents.toInt() and OsConstants.POLLIN) == 0) continue
                    val socket = runCatching { server.accept() }.getOrNull() ?: return
                    socket.use { client ->
                        // Rejected UIDs receive no protocol data and cannot make us read a key.
                        if (client.peerCredentials.uid != managerUid) return@use
                        client.soTimeout = 10_000
                        val token = runCatching { readToken(configuration.tokenFile, managerUid) }.getOrNull()
                            ?: return@use
                        try {
                            // A disconnected manager does not cancel a request already accepted here.
                            // A fresh connection may inspect/recover the same bounded helper within the idle window.
                            ModeSwitchRootProtocol.serve(client.peerCredentials.uid, managerUid,
                                client.inputStream, client.outputStream, token, requests::handle)
                        } catch (_: Exception) {
                            // Broken/malformed connections are closed; credentials are never logged.
                        } finally { token.fill(0) }
                    }
                }
            }
        } finally {
            runCatching { lease.close() }
            runCatching { listener.close() }
            runCatching { Os.remove(socketPath) }
        }
    }

    private fun readToken(path: String, managerUid: Int): ByteArray {
        val descriptor = Os.open(path, OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_CLOEXEC, 0)
        return FileInputStream(descriptor).use { input ->
            val stat = Os.fstat(descriptor)
            check(OsConstants.S_ISREG(stat.st_mode) && stat.st_uid == managerUid && stat.st_nlink == 1L &&
                stat.st_mode and 0x3f == 0 && stat.st_size == ModeSwitchRootProtocol.TOKEN_BYTES.toLong())
            ByteArray(ModeSwitchRootProtocol.TOKEN_BYTES).also { bytes ->
                java.io.DataInputStream(input).readFully(bytes)
            }
        }
    }

    internal fun uninstall(nativeDirectory: String): ModeSwitchRootProtocol.Reply {
        val worker = Executors.newSingleThreadExecutor { task ->
            Thread(task, "Binder:exec").apply { isDaemon = true }
        }
        val work = worker.submit(Callable {
            val library = File(nativeDirectory, "libmaplesu_ultra_bridge.so")
            if (!UltraSdkLibrary.load(library.absolutePath)) {
                ModeSwitchRootProtocol.Reply(-1, detail = "MODE_SWITCH_ULTRA_SDK_UNAVAILABLE")
            } else {
                ModeSwitchRootProtocol.uninstallAndReboot(
                    remove = {
                        val receipt = UltraRuntimeClient().uninstallEnvironment()
                        if (receipt.succeeded) ModeSwitchRootProtocol.Reply(0)
                        else ModeSwitchRootProtocol.Reply(-1, detail = "MODE_SWITCH_ULTRA_UNINSTALL_FAILED")
                    },
                    reboot = { ModeSwitchRootCommandRunner().execute("/system/bin/svc power reboot") },
                )
            }
        })
        return try { work.get(90, TimeUnit.SECONDS) }
        catch (_: Exception) {
            // JNI may still be running. No further mutation is allowed by this helper.
            ModeSwitchRootProtocol.Reply(-1, detail = ModeSwitchRootProtocol.UNCERTAIN)
        } finally { worker.shutdown() }
    }
}
