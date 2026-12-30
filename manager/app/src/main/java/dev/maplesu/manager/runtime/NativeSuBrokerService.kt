package dev.maplesu.manager.runtime

import android.app.Application
import android.app.Service
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import dev.maplesu.manager.jailbreak.JailbreakStatus
import dev.maplesu.manager.runtime.authorization.SuperuserControl
import dev.maplesu.manager.workmode.ModeRuntime
import dev.maplesu.manager.workmode.WorkMode
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** Stable public discovery; only admitted callers receive the original restricted Binder. */
class NativeSuBrokerService : Service() {
    private val discovery = object : INativeSuDiscovery.Stub() {
        override fun getEndpoint(): IBinder? {
            val caller = Binder.getCallingUid()
            val identity = Binder.clearCallingIdentity()
            return try {
                discoverNativeSuEndpoint(caller, applicationInfo.uid,
                    eligible = { NativeSuAdmission.eligible(caller) },
                    authorized = { NativeSuAdmission.authorized(this@NativeSuBrokerService, caller) },
                    endpoint = { NativeSuDirectoryProvider.endpoint?.takeIf { it.isBinderAlive } })
            } finally { Binder.restoreCallingIdentity(identity) }
        }
    }

    override fun onBind(intent: Intent?): IBinder? =
        if (intent?.action == PEEK_ACTION) discovery else null

    companion object {
        const val PEEK_ACTION = "dev.maplesu.manager.action.NATIVE_SU_PEEK"
        private var connection: ServiceConnection? = null
        private var root: IBinder? = null
        private var death: IBinder.DeathRecipient? = null
        private var publication: CompletableFuture<Unit>? = null
        private val main = Handler(Looper.getMainLooper())
        private val io = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "Binder:broker-sync").apply { isDaemon = true }
        }

        internal fun isReady(): Boolean = root?.isBinderAlive == true && brokerPublicationReady(publication)

        private fun isDirectoryProcess(): Boolean =
            runCatching { Application.getProcessName().endsWith(":root_directory") }.getOrDefault(false)

        private fun isComponentEnabled(context: Context): Boolean {
            val pm = context.packageManager
            val component = ComponentName(context, NativeSuBrokerService::class.java)
            return pm.getComponentEnabledSetting(component) ==
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED
        }

        private fun setComponentEnabled(context: Context, enabled: Boolean) {
            val pm = context.packageManager
            val component = ComponentName(context, NativeSuBrokerService::class.java)
            val desired = if (enabled) {
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED
            } else {
                PackageManager.COMPONENT_ENABLED_STATE_DISABLED
            }
            if (pm.getComponentEnabledSetting(component) != desired) {
                pm.setComponentEnabledSetting(component, desired, PackageManager.DONT_KILL_APP)
            }
        }

        private fun shouldEnableBroker(app: Context): Boolean {
            if (ModeRuntime.active == WorkMode.KSU) return false
            if (NativeSuDirectoryProvider.endpoint?.isBinderAlive == true) return true
            if (NativeSuAdmission.hasExternalGrants(app.applicationInfo.uid)) return true
            val boot = BootId.read()
            if (runCatching { JailbreakStatus.read(app)?.claimsCurrentBoot(boot) }.getOrNull() == true) {
                return true
            }
            return false
        }

        /**
         * Enables and binds the broker only when an active external grant or published
         * restricted SU endpoint requires discovery; otherwise leaves it disabled so
         * zero-permission apps cannot probe or bind the service.
         */
        internal fun initialize(context: Context) {
            val app = context.applicationContext
            io.execute {
                runCatching { NativeSuAdmission.accept(SuperuserControl.snapshot(app)) }
                syncOnMain(app)
            }
        }

        internal fun syncComponentState(context: Context) {
            val app = context.applicationContext
            io.execute { syncOnMain(app) }
        }

        private fun syncOnMain(app: Context) {
            val ksuMode = ModeRuntime.active == WorkMode.KSU
            val needed = !ksuMode && shouldEnableBroker(app)
            val directoryProcess = isDirectoryProcess()
            main.post {
                runCatching {
                    if (needed) {
                        setComponentEnabled(app, true)
                        bindDiscovery(app)
                        if (root == null) {
                            val published = NativeSuDirectoryProvider.endpoint?.takeIf { it.isBinderAlive }
                            if (published != null) {
                                root = published
                                val recipient = IBinder.DeathRecipient {
                                    main.post { if (root == published) clearRoot() }
                                }
                                death = recipient
                                runCatching { published.linkToDeath(recipient, 0) }.onFailure { clearRoot() }
                            }
                        }
                    } else {
                        connection?.let { runCatching { app.unbindService(it) } }
                        connection = null
                        publication = null
                        clearRoot()
                        if (ksuMode || directoryProcess) {
                            setComponentEnabled(app, false)
                        } else if (isComponentEnabled(app)) {
                            io.execute {
                                runCatching {
                                    app.contentResolver.call(
                                        Uri.parse("content://${app.packageName}.root_directory"),
                                        "refreshSuDiscovery",
                                        null,
                                        null,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }

        internal fun publish(context: Context) {
            val app = context.applicationContext
            SuperuserControl.snapshot(app)
            val done = CompletableFuture<Unit>()
            main.post {
                try {
                    val published = NativeSuDirectoryProvider.endpoint
                        ?: throw IllegalStateException("SU_DIRECTORY_NOT_PUBLISHED")
                    setComponentEnabled(app, true)
                    val binding = bindDiscovery(app)
                    if (root != published) {
                        clearRoot()
                        root = published
                        val recipient = IBinder.DeathRecipient {
                            main.post { if (root == published) clearRoot() }
                        }
                        death = recipient
                        published.linkToDeath(recipient, 0)
                    }
                    binding.whenComplete { _, error ->
                        if (error == null) done.complete(Unit) else done.completeExceptionally(error)
                    }
                } catch (error: Exception) { done.completeExceptionally(error) }
            }
            done.get(8, TimeUnit.SECONDS)
        }

        /** Main-thread only. Root death never removes this public binding. */
        private fun bindDiscovery(context: Context): CompletableFuture<Unit> {
            val app = context.applicationContext
            publication?.takeIf { !it.isCompletedExceptionally && !it.isCancelled }?.let { return it }
            connection?.let { runCatching { app.unbindService(it) } }
            connection = null
            val done = CompletableFuture<Unit>()
            publication = done
            val binding = object : ServiceConnection {
                override fun onServiceConnected(name: ComponentName, service: IBinder) {
                    if (service.interfaceDescriptor == INativeSuDiscovery.DESCRIPTOR) done.complete(Unit)
                    else done.completeExceptionally(IllegalStateException("SU_PUBLICATION_MISMATCH"))
                }
                override fun onServiceDisconnected(name: ComponentName) {
                    done.completeExceptionally(IllegalStateException("SU_PUBLICATION_DISCONNECTED"))
                    publication = null
                    clearRoot()
                }
                override fun onNullBinding(name: ComponentName) {
                    done.completeExceptionally(IllegalStateException("SU_PUBLICATION_NULL"))
                }
                override fun onBindingDied(name: ComponentName) {
                    done.completeExceptionally(IllegalStateException("SU_PUBLICATION_DIED"))
                    publication = null
                    clearRoot()
                    initialize(app)
                }
            }
            if (!app.bindService(Intent(PEEK_ACTION).setClass(app, NativeSuBrokerService::class.java),
                    binding, Context.BIND_AUTO_CREATE)) {
                done.completeExceptionally(IllegalStateException("SU_PUBLICATION_REJECTED"))
            } else connection = binding
            return done
        }

        private fun clearRoot() {
            death?.let { recipient -> root?.let { runCatching { it.unlinkToDeath(recipient, 0) } } }
            death = null
            root = null
        }

    }
}

/** A cached binder alone does not prove that AMS acknowledged its publication. */
internal fun brokerPublicationReady(completion: CompletableFuture<Unit>?): Boolean =
    completion?.isDone == true && !completion.isCompletedExceptionally && !completion.isCancelled
