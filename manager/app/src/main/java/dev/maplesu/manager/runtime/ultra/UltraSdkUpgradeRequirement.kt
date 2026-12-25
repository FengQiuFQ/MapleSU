package dev.maplesu.manager.runtime.ultra

import dev.maplesu.manager.workmode.ModeActivation
import dev.maplesu.manager.workmode.ModeRuntime
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** A confirmed older SDK requires the user's home-page upgrade, not health admission. */
object UltraSdkUpgradeRequirement {
    class Requirement(
        val installedVersion: String,
        val targetVersion: String,
        val activation: ModeActivation,
    )

    class Observation internal constructor(
        internal val activation: ModeActivation,
        internal val revision: Long,
    )

    private var revision = 0L
    private val requirement = MutableStateFlow<Requirement?>(null)
    val state = requirement.asStateFlow()

    fun current(): Requirement? = requirement.value?.takeIf { it.activation === ModeRuntime.activation }

    @Synchronized
    fun beginObservation(): Observation {
        requirement.value = null
        return Observation(ModeRuntime.activation, ++revision)
    }

    /** Only this observation's confirmed older version requires the home-page upgrade. */
    @Synchronized
    fun observe(
        observation: Observation,
        installed: NativeReceipt?,
        bundled: NativeReceipt?,
        current: () -> Boolean = { true },
    ): Boolean {
        if (observation.revision != revision || observation.activation !== ModeRuntime.activation || !current()) return false
        requirement.value = null
        val from = installed?.takeIf {
            it.succeeded && it.operation == "get_installed_maplesu_environment_version"
        }?.string("version")?.trim() ?: return false
        val to = bundled?.takeIf {
            it.succeeded && it.operation == "get_sdk_version"
        }?.string("version")?.trim() ?: return false
        val installedVersion = EnvVersion.parse(from) ?: return false
        val targetVersion = EnvVersion.parse(to) ?: return false
        if (installedVersion < targetVersion) {
            requirement.value = Requirement(from, to, observation.activation)
        }
        return true
    }
}
