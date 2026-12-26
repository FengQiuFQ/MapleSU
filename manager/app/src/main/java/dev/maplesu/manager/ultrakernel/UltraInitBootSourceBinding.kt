package dev.maplesu.manager.ultrakernel

import dev.maplesu.image.UltraInitBootProducer
import java.io.File
import java.nio.file.Files

/** Bind a selected input to live bytes, or the exact inverse recorded inside those live bytes. */
internal object UltraInitBootSourceBinding {
    fun requireSource(source: File, installedBytes: Long, installedSha256: String, workspace: File,
                      captureCurrent: () -> File): UltraKernelDeploymentNamespace? {
        check(source.isFile && source.length() in 1..UltraKernelCatalog.MAX_IMAGE_BYTES) {
            "ULTRA_INIT_PAIRED_BOOT_SOURCE_MISMATCH"
        }
        val selectedBytes = source.length()
        val selectedSha256 = UltraKernelSpec.sha256(source)
        if (selectedBytes == installedBytes && selectedSha256 == installedSha256) return null

        val current = captureCurrent()
        check(!Files.isSymbolicLink(current.toPath()) && current.isFile && current.length() == installedBytes &&
            UltraKernelSpec.sha256(current) == installedSha256) { "INSTALLER_IMAGE_CHANGED" }
        val deployment = UltraInitBootProducer.readDeploymentNamespaceForInstall(current)
            ?.let(UltraKernelDeploymentNamespace::decode)
        check(!Files.isSymbolicLink(current.toPath()) && current.isFile && current.length() == installedBytes &&
            UltraKernelSpec.sha256(current) == installedSha256) { "INSTALLER_IMAGE_CHANGED" }
        check(source.length() == selectedBytes && UltraKernelSpec.sha256(source) == selectedSha256) {
            "ULTRA_INIT_PAIRED_BOOT_SOURCE_MISMATCH"
        }
        return deployment
    }
}
