package com.maplesu.core.ui.navigation3

import android.net.Uri
import android.os.Bundle
import android.os.Parcel
import android.os.Parcelable
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.maplesu.core.data.model.TemplateInfo
import com.maplesu.core.ui.screen.flash.FlashIt
import com.maplesu.core.ui.screen.modulerepo.AuthorArg
import com.maplesu.core.ui.screen.modulerepo.RepoModuleArg
import com.maplesu.core.ui.util.FlashItSerializer
import com.maplesu.core.ui.util.LkmSelection
import com.maplesu.core.ui.util.RepoModuleArgSerializer
import com.maplesu.core.ui.util.TemplateInfoSerializer
import dev.maplesu.manager.installer.InstallTargetMode
import dev.maplesu.manager.installer.LenovoSigningOptions
import dev.maplesu.manager.installer.VivoCompatibilityInputs
import dev.maplesu.manager.modules.compat.UltraModuleAction
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.ByteArraySerializer
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class FlashRouteSerializationDeviceTest {
    private val json = Json

    private fun roundTrip(value: FlashIt): FlashIt {
        val restored = json.decodeFromString(FlashItSerializer, json.encodeToString(FlashItSerializer, value))
        assertEquals(value.javaClass, restored.javaClass)
        return restored
    }

    @Test
    fun flashBootFileExportRetainsAllArguments() {
        val original = FlashIt.FlashBoot(
            boot = Uri.parse("content://images/init_boot"),
            lkm = LkmSelection.KmiString("android15-6.6"),
            ota = true,
            partition = "init_boot",
            allowShell = true,
            enableAdb = true,
            backup = true,
            blockModules = "module_a,module_b",
            targetMode = InstallTargetMode.NORMAL,
            variantId = "variant-1",
            generatedOnDevice = true,
            existingRootConflictAccepted = true,
            restoreOriginalImage = true,
            originalManagerPackage = "fixture.original.manager",
            lenovoSigning = LenovoSigningOptions(true, true, Uri.parse("content://images/vbmeta"),
                Uri.parse("content://images/recovery"), Uri.parse("content://images/vbmeta_system")),
            vivoInputs = VivoCompatibilityInputs(Uri.parse("content://images/vendor_boot"), Uri.parse("content://images/init")),
            forceRepatch = true,
            pairedBootSnapshot = Bundle().apply { putString("slot", "_b"); putLong("generation", 42) },
            pairedBootUri = Uri.parse("content://images/boot"),
            pairedSourceSha256 = "source-hash",
            pairedBootSha256 = "boot-hash",
        )
        val restored = roundTrip(original) as FlashIt.FlashBoot
        assertEquals(original.copy(pairedBootSnapshot = null), restored.copy(pairedBootSnapshot = null))
        assertEquals("_b", restored.pairedBootSnapshot?.getString("slot"))
        assertEquals(42L, restored.pairedBootSnapshot?.getLong("generation"))
    }

    @Test
    fun flashBootDirectInstallRetainsNullSource() {
        val original = FlashIt.FlashBoot(lkm = LkmSelection.KmiNone, ota = false)
        assertEquals(original, roundTrip(original))
    }

    @Test
    fun downloadBootRetainsSubtypeAndArguments() {
        val original = FlashIt.DownloadBoot("https://fixture.invalid/boot.img", "boot",
            LkmSelection.LkmUri(Uri.parse("content://modules/kernel")), allowShell = true,
            enableAdb = true, backup = true, blockModules = "module_a", targetMode = InstallTargetMode.NORMAL,
            variantId = "variant-2", existingRootConflictAccepted = true, restoreOriginalImage = true,
            originalManagerPackage = "fixture.original.manager")
        assertEquals(original, roundTrip(original))
    }

    @Test
    fun moduleUrisRetainOrder() {
        val original = FlashIt.FlashModules(listOf(Uri.parse("content://modules/one"), Uri.parse("content://modules/two")), UltraModuleAction.UPDATE)
        assertEquals(original, roundTrip(original))
    }

    @Test
    fun restoreAndUninstallKeepTheirDistinctSubtypes() {
        assertEquals(FlashIt.FlashRestore, roundTrip(FlashIt.FlashRestore))
        assertEquals(FlashIt.FlashUninstall, roundTrip(FlashIt.FlashUninstall))
    }

    @Test
    fun routeJsonRestoresFlashPage() {
        val values = listOf<FlashIt>(
            FlashIt.FlashBoot(Uri.parse("content://images/boot"), LkmSelection.KmiString("android15-6.6"), false),
            FlashIt.DownloadBoot("https://fixture.invalid/boot.img", "boot", LkmSelection.KmiNone),
            FlashIt.FlashModules(emptyList()), FlashIt.FlashRestore, FlashIt.FlashUninstall,
        )
        values.forEach { value ->
            val route: Route = Route.Flash(value)
            assertEquals(route, json.decodeFromString(Route.serializer(), json.encodeToString(Route.serializer(), route)))
        }
    }

    private fun <T : Parcelable> assertOldRawContract(serializer: KSerializer<T>, original: T) {
        val parcel = Parcel.obtain()
        val raw = try {
            original.writeToParcel(parcel, 0)
            parcel.marshall()
        } finally {
            parcel.recycle()
        }
        val oldEncoded = json.encodeToString(ByteArraySerializer(), raw)
        assertEquals(oldEncoded, json.encodeToString(serializer, original))
        assertEquals(original, json.decodeFromString(serializer, oldEncoded))
    }

    @Test
    fun repositoryArgumentKeepsItsExistingRawFormat() {
        assertOldRawContract(RepoModuleArgSerializer, RepoModuleArg("module", "Module", "Author",
            listOf(AuthorArg("Author", "https://fixture.invalid")), "1.0", 1, "2026-12-03", false))
    }

    @Test
    fun templateArgumentKeepsItsExistingRawFormat() {
        assertOldRawContract(TemplateInfoSerializer, TemplateInfo("template", "Template", "Description", "Author",
            true, 0, 0, 0, listOf(0), listOf(0), "", listOf("rule"), listOf(0)))
    }

    @Test
    fun nullParcelableIsStillAReadFailure() {
        val parcel = Parcel.obtain()
        val raw = try {
            parcel.writeParcelable(null, 0)
            parcel.marshall()
        } finally {
            parcel.recycle()
        }
        assertThrows(IllegalArgumentException::class.java) {
            json.decodeFromString(FlashItSerializer, json.encodeToString(ByteArraySerializer(), raw))
        }
    }
}
