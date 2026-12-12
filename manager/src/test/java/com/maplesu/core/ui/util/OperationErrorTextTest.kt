package com.maplesu.core.ui.util

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class OperationErrorTextTest {
    @Test fun stockSlotErrorExplainsTheActualCheckWithoutAssumingAnOta() {
        val code = "INSTALLER_STOCK_SLOT_MISMATCH"
        val text = OperationErrorText.format(code)
        assertTrue(text.contains("备用槽原图与当前安装不匹配"))
        assertTrue(text.contains("内核版本"))
        assertTrue(text.contains("原始码：$code"))
        assertFalse(text.contains("OTA"))
    }

    @Test fun everyNativeSdkEnumHasTheCorrectNumericAndNamedTranslation() {
        val source = File("../runtime/maplesu-sdk/include/module_err_def.h").readText()
        val names = Regex("^X\\((ERR_[A-Z0-9_]+),", RegexOption.MULTILINE)
            .findAll(source).map { it.groupValues[1] }.toList()
        assertTrue(names.size > 90)
        assertEquals(names, OperationErrorText.sdkErrors.map { it.first })
        names.forEachIndexed { index, name ->
            val label = OperationErrorText.description(name)
            assertTrue(name, label.any { it in '\u4e00'..'\u9fff' })
            assertFalse(name, label.contains("具体原因请查看日志"))
            assertEquals(name, label, OperationErrorText.description((-20000 + index).toString()))
            assertEquals(name, label, OperationErrorText.description("SDK_ERROR_${-20000 + index}"))
        }
        assertEquals(OperationErrorText.description("ERR_MAPLESU_ENV_NOT_INSTALL"),
            OperationErrorText.description("ERR_MAPLESU_ENV_UNPREPARED"))
    }

    @Test fun channelAndCredentialFailuresAreDistinct() {
        assertEquals("SDK 通道请求失败", OperationErrorText.description("-19999"))
        assertEquals("SDK 凭据校验失败", OperationErrorText.description("-19997"))
        assertEquals("SDK 凭据校验失败（原始码：SDK_ERROR_-19997）",
            OperationErrorText.localize("SDK_ERROR_-19997"))
    }

    @Test fun errnoAndAllReceiptValuesRemainVisibleAndRawInputIsUntouched() {
        val raw = "Profile.save: ERR_MODULE_TEST_CHANNEL code=-19999 errno=71 effects=4 output=9"
        val before = raw.toByteArray()
        val text = OperationErrorText.localize(raw)
        assertTrue(text.contains("SDK 通道请求失败"))
        assertTrue(text.contains("ERR_MODULE_TEST_CHANNEL"))
        assertTrue(text.contains("原始码：-19999"))
        assertTrue(text.contains("errno=71（通信协议回执无效）"))
        assertTrue(text.contains("effects=4 output=9"))
        assertArrayEquals(before, raw.toByteArray())
        assertTrue(OperationErrorText.localize("errno=13").contains("errno=13（访问权限不足）"))
    }

    @Test fun pendingTimeoutAndChangedIdentityKeepTheirActualMeaning() {
        for (code in listOf("PENDING", "EINPROGRESS", "SDK_UPGRADE_PENDING")) {
            val text = OperationErrorText.format(code)
            assertTrue(text, text.contains("处理中"))
            assertFalse(text, text.contains("成功"))
            assertFalse(text, text.contains("未安装"))
        }
        assertTrue(OperationErrorText.localize("errno=115").contains("等待原任务回执"))
        assertTrue(OperationErrorText.description("ETIMEDOUT").contains("原任务回执"))
        assertTrue(OperationErrorText.description("SDK_CREDENTIAL_SCOPE_CHANGED").contains("会话已变更"))
    }

    @Test fun unknownCodesHaveAnHonestChineseFallbackAndKeepTheOriginalCode() {
        val code = "INSTALLER_FUTURE_FAILURE"
        val text = OperationErrorText.localize("stage=PREPARE code=$code errno=10001")
        assertTrue(text.contains("安装：操作返回状态"))
        assertTrue(text.contains("原始码：$code"))
        assertTrue(text.contains("stage=PREPARE"))
        assertTrue(text.contains("errno=10001"))
        assertFalse(text.contains("成功"))
        assertTrue(OperationErrorText.localize("-19800").contains("原始码：-19800"))
    }

    @Test fun repeatedPresentationDoesNotDuplicateLabels() {
        val first = OperationErrorText.localize("INSTALLER_IMAGE_CHANGED errno=13 SDK_ERROR_-19999")
        assertEquals(first, OperationErrorText.localize(first))
    }

    @Test fun presentingAQueuedFailureLeavesItsOriginalReceiptUntouched() {
        val errors = com.maplesu.core.ui.component.OperationErrors
        val raw = "ERR_MODULE_TEST_CHANNEL code=-19999 errno=71 effects=4"
        try {
            errors.report("超级用户列表", raw)
            val queued = errors.pending.value.last()
            assertTrue(OperationErrorText.localize(queued.detail).contains("SDK 通道请求失败"))
            assertEquals(raw, queued.detail)
            assertEquals("超级用户列表", queued.operation)
            assertTrue(errors.pending.value.contains(queued))
        } finally {
            while (true) errors.dismiss(errors.pending.value.firstOrNull() ?: break)
        }
    }

    @Test fun ordinaryChineseMessagesAndPathsRemainUnchanged() {
        val raw = "镜像已保存到 /storage/emulated/0/Download/BOOT_BACKUP/boot.img，大小 16777216 字节。"
        assertEquals(raw, OperationErrorText.localize(raw))
    }

    @Test fun everyAndroidErrnoMatchesThePinnedNdkHeaders() {
        val directory = System.getProperty("maplesu.errno.headers")
        org.junit.Assume.assumeTrue("NDK header path is supplied by the host runner", directory != null)
        val headers = listOf("errno-base.h", "errno.h").map { File(directory, it).readText() }.joinToString("\n")
        val constants = Regex("^#define\\s+(E[A-Z0-9]+)\\s+([0-9]+)\\b", RegexOption.MULTILINE).findAll(headers).toList()
        assertTrue(constants.size > 120)
        constants.forEach { match ->
            val name = match.groupValues[1]
            val number = match.groupValues[2]
            val label = OperationErrorText.description(name)
            assertFalse(name, label.contains("具体原因请查看日志"))
            assertEquals(name, "errno=$number（$label）", OperationErrorText.localize("errno=$number"))
        }
    }
}
