package com.maplesu.core.ui.util

import java.io.File
import org.junit.Assert.*
import org.junit.Test

class OperationErrorTextTest {
    @Test fun everyFragmentFailureHasAnExactChineseMeaningAndRetainsItsCode() {
        for (suffix in listOf("INPUT", "CAPACITY", "TARGET", "INSTRUCTION", "ADDRESS", "UNLISTED_ENTRY", "OBJECT_SIZE", "CFI_PREFIX")) {
            val code = "ULTRA_KERNEL_SUPPORT_FRAGMENT_$suffix"
            val shown = OperationErrorText.localize(code)
            assertTrue(shown.contains("内核引导组件"))
            assertTrue(shown.contains("原始码：$code"))
            assertFalse(shown.contains("具体原因请查看日志"))
        }
    }

    @Test fun kernelSpaceFailureNamesTheActualConstraintAndKeepsPlacementDetails() {
        val code = "ULTRA_KERNEL_GENERATE_CAVE_UNAVAILABLE"
        val shown = OperationErrorText.localize("$code:MANAGER_CLAIM:need=3212:largest=1992:purpose=executable")
        assertTrue(shown.contains("补丁空间不足"))
        assertTrue(shown.contains("原始码：$code"))
        assertTrue(shown.contains("need=3212:largest=1992:purpose=executable"))
        assertFalse(shown.contains("组件当前不可用"))
    }

    @Test fun normalStatesAndBuildIdentityAreNotGuessedToBeErrors() {
        assertEquals("SDK_BUILD_ID=maplesu-test-123", OperationErrorText.localize("SDK_BUILD_ID=maplesu-test-123"))
        assertTrue(OperationErrorText.description("REBOOT_REQUIRED").contains("重启"))
        assertFalse(OperationErrorText.description("REBOOT_REQUIRED").contains("缺少"))
        assertTrue(OperationErrorText.description("BOOT_IMAGE_VERIFIED").contains("验证"))
        assertEquals("TRACE_OBJECT_NAME", OperationErrorText.localize("TRACE_OBJECT_NAME"))
    }

    @Test fun ordinaryTimeoutAndRetryDoNotInventASubmittedTask() {
        assertFalse(OperationErrorText.description("ETIMEDOUT").contains("原任务"))
        assertFalse(OperationErrorText.description("EAGAIN").contains("原任务"))
    }

    @Test fun sdkUpgradeFailureNamesPreparationAndNeverMeansPendingOrSuccess() {
        val code = "SDK_UPGRADE_FAILED"
        assertEquals("SDK 工作环境准备失败", OperationErrorText.description(code))
        val shown = OperationErrorText.format(code)
        assertTrue(shown.contains("原始码：$code"))
        assertFalse(shown.contains("处理中"))
        assertFalse(shown.contains("成功"))
        assertFalse(shown.contains("未安装"))
        assertTrue(OperationErrorText.description("SDK_UPGRADE_PENDING").contains("处理中"))
    }

    @Test fun sdkUpgradeContinuationFailureNamesPersistenceAndRetainsTheOriginalTask() {
        val code = "SDK_UPGRADE_CONTINUATION_STORE_FAILED"
        assertEquals("保存 SDK 升级续接记录失败，请查询原任务状态", OperationErrorText.description(code))
        val shown = OperationErrorText.format(code)
        assertTrue(shown.contains("原始码：$code"))
        assertFalse(shown.contains("处理中"))
        assertFalse(shown.contains("成功"))
    }

    @Test fun installBootIdentityFailureNamesTheReadInsteadOfAssumingMissingInstallation() {
        val code = "ULTRA_INSTALL_BOOT_ID_UNAVAILABLE"
        assertEquals("读取本次启动标识失败", OperationErrorText.description(code))
        val shown = OperationErrorText.format(code)
        assertTrue(shown.contains("原始码：$code"))
        assertFalse(shown.contains("处理中"))
        assertFalse(shown.contains("成功"))
        assertFalse(shown.contains("未安装"))
    }

    @Test fun noUnpatchedSlotSourceExplainsTheActualInputFailureAndImageSelection() {
        val code = "INSTALLER_UNPATCHED_SOURCE_UNAVAILABLE"
        assertEquals("当前槽和备用槽均未找到可用的未修补镜像，请选择原始 boot 或 init_boot 进行修补",
            OperationErrorText.description(code))
        val shown = OperationErrorText.localize("phase=PREPARE code=$code")
        assertTrue(shown.contains("phase=PREPARE"))
        assertTrue(shown.contains("原始码：$code"))
        assertFalse(shown.contains("备份"))
        assertFalse(shown.contains("成功"))
    }

    @Test fun preparationFailurePresentationRetainsNestedErrorErrnoEffectsAndRawReceipt() {
        val labels = mapOf(
            "SDK_UPGRADE_FAILED" to "SDK 工作环境准备失败",
            "SDK_UPGRADE_CONTINUATION_STORE_FAILED" to "保存 SDK 升级续接记录失败，请查询原任务状态",
            "ULTRA_INSTALL_BOOT_ID_UNAVAILABLE" to "读取本次启动标识失败",
            "INSTALLER_UNPATCHED_SOURCE_UNAVAILABLE" to "当前槽和备用槽均未找到可用的未修补镜像",
        )
        labels.forEach { (code, label) ->
            val raw = "phase=PREPARE code=$code:ERR_READ_CHILD_ERRCODE:-19914 errno=116 effects=8201 completed=1"
            val bytes = raw.toByteArray()
            val shown = OperationErrorText.localize(raw)
            assertTrue(shown, shown.contains(label))
            assertTrue(shown.contains("原始码：$code"))
            assertTrue(shown.contains("原始码：ERR_READ_CHILD_ERRCODE"))
            assertTrue(shown.contains("原始码：-19914"))
            assertTrue(shown.contains("errno=116（本次请求所绑定的身份或数据已过期）"))
            assertTrue(shown.contains("effects=8201 completed=1"))
            assertFalse(shown.contains("处理中"))
            assertFalse(shown.contains("成功"))
            assertEquals(shown, OperationErrorText.localize(shown))
            assertArrayEquals(bytes, raw.toByteArray())
        }
    }

    @Test fun workLayoutCandidateFailuresKeepTheirChineseCauseAndOriginalCode() {
        listOf("SELECTOR", "CONSUMERS", "REFERENCE", "DATA").forEach { reason ->
            val code = "ULTRA_KERNEL_CLAIM_LAYOUT_VARIANT_$reason"
            assertEquals("内核工作队列布局配套校验失败", OperationErrorText.description(code))
            assertTrue(OperationErrorText.localize("$code:init_user_ns").contains("原始码：$code"))
        }
    }

    @Test fun kernelLayoutFailureNamesItsCauseAndRetainsTheObjectDetail() {
        val code = "ULTRA_KERNEL_GENERATE_STRUCT_OFFSET"
        assertEquals("目标内核结构布局解析或匹配失败", OperationErrorText.description(code))
        val raw = "$code:BTF_ABI_VARIABLE_OBJECT_AMBIGUOUS:init_user_ns"
        val shown = OperationErrorText.localize(raw)
        assertTrue(shown.contains("目标内核结构布局解析或匹配失败"))
        assertTrue(shown.contains("原始码：$code"))
        assertTrue(shown.contains(":init_user_ns"))
        assertTrue(shown.contains("目标内核变量布局与配套声明不匹配"))
    }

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
        assertEquals("操作等待超时", OperationErrorText.description("ETIMEDOUT"))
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
    @Test fun recoveryChecksumExplainsTheActualImageFailureInChinese() {
        val code = "ULTRA_INIT_BOOT_RECOVERY_CHECKSUM"
        assertTrue(OperationErrorText.description(code).contains("恢复记录"))
        assertTrue(OperationErrorText.description(code).contains("校验"))
        val text = OperationErrorText.localize(code)
        assertTrue(text.contains("原始码：$code"))
        assertFalse(text.contains("具体原因请查看日志"))
    }

    @Test fun everyWebUiFailureHasAnExactChineseReasonAndKeepsItsRawCode() {
        dev.maplesu.manager.modules.webui.WebUiFailureReason.entries.forEach { reason ->
            val label = OperationErrorText.description(reason.code)
            assertFalse(reason.code, label.contains("具体原因请查看日志"))
            assertTrue(reason.code, label.any { it in '\u4e00'..'\u9fff' })
            assertTrue(OperationErrorText.localize(reason.code).contains("原始码：${reason.code}"))
        }
    }
}
