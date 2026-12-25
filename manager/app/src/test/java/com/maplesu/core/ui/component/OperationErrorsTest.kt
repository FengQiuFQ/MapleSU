package com.maplesu.core.ui.component

import com.maplesu.core.ui.util.OperationErrorText
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread

class OperationErrorsTest {
    @Before @After fun clearPending() {
        while (true) OperationErrors.dismiss(OperationErrors.pending.value.firstOrNull() ?: break)
    }

    @Test fun sdkAndBridgeErrorCodesTranslateAccuratelyWithoutDuplicateMangling() {
        assertEquals(97, OperationErrorText.sdkErrors.size)
        assertEquals("未检测到 Ultra 内核通道，请确认已刷入匹配的启动镜像并重启",
            OperationErrorText.description("ERR_MODULE_NO_BOOT"))
        assertEquals(OperationErrorText.description("ERR_MODULE_NO_BOOT"),
            OperationErrorText.description("-19998"))
        assertEquals(OperationErrorText.description("ERR_NO_MEM"),
            OperationErrorText.description("-19905"))
        assertEquals(OperationErrorText.description("ERR_PID_NOT_FOUND"),
            OperationErrorText.description("-19904"))
        assertEquals("管理器安装身份或 SDK 凭据校验未通过",
            OperationErrorText.description("ERR_MODULE_ROOT_KEY"))
        assertEquals("SDK 工作环境尚未安装或尚未完成初始化",
            OperationErrorText.description("ERR_MAPLESU_ENV_UNPREPARED"))
        assertEquals(OperationErrorText.description("ERR_MAPLESU_ENV_UNPREPARED"),
            OperationErrorText.description("-19916"))
        assertEquals(OperationErrorText.description("ERR_SU_DELIVERY_INCOMPLETE"),
            OperationErrorText.description("-21001"))
        assertEquals(OperationErrorText.description("ERR_BOOTSTRAP_NOT_READY"),
            OperationErrorText.description("-21002"))
        assertEquals(OperationErrorText.description("MAPLESU_SDK_BUSY"),
            OperationErrorText.description("-1005"))

        val localizedPair = OperationErrorText.localize(
            "operation=get_maplesu_environment_state;sdkError=ERR_MODULE_ROOT_KEY;sdkErrorCode=-19997")
        assertTrue(localizedPair.contains("管理器安装身份或 SDK 凭据校验未通过（原始码：ERR_MODULE_ROOT_KEY）"))
        assertTrue(localizedPair.contains("sdkErrorCode=-19997"))
        assertFalse(localizedPair.contains("sdkErrorCode=（原始码："))

        val localizedUpgrade = OperationErrorText.localize("SDK:ERR_MODULE_NO_BOOT code=-19998\nSDK:ERR_MODULE_NO_BOOT code=-19998")
        assertEquals(1, localizedUpgrade.lines().size)
        assertTrue(localizedUpgrade.contains("code=-19998"))
        assertFalse(localizedUpgrade.contains("code=（原始码："))
    }

    @Test fun distinctFailuresRemainInSubmissionOrderUntilAcknowledged() {
        OperationErrors.report("Profile.save", "status=-13 errno=13")
        OperationErrors.report("Policy.save", "status=-95 effects=0")
        val first = OperationErrors.pending.value.first()
        assertEquals(listOf("Profile.save", "Policy.save"), OperationErrors.pending.value.map { it.operation })
        assertEquals("status=-13 errno=13", first.detail)
        OperationErrors.dismiss(first)
        assertEquals("Policy.save", OperationErrors.pending.value.single().operation)
    }

    @Test fun duplicatesAreRemovedFromBothCurrentAndQueuedFailures() {
        repeat(3) { OperationErrors.report("Profile.save", "first") }
        repeat(3) { OperationErrors.report("Policy.save", "queued") }
        OperationErrors.report("Profile.read", "first")
        OperationErrors.report("Profile.save", "different")
        assertEquals(4, OperationErrors.pending.value.size)
        assertEquals(listOf("first", "queued", "first", "different"), OperationErrors.pending.value.map { it.detail })
    }

    @Test fun aLateDismissDoesNotRemoveANewOccurrenceOfTheSameFailure() {
        OperationErrors.report("Profile.save", "status=-13")
        val old = OperationErrors.pending.value.single()
        OperationErrors.dismiss(old)
        OperationErrors.report("Profile.save", "status=-13")
        val current = OperationErrors.pending.value.single()
        assertNotEquals(old.id, current.id)
        OperationErrors.dismiss(old)
        assertEquals(current, OperationErrors.pending.value.single())
    }

    @Test fun backgroundReportsDoNotLoseDistinctFailuresOrCreateDuplicates() {
        val start = CountDownLatch(1)
        val workers = (1..8).map { worker ->
            thread {
                start.await()
                repeat(20) {
                    OperationErrors.report("shared", "same")
                    OperationErrors.report("worker-$worker", "status=-$worker")
                }
            }
        }
        start.countDown()
        workers.forEach { it.join() }
        val errors = OperationErrors.pending.value
        assertEquals(9, errors.size)
        assertEquals(1, errors.count { it.operation == "shared" })
        for (worker in 1..8) assertEquals(1, errors.count { it.operation == "worker-$worker" })
        assertEquals(errors.size, errors.map { it.id }.toSet().size)
    }
    @Test fun separateUserRefreshesKeepTheirOwnOccurrenceEvenWithIdenticalFailures() {
        val detail = "SDK版本：code=-19999\n工作环境：code=-19999"
        val first = OperationErrors.beginOperation()
        OperationErrors.report("工作环境刷新", detail, first)
        OperationErrors.report("工作环境刷新", detail, first)
        OperationErrors.report("工作环境刷新", detail, OperationErrors.beginOperation())
        assertEquals(2, OperationErrors.pending.value.size)
        assertNotEquals(OperationErrors.pending.value[0].id, OperationErrors.pending.value[1].id)
    }
}
