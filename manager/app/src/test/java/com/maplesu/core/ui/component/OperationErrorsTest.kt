package com.maplesu.core.ui.component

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
