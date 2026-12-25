package com.maplesu.core.ui.screen.settings

import org.junit.Assert.assertEquals
import org.junit.Test

class ThemeSettingValueTest {
    @Test fun selectionUpdatesBeforeWriteCompletes() {
        val value = ThemeSettingValue(false)
        value.begin(true)
        assertEquals(true, value.value)
    }

    @Test fun failedWriteRestoresConfirmedValue() {
        val value = ThemeSettingValue("system")
        val request = value.begin("custom")
        value.complete(request, false)
        assertEquals("system", value.value)
    }

    @Test fun consecutiveFailuresNeverRestoreAnUncommittedTarget() {
        val value = ThemeSettingValue("initial")
        val first = value.begin("first")
        val second = value.begin("second")
        value.complete(first, false)
        assertEquals("second", value.value)
        value.complete(second, false)
        assertEquals("initial", value.value)
    }

    @Test fun failureRestoresTheLatestSuccessfulWrite() {
        val value = ThemeSettingValue(0)
        val first = value.begin(1)
        val second = value.begin(2)
        value.complete(first, true)
        assertEquals(2, value.value)
        value.complete(second, false)
        assertEquals(1, value.value)
    }

    @Test fun olderSuccessDoesNotReplaceANewerPendingChoice() {
        val value = ThemeSettingValue(0)
        val first = value.begin(1)
        val second = value.begin(2)
        value.complete(first, true)
        assertEquals(2, value.value)
        value.complete(second, true)
        assertEquals(2, value.value)
    }

    @Test fun outOfOrderCompletionDoesNotReplaceANewerCommit() {
        val value = ThemeSettingValue(0)
        val first = value.begin(1)
        val second = value.begin(2)
        value.complete(second, true)
        value.complete(first, true)
        assertEquals(2, value.value)
    }

    @Test fun earlierPendingChoiceRemainsAfterNewerFailure() {
        val value = ThemeSettingValue(0)
        val first = value.begin(1)
        val second = value.begin(2)
        value.complete(second, false)
        assertEquals(1, value.value)
        value.complete(first, true)
        assertEquals(1, value.value)
    }

    @Test fun readingOlderSourceDoesNotReplacePendingChoice() {
        val value = ThemeSettingValue(false)
        val request = value.begin(true)
        value.observe(false)
        assertEquals(true, value.value)
        value.complete(request, true)
        assertEquals(true, value.value)
    }

    @Test fun confirmedExternalChangesRefreshAnIdleControl() {
        val value = ThemeSettingValue(0)
        val request = value.begin(1)
        value.complete(request, true)
        value.observe(2)
        assertEquals(2, value.value)
    }

    @Test fun unknownCompletionKeepsItsTargetWithoutReplaying() {
        val value = ThemeSettingValue(false)
        value.begin(true)
        repeat(3) { value.observe(false) }
        assertEquals(true, value.value)
    }
}
