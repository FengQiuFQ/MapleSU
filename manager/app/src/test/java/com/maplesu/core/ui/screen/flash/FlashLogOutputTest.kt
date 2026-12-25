package com.maplesu.core.ui.screen.flash

import java.io.File
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import org.junit.Assert.*
import org.junit.Test

class FlashLogOutputTest {
    private class Capture(initial: String = "") {
        val log = StringBuilder(initial)
        val snapshots = mutableListOf<String>()
        val output = FlashLogOutput(initial, log) { snapshots.add(it) }
        val text: String get() = snapshots.last()
    }

    @Test fun moduleAbortAndRollbackAreVisibleBeforeTheExitSummary() {
        val capture = Capture()
        val abort = "! HMA requires Zygisk framework"
        val rollback = "! Module installation rolled back"
        capture.output.stdout("Warning: unrecognized version")
        capture.output.stderr(abort)
        assertTrue(capture.text.contains(abort))
        capture.output.stderr(rollback)
        capture.output.receipt("$abort\n$rollback\n")
        capture.output.stdout("Module operation failed (code=1)")

        val expected = "Warning: unrecognized version\n$abort\n$rollback\nModule operation failed (code=1)\n"
        assertEquals(expected, capture.text)
        assertEquals(expected, capture.log.toString())
    }

    @Test fun terminalReceiptOnlyNormalizesLineEndingsNotErrorWhitespace() {
        val capture = Capture()
        val error = " \t! HMA requires Zygisk\t "
        capture.output.stderr(error)
        capture.output.receipt(error)
        capture.output.receipt("$error\r\n")

        assertEquals("$error\n", capture.text)
        assertEquals("$error\n", capture.log.toString())
    }

    @Test fun interleavedStdoutDoesNotMakeTheTerminalStderrRepeat() {
        val capture = Capture()
        capture.output.stderr("! Original abort")
        capture.output.stdout("Cleaning staging directory")
        capture.output.stderr("! Rollback complete")
        capture.output.stdout("Installer exited")
        val streamed = capture.log.toString()
        capture.output.receipt("! Original abort\n! Rollback complete")

        assertEquals(streamed, capture.text)
        assertEquals(streamed, capture.log.toString())
    }

    @Test fun concurrentPumpsKeepEveryLineAndPublishTheSameOrderedLog() {
        val capture = Capture()
        val start = CountDownLatch(1)
        val stdout = thread(start = true) {
            start.await()
            repeat(200) { capture.output.stdout("stdout-$it") }
        }
        val stderr = thread(start = true) {
            start.await()
            repeat(200) { capture.output.stderr("stderr-$it") }
        }
        start.countDown()
        stdout.join(10_000)
        stderr.join(10_000)
        assertFalse("stdout pump did not finish", stdout.isAlive)
        assertFalse("stderr pump did not finish", stderr.isAlive)

        val lines = capture.log.toString().trimEnd('\n').lines()
        val expected = (0 until 200).flatMap { listOf("stdout-$it", "stderr-$it") }.toSet()
        assertEquals(400, lines.size)
        assertEquals(expected, lines.toSet())
        assertEquals(400, capture.snapshots.size)
        assertEquals(capture.log.toString(), capture.text)
    }

    @Test fun repeatedRealStderrEventsAreNotGloballyDeduplicated() {
        val capture = Capture()
        repeat(2) { capture.output.stderr("! Retry failed") }
        capture.output.receipt("! Retry failed\n! Retry failed\n")

        assertEquals("! Retry failed\n! Retry failed\n", capture.text)
        assertEquals(capture.text, capture.log.toString())
    }

    @Test fun anUnstreamedTerminalReceiptIsStillVisibleAndExported() {
        val capture = Capture("Previous output\n")
        capture.output.stderr("! Earlier warning")
        capture.output.receipt("! Terminal abort\t ")

        val expected = "Previous output\n! Earlier warning\n! Terminal abort\t \n"
        assertEquals(expected, capture.text)
        assertEquals(expected, capture.log.toString())
    }

    @Test fun queuedUiCallbacksKeepTheSnapshotFromTheirOwnEvent() {
        val queued = mutableListOf<() -> Unit>()
        val displayed = mutableListOf<String>()
        val output = FlashLogOutput("", StringBuilder()) { snapshot ->
            queued.add { displayed.add(snapshot) }
        }
        output.stdout("first")
        output.stderr("second")
        output.stdout("third")
        assertTrue(displayed.isEmpty())
        queued.forEach { it() }

        assertEquals(listOf("first\n", "first\nsecond\n", "first\nsecond\nthird\n"), displayed)
    }

    @Test fun ansiClearOnlyClearsTheVisibleTextNotTheExportedLog() {
        val capture = Capture("Previous output\n")
        capture.output.stdout("\u001b[H\u001b[JNew screen")
        capture.output.stderr("! Original abort")
        capture.output.receipt("! Original abort")

        assertEquals("New screen\n! Original abort\n", capture.text)
        assertEquals("Previous output\n\u001b[H\u001b[JNew screen\n! Original abort\n", capture.log.toString())
    }

    @Test fun blankTerminalReceiptDoesNotChangeEitherLog() {
        val capture = Capture()
        capture.output.stdout("Existing output")
        capture.output.receipt("")
        capture.output.receipt("\r\n")

        assertEquals("Existing output\n", capture.text)
        assertEquals(capture.text, capture.log.toString())
    }

    @Test fun laterModuleReceiptDoesNotRepeatItsErrorsAfterAnEarlierModuleWarning() {
        val capture = Capture()
        capture.output.stderr("! A warning")
        capture.output.stdout("A installed")
        capture.output.stderr("! B abort")
        capture.output.stderr("! B rollback")
        capture.output.stdout("B staging cleaned")
        val streamed = capture.log.toString()
        capture.output.receipt("! B abort\n! B rollback\n", alreadyStreamed = true)

        assertEquals(streamed, capture.text)
        assertEquals(streamed, capture.log.toString())
    }

    @Test fun realFlashAndScriptEntrypointsPreserveStderrAndTheFailureCode() {
        fun source(path: String) = listOf(File("src/main/$path"), File("manager/src/main/$path"))
            .first { it.isFile }.readText()
        val effect = source("java/com/maplesu/core/ui/screen/flash/FlashUtils.kt")
            .substringAfter("fun FlashEffect(")
        assertTrue(effect.contains("FlashLogOutput(text, logContent) { snapshot ->"))
        assertTrue(effect.contains("mainHandler.post { onTextUpdate(snapshot) }"))
        assertTrue(effect.contains("onStdout = output::stdout, onStderr = output::stderr"))
        assertFalse(effect.contains("onTextUpdate(currentText)"))
        assertTrue(effect.contains("output.receipt(err, alreadyStreamed = errorAlreadyStreamed)"))
        assertTrue(effect.contains("output.stdout(ksuApp.getString(R.string.module_operation_failed_detail, code, \"\"))"))
        assertTrue(effect.contains("\"code=\$code\\n\$err\""))
        assertTrue(effect.contains("synchronized(logContent) { logContent.toString() }"))

        val script = source("java/com/maplesu/core/ui/util/KsuCli.kt")
            .substringAfter("val scriptErrors = StringBuffer()")
            .substringBefore("} catch (exception: Exception)")
        assertTrue(script.contains(".install(file, report, onStdout, {"))
        assertTrue(script.contains("scriptErrors.append(it).append('\\n')"))
        assertTrue(script.contains("onStderr(it)"))
        assertTrue(script.contains("FlashResult(result.code, scriptErrors.toString(), result.needsReboot"))
        assertTrue(script.contains("errorAlreadyStreamed = true, moduleOutcome ="))
        assertTrue(script.contains("if (result.commitUnknown)"))
        assertTrue(script.contains("UltraOutcome.NEEDS_RECONCILIATION"))
    }
}
