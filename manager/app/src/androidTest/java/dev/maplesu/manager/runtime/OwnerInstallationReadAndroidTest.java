package dev.maplesu.manager.runtime;

import android.os.Process;
import androidx.test.platform.app.InstrumentationRegistry;
import dev.maplesu.manager.runtime.ultra.bridge.NativeBridge;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.json.JSONObject;
import org.junit.Test;
import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

/** Opt-in memory snapshot only; no Root, helper execution or installation mutation. */
public final class OwnerInstallationReadAndroidTest {
    private static native String readOwnerInstallationState();

    @Test public void currentOrdinaryOwnerReadsInstallationStateOnce() throws Throwable {
        assumeTrue("true".equals(InstrumentationRegistry.getArguments().getString("verifyOwnerInstallationRead")));
        long started = System.nanoTime();
        long deadline = started + TimeUnit.SECONDS.toNanos(10);
        File directory = new File(InstrumentationRegistry.getInstrumentation().getTargetContext().getFilesDir(),
            "current-delivery-evidence");
        assertTrue("Private evidence directory", directory.isDirectory() || directory.mkdirs());
        File report = new File(directory, "owner-installation-" + System.currentTimeMillis() + ".json");
        String boot = bootId();
        JSONObject document = new JSONObject().put("schema", "maplesu-owner-installation-read/1")
            .put("qualification", "ordinary_owner_memory_snapshot_only")
            .put("callerUid", Process.myUid()).put("boot", boot == null ? JSONObject.NULL : boot)
            .put("deadlineNanos", Long.toString(deadline)).put("stage", "started");
        writePrivate(report, document);
        JSONObject receipt = null;
        Throwable failure = null;
        try {
            String raw = NativeBridge.invokeWithDeadline("read_owner_installation_state", deadline,
                OwnerInstallationReadAndroidTest::readOwnerInstallationState);
            document.put("rawReceipt", raw == null ? JSONObject.NULL : raw);
            receipt = new JSONObject(raw);
            document.put("stage", "read_returned");
        } catch (Throwable error) {
            failure = error;
            document.put("stage", "exception").put("exception", error.toString());
        } finally {
            document.put("bootAfter", bootId()).put("elapsedNanos", Long.toString(System.nanoTime() - started));
            try { writePrivate(report, document); }
            catch (Throwable error) {
                if (failure == null) failure = error;
                else failure.addSuppressed(error);
            }
        }
        if (failure != null) throw failure;
        String message = "Owner installation READ; private receipt=" + report.getName();
        assertNotNull(message, receipt);
        assertTrue(message, Process.myUid() != 0);
        assertNotNull(message, boot);
        assertEquals(message, boot, document.getString("bootAfter"));
        assertEquals(message, "read_owner_installation_state", receipt.getString("operation"));
        assertTrue(message, receipt.getBoolean("ok"));
        JSONObject result = receipt.getJSONObject("data").getJSONObject("ownerInstallationResult");
        assertTrue(message, result.getBoolean("diagnosticAvailable"));
        JSONObject read = result.getJSONObject("read");
        assertTrue(message, read.getBoolean("attempted"));
        assertTrue(message, read.getBoolean("returned"));
        assertEquals(message, "0", read.getString("code"));
        JSONObject management = read.getJSONObject("management");
        assertTrue(message, management.getBoolean("completed"));
        assertEquals(message, 28, management.getInt("command"));
        assertEquals(message, 0, management.getInt("status"));
        assertEquals(message, 0, management.getInt("effects"));
        assertEquals(message, "232", management.getString("result"));
        assertEquals(message, 232, result.getJSONObject("installation").getInt("bytes"));
        JSONObject close = result.getJSONObject("close");
        assertEquals(message, !result.getBoolean("borrowedSession"), close.getBoolean("attempted"));
        if (close.getBoolean("attempted")) {
            assertTrue(message, close.getBoolean("returned"));
            assertEquals(message, "0", close.getString("code"));
        }
        assertTrue(message, Long.parseLong(document.getString("elapsedNanos")) <= TimeUnit.SECONDS.toNanos(10));
    }

    private static String bootId() {
        try (BufferedReader input = new BufferedReader(new FileReader("/proc/sys/kernel/random/boot_id"))) {
            String value = input.readLine();
            return value == null ? null : value.trim();
        }
        catch (Exception error) { return null; }
    }

    private static void writePrivate(File report, JSONObject document) throws Exception {
        try (FileOutputStream stream = new FileOutputStream(report)) {
            stream.write(document.toString(2).getBytes(StandardCharsets.UTF_8));
        }
    }
}
