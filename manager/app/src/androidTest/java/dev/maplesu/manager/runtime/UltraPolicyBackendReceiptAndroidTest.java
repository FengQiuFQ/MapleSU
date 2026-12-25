package dev.maplesu.manager.runtime;

import android.content.Context;
import android.os.Bundle;
import android.os.Process;
import android.system.Os;
import android.system.OsConstants;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import dev.maplesu.manager.runtime.ultra.bridge.NativeBridge;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import org.json.JSONObject;
import org.junit.Test;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;

/** Explicit single publisher call. An attempted call is never automatically replayed. */
@RunWith(AndroidJUnit4.class)
public final class UltraPolicyBackendReceiptAndroidTest {
    private static void writeSynced(File file, JSONObject document) throws Exception {
        try (FileOutputStream output = new FileOutputStream(file, false)) {
            output.write(document.toString(2).getBytes(StandardCharsets.UTF_8));
            output.getFD().sync();
        }
    }

    private static String sha256(byte[] bytes) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
        char[] digits = "0123456789abcdef".toCharArray();
        char[] result = new char[hash.length * 2];
        for (int index = 0; index < hash.length; index++) {
            result[index * 2] = digits[(hash[index] & 255) >>> 4];
            result[index * 2 + 1] = digits[hash[index] & 15];
        }
        return new String(result);
    }

    @Test public void publishCurrentBackendOncePreservesRawReceipt() throws Exception {
        Bundle arguments = InstrumentationRegistry.getArguments();
        assertEquals("Explicit publisher opt-in required", "true",
            arguments.getString("allowPolicyBackendPublishOnce"));
        String expectedBoot = arguments.getString("expectedBoot");
        assertNotNull("expectedBoot is required", expectedBoot);
        String boot = new String(Files.readAllBytes(
            new File("/proc/sys/kernel/random/boot_id").toPath()), StandardCharsets.UTF_8).trim();
        assertEquals("Boot changed before publisher admission", expectedBoot, boot);

        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        Class<?> config = Class.forName("com.maplesu.core.BuildConfig", true, context.getClassLoader());
        String expected = (String) config.getField("ULTRA_POLICY_BACKEND_SHA256").get(null);
        long expectedSize = config.getField("ULTRA_POLICY_BACKEND_BYTES").getLong(null);
        assertTrue("Backend digest is required", expected.matches("[0-9a-f]{64}"));
        assertTrue("Backend size is outside publisher bounds", expectedSize >= 64 && expectedSize <= 32L * 1024 * 1024);
        File source = new File(context.getApplicationInfo().nativeLibraryDir, "libmaplesu_policy_boot.so");
        assertEquals("Installed backend size differs", expectedSize, source.length());
        byte[] bytes = Files.readAllBytes(source.toPath());
        assertEquals("Installed backend digest differs", expected, sha256(bytes));
        assertEquals("Installed backend bytes differ", expectedSize, bytes.length);

        File directory = new File(context.getFilesDir(), "policy-backend-publication-evidence");
        assertTrue("Evidence directory is unavailable", directory.isDirectory() || directory.mkdirs());
        String prefix = boot + "-" + expected;
        File attempted = new File(directory, prefix + ".attempted.json");
        File receiptFile = new File(directory, prefix + ".receipt.json");
        assertTrue("Publisher already attempted; inspect existing evidence before any explicit next action",
            attempted.createNewFile());
        JSONObject document = new JSONObject().put("schema", "maplesu-policy-backend-publication-once/1")
            .put("stage", "attempted").put("boot", boot).put("callerUid", Process.myUid())
            .put("sourceApk", context.getApplicationInfo().sourceDir).put("source", source.getAbsolutePath())
            .put("expectedSha256", expected).put("expectedBytes", expectedSize)
            .put("startedWallTimeMillis", System.currentTimeMillis())
            .put("qualification", "single_raw_native_publisher_receipt_only");
        writeSynced(attempted, document);
        FileDescriptor directoryFd = Os.open(directory.getAbsolutePath(), OsConstants.O_RDONLY, 0);
        try { Os.fsync(directoryFd); } finally { Os.close(directoryFd); }

        long started = System.nanoTime();
        try {
            String raw = NativeBridge.publishPolicyBackend(expected, bytes);
            document.put("stage", "returned").put("receiptRaw", raw == null ? JSONObject.NULL : raw);
            if (raw != null) {
                try { document.put("receipt", new JSONObject(raw)); }
                catch (Exception malformed) { document.put("receiptParseFailure", malformed.toString()); }
            }
        } catch (Throwable failure) {
            document.put("stage", "exception").put("exception", failure.toString());
            throw failure;
        } finally {
            document.put("elapsedNanos", System.nanoTime() - started);
            writeSynced(receiptFile, document);
        }
        assertFalse("Publisher returned no receipt; inspect evidence", document.isNull("receiptRaw"));
        assertTrue("Publisher returned malformed JSON; inspect evidence", document.has("receipt"));
        assertEquals("publish_policy_backend", document.getJSONObject("receipt").getString("operation"));
    }
}
