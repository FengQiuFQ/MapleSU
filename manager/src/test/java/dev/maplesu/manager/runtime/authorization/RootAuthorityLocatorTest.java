package dev.maplesu.manager.runtime.authorization;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class RootAuthorityLocatorTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private static final int MANAGER_UID = 10_498;
    private static final int OLD_UID = 10_481;
    private static final int OTHER_UID = 10_490;
    // Host tests exercise selection and real files/locks/rename, not root ownership or SELinux.
    private static final RootAuthorityLocator.Guard GUARD = new RootAuthorityLocator.Guard() {
        public void directory(Path path) throws IOException {
            if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) throw new IOException("TEST_DIRECTORY");
        }
        public void file(Path path) throws IOException {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) throw new IOException("TEST_FILE");
        }
        public InputStream read(Path path) throws IOException {
            return Files.newInputStream(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
        }
        public void sync(Path directory) {}
    };
    private static final RootAuthorityLocator.Initializer INITIALIZE = (directory, uid) -> {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(directory);
    };

    private Path root() throws IOException { return temporary.newFolder().toPath(); }
    private static Path source(Path root, int uid) throws IOException {
        return Files.createDirectory(root.resolve(Integer.toString(uid)));
    }
    private static Path resolve(Path root, int uid) throws IOException {
        return RootAuthorityLocator.resolve(root, uid, GUARD, INITIALIZE);
    }
    private Path identity(Path path) throws IOException {
        return Files.createLink(temporary.newFolder().toPath().resolve("reference"), path);
    }

    /** Mirrors the device state: every document an authority is read from is complete. */
    private static Path completeStore(Path root, int uid, long activity) throws Exception {
        return completeStore(root, uid, true, activity, true);
    }
    private static Path completeStore(Path root, int uid, boolean enabled, long activity,
            boolean journal) throws Exception {
        Path directory = source(root, uid);
        // Version 2 with zero grants: the exact self-checksummed bytes the production
        // writer persists, built here without the Android-only durability calls so the
        // selection logic stays host-testable (FileAuthorizationStore.load validates it).
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        try (DataOutputStream output = new DataOutputStream(body)) {
            output.writeInt(0x4d535541);
            output.writeInt(2);
            output.writeBoolean(enabled);
            output.writeInt(0);
        }
        byte[] bytes = body.toByteArray();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        byte[] encoded = new byte[bytes.length + digest.length];
        System.arraycopy(bytes, 0, encoded, 0, bytes.length);
        System.arraycopy(digest, 0, encoded, bytes.length, digest.length);
        Files.write(directory.resolve("authorizations.bin"), encoded);
        Files.write(directory.resolve("import-complete"), RootAuthorizationMigration.marker(uid));
        if (journal) Files.write(directory.resolve(SuperuserJournalStore.FILE),
                FRESH_JOURNAL.getBytes(StandardCharsets.UTF_8));
        activity(directory, activity);
        return directory;
    }
    /** The strict reader's exact encoding of a fresh journal (explicitNulls=false). */
    private static final String FRESH_JOURNAL =
            "{\"schema\":1,\"rev\":0,\"uidRev\":{},\"tombs\":[],\"applied\":[],\"migrated\":{},"
                    + "\"unresolved\":[],\"profileRev\":{}}";
    private static Path corruptStore(Path root, int uid, long activity) throws IOException {
        Path directory = source(root, uid);
        Files.write(directory.resolve("authorizations.bin"), new byte[]{1, 2, 3, 4});
        Files.write(directory.resolve("import-complete"), RootAuthorizationMigration.marker(uid));
        activity(directory, activity);
        return directory;
    }
    private static void activity(Path directory, long millis) throws IOException {
        for (String name : new String[]{"authorizations.bin", "import-complete",
                SuperuserJournalStore.FILE, SuperuserJournalStore.PREV}) {
            Path file = directory.resolve(name);
            if (Files.exists(file, LinkOption.NOFOLLOW_LINKS))
                Files.setLastModifiedTime(file, FileTime.fromMillis(millis));
        }
        Files.setLastModifiedTime(directory, FileTime.fromMillis(millis));
    }
    private static byte[] locator(int uid) {
        return ("MapleSU authorization locator v1\n0\n" + uid + "\n").getBytes(StandardCharsets.US_ASCII);
    }
    private static long children(Path directory) throws IOException {
        try (java.util.stream.Stream<Path> children = Files.list(directory)) { return children.count(); }
    }
    private static Path locatorFile(Path root) { return root.resolve("user-0.authority"); }

    @Test public void currentManagerExistingAuthorityWinsOverOlderInstallationsWithoutChangingData() throws Exception {
        Path root = root(), old = source(root, OLD_UID), current = source(root, MANAGER_UID);
        Path bin = current.resolve("authorizations.bin"), journal = current.resolve("superuser.journal");
        byte[] binBytes = {1, 4, 9, 8}, journalBytes = {8, 9, 4, 1};
        Files.write(bin, binBytes); Files.write(journal, journalBytes);
        Path lock = Files.createFile(current.resolve("superuser.journal.lock"));
        Path binReference = identity(bin), journalReference = identity(journal), lockReference = identity(lock);
        assertEquals(current, resolve(root, MANAGER_UID));
        assertArrayEquals(binBytes, Files.readAllBytes(bin));
        assertArrayEquals(journalBytes, Files.readAllBytes(journal));
        assertTrue(Files.isSameFile(binReference, bin));
        assertTrue(Files.isSameFile(journalReference, journal));
        assertTrue(Files.isSameFile(lockReference, lock));
        assertTrue(Files.isDirectory(old));
    }

    @Test public void publishedLocatorRemainsSelectedWhenHistoricalDirectoryAppears() throws Exception {
        Path root = root(), selected = source(root, MANAGER_UID);
        assertEquals(selected, resolve(root, MANAGER_UID));
        Path locator = root.resolve("user-0.authority"), lock = root.resolve("user-0.authority.lock");
        byte[] bytes = Files.readAllBytes(locator);
        Path locatorReference = identity(locator), lockReference = identity(lock);
        source(root, OLD_UID);
        assertEquals(selected, resolve(root, MANAGER_UID));
        assertArrayEquals(bytes, Files.readAllBytes(locator));
        assertTrue(Files.isSameFile(locatorReference, locator));
        assertTrue(Files.isSameFile(lockReference, lock));
    }

    @Test public void publishedLocatorDoesNotSwitchToChangedManagerUid() throws Exception {
        Path root = root(), selected = source(root, OLD_UID);
        assertEquals(selected, resolve(root, OLD_UID));
        source(root, MANAGER_UID);
        assertEquals(selected, resolve(root, MANAGER_UID));
    }

    @Test public void uniqueHistoricalAuthorityIsRetained() throws Exception {
        Path root = root(), selected = source(root, OLD_UID);
        assertEquals(selected, resolve(root, MANAGER_UID));
    }

    @Test public void ambiguousHistoryWithoutCurrentAuthorityFailsWithoutCreatingEmptySource() throws Exception {
        Path root = root(); source(root, OLD_UID); source(root, OTHER_UID);
        IOException failure = assertThrows(IOException.class, () -> resolve(root, MANAGER_UID));
        assertEquals("AUTH_AUTHORITY_CONFLICT", failure.getMessage());
        assertFalse(Files.exists(root.resolve(Integer.toString(MANAGER_UID))));
        assertFalse(Files.exists(root.resolve("user-0.authority")));
    }

    @Test public void missingPublishedSourceDoesNotSwitchToAnotherExistingAuthority() throws Exception {
        Path root = root(), selected = source(root, OLD_UID);
        assertEquals(selected, resolve(root, OLD_UID));
        Files.delete(selected); source(root, MANAGER_UID);
        IOException failure = assertThrows(IOException.class, () -> resolve(root, MANAGER_UID));
        assertEquals("AUTH_AUTHORITY_SOURCE_MISSING", failure.getMessage());
    }

    @Test public void otherAndroidUserHistoryDoesNotInterfere() throws Exception {
        Path root = root(), selected = source(root, MANAGER_UID);
        source(root, 110_481); source(root, 110_498);
        assertEquals(selected, resolve(root, MANAGER_UID));
    }

    @Test public void missingLocatorWithoutInitializerStillFails() throws Exception {
        Path root = root(); source(root, MANAGER_UID);
        IOException failure = assertThrows(IOException.class,
                () -> RootAuthorityLocator.resolve(root, MANAGER_UID, GUARD, null));
        assertEquals("AUTH_AUTHORITY_LOCATOR_MISSING", failure.getMessage());
    }

    @Test public void freshInstallationCreatesCurrentManagerAuthority() throws Exception {
        Path root = root();
        assertEquals(root.resolve(Integer.toString(MANAGER_UID)), resolve(root, MANAGER_UID));
    }

    // --- uid-change legacy recovery -------------------------------------------------

    @Test public void multipleLegacyDirectoriesWithoutCurrentAuthorityRecoverNewestCompleteStore() throws Exception {
        Path root = root(), old = completeStore(root, OLD_UID, 1_000_000L);
        Path newer = completeStore(root, OTHER_UID, 2_000_000L);
        byte[] oldBin = Files.readAllBytes(old.resolve("authorizations.bin"));
        byte[] newerBin = Files.readAllBytes(newer.resolve("authorizations.bin"));
        assertEquals(newer, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OTHER_UID), Files.readAllBytes(locatorFile(root)));
        assertArrayEquals(oldBin, Files.readAllBytes(old.resolve("authorizations.bin")));
        assertArrayEquals(newerBin, Files.readAllBytes(newer.resolve("authorizations.bin")));
        assertEquals(3, children(old));
        assertEquals(3, children(newer));
    }

    @Test public void recoveredSelectionIsIdempotentAndKeepsThePublishedLocator() throws Exception {
        Path root = root();
        completeStore(root, OLD_UID, 1_000_000L);
        Path recovered = completeStore(root, OTHER_UID, 2_000_000L);
        assertEquals(recovered, resolve(root, MANAGER_UID));
        Path locator = locatorFile(root), lock = root.resolve("user-0.authority.lock");
        byte[] bytes = Files.readAllBytes(locator);
        Path locatorReference = identity(locator), lockReference = identity(lock);
        assertEquals(recovered, resolve(root, MANAGER_UID));
        assertArrayEquals(bytes, Files.readAllBytes(locator));
        assertTrue(Files.isSameFile(locatorReference, locator));
        assertTrue(Files.isSameFile(lockReference, lock));
    }

    @Test public void recoveryUsesNewestStoreDocumentActivityNotOnlyDirectoryTimestamp() throws Exception {
        Path root = root(), older = completeStore(root, OTHER_UID, 5_000_000L);
        Path newerFile = completeStore(root, OLD_UID, 5_000_000L);
        Files.setLastModifiedTime(newerFile.resolve("authorizations.bin"), FileTime.fromMillis(6_000_000L));
        assertEquals(newerFile, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
        assertTrue(Files.isDirectory(older));
    }

    @Test public void equalActivityTieBreaksOnManagerFullUidDeterministically() throws Exception {
        Path root = root();
        completeStore(root, OLD_UID, 7_000_000L);
        Path highest = completeStore(root, OTHER_UID, 7_000_000L);
        assertEquals(highest, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OTHER_UID), Files.readAllBytes(locatorFile(root)));
    }

    @Test public void currentManagerDirectoryKeepsPrecedenceOverCompleteLegacyStores() throws Exception {
        Path root = root(), legacy = completeStore(root, OLD_UID, 9_000_000L);
        Path current = source(root, MANAGER_UID);
        assertEquals(current, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(MANAGER_UID), Files.readAllBytes(locatorFile(root)));
        assertTrue(Files.isDirectory(legacy));
    }

    @Test public void publishedRecoveredLocatorWinsOverNewerLegacyStore() throws Exception {
        Path root = root();
        completeStore(root, OLD_UID, 1_000_000L);
        Path recovered = completeStore(root, OTHER_UID, 2_000_000L);
        assertEquals(recovered, resolve(root, MANAGER_UID));
        byte[] bytes = Files.readAllBytes(locatorFile(root));
        Path later = completeStore(root, 10_505, 8_000_000L);
        assertEquals(recovered, resolve(root, MANAGER_UID));
        assertArrayEquals(bytes, Files.readAllBytes(locatorFile(root)));
        assertEquals(3, children(later));
    }

    @Test public void corruptNewestCandidateIsRejectedAndOlderCompleteStoreRecovered() throws Exception {
        Path root = root(), recoverable = completeStore(root, OLD_UID, 1_000_000L);
        Path corrupt = corruptStore(root, OTHER_UID, 2_000_000L);
        byte[] corruptBytes = Files.readAllBytes(corrupt.resolve("authorizations.bin"));
        assertEquals(recoverable, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
        assertArrayEquals(corruptBytes, Files.readAllBytes(corrupt.resolve("authorizations.bin")));
    }

    @Test public void malformedJournalRejectsCandidateInsteadOfIgnoringItsRevocations() throws Exception {
        Path root = root(), recoverable = completeStore(root, OLD_UID, 1_000_000L);
        Path malformed = completeStore(root, OTHER_UID, 2_000_000L);
        Files.write(malformed.resolve(SuperuserJournalStore.FILE), "not-a-journal".getBytes(StandardCharsets.UTF_8));
        assertEquals(recoverable, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
        assertArrayEquals("not-a-journal".getBytes(StandardCharsets.UTF_8),
                Files.readAllBytes(malformed.resolve(SuperuserJournalStore.FILE)));
    }

    @Test public void importMarkerForAnotherManagerUidRejectsCandidate() throws Exception {
        Path root = root(), recoverable = completeStore(root, OLD_UID, 1_000_000L);
        Path mismatched = completeStore(root, OTHER_UID, 2_000_000L);
        Files.write(mismatched.resolve("import-complete"), RootAuthorizationMigration.marker(OTHER_UID + 1));
        assertEquals(recoverable, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
    }

    @Test public void nonRegularStoreDocumentRejectsCandidate() throws Exception {
        Path root = root(), recoverable = completeStore(root, OLD_UID, 1_000_000L);
        Path directoryShapedStore = source(root, OTHER_UID);
        Files.createDirectory(directoryShapedStore.resolve("authorizations.bin"));
        Files.write(directoryShapedStore.resolve("import-complete"), RootAuthorizationMigration.marker(OTHER_UID));
        activity(directoryShapedStore, 2_000_000L);
        assertEquals(recoverable, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
    }

    @Test public void numericLeftoverFileDoesNotBlockRecoveryOfACompleteStore() throws Exception {
        Path root = root(), recoverable = completeStore(root, OLD_UID, 1_000_000L);
        Path leftover = root.resolve(Integer.toString(OTHER_UID));
        Files.write(leftover, new byte[]{7, 7, 7});
        assertEquals(recoverable, resolve(root, MANAGER_UID));
        assertArrayEquals(locator(OLD_UID), Files.readAllBytes(locatorFile(root)));
        assertArrayEquals(new byte[]{7, 7, 7}, Files.readAllBytes(leftover));
    }

    @Test public void allLegacyCandidatesIncompleteKeepsExplicitConflictWithoutPublishing() throws Exception {
        Path root = root();
        corruptStore(root, OLD_UID, 1_000_000L);
        corruptStore(root, OTHER_UID, 2_000_000L);
        IOException failure = assertThrows(IOException.class, () -> resolve(root, MANAGER_UID));
        assertEquals("AUTH_AUTHORITY_CONFLICT", failure.getMessage());
        assertFalse(Files.exists(locatorFile(root)));
        assertFalse(Files.exists(root.resolve(Integer.toString(MANAGER_UID))));
        // Only the two untouched candidates and the retained layout lock exist.
        assertEquals(3, children(root));
    }

    @Test public void failedInitializationDoesNotPublishTheLocator() throws Exception {
        Path root = root();
        completeStore(root, OLD_UID, 1_000_000L);
        completeStore(root, OTHER_UID, 2_000_000L);
        RootAuthorityLocator.Initializer failing = (directory, uid) -> {
            throw new IOException("TEST_PREPARE_FAILED");
        };
        IOException failure = assertThrows(IOException.class,
                () -> RootAuthorityLocator.resolve(root, MANAGER_UID, GUARD, failing));
        assertEquals("TEST_PREPARE_FAILED", failure.getMessage());
        assertFalse(Files.exists(locatorFile(root)));
    }

    @Test public void recoveryDoesNotCopyMergeOrAlterAnyLegacyStore() throws Exception {
        Path root = root();
        Path old = completeStore(root, OLD_UID, true, 1_000_000L, true);
        Path newer = completeStore(root, OTHER_UID, false, 2_000_000L, true);
        Path oldBin = old.resolve("authorizations.bin"), oldMarker = old.resolve("import-complete");
        Path newerBin = newer.resolve("authorizations.bin"), newerMarker = newer.resolve("import-complete");
        byte[] oldBinBytes = Files.readAllBytes(oldBin), oldMarkerBytes = Files.readAllBytes(oldMarker);
        byte[] newerBinBytes = Files.readAllBytes(newerBin), newerMarkerBytes = Files.readAllBytes(newerMarker);
        Path oldBinReference = identity(oldBin), oldMarkerReference = identity(oldMarker);
        Path newerBinReference = identity(newerBin), newerMarkerReference = identity(newerMarker);
        assertEquals(newer, resolve(root, MANAGER_UID));
        assertArrayEquals(oldBinBytes, Files.readAllBytes(oldBin));
        assertArrayEquals(oldMarkerBytes, Files.readAllBytes(oldMarker));
        assertArrayEquals(newerBinBytes, Files.readAllBytes(newerBin));
        assertArrayEquals(newerMarkerBytes, Files.readAllBytes(newerMarker));
        assertTrue(Files.isSameFile(oldBinReference, oldBin));
        assertTrue(Files.isSameFile(oldMarkerReference, oldMarker));
        assertTrue(Files.isSameFile(newerBinReference, newerBin));
        assertTrue(Files.isSameFile(newerMarkerReference, newerMarker));
        assertEquals(3, children(old));
        assertEquals(3, children(newer));
        // No staging file, merged copy or extra authority directory appears in the root.
        assertEquals(4, children(root));
    }

    @Test public void recoveryKeepsGuardsAndPublishesOnlyAfterInitialization() throws Exception {
        Path root = root();
        List<String> events = new ArrayList<>();
        RootAuthorityLocator.Guard recording = new RootAuthorityLocator.Guard() {
            public void directory(Path path) throws IOException {
                events.add("dir " + path.getFileName());
                GUARD.directory(path);
            }
            public void file(Path path) throws IOException {
                events.add("file " + path.getFileName());
                GUARD.file(path);
            }
            public InputStream read(Path path) throws IOException { return GUARD.read(path); }
            public void sync(Path path) { events.add("sync " + path.getFileName()); }
        };
        RootAuthorityLocator.Initializer observing = (directory, uid) -> {
            events.add("prepare " + directory.getFileName() + " locator=" +
                    Files.exists(locatorFile(root), LinkOption.NOFOLLOW_LINKS));
            INITIALIZE.prepare(directory, uid);
        };
        completeStore(root, OLD_UID, 1_000_000L);
        Path newest = completeStore(root, OTHER_UID, 2_000_000L);
        assertEquals(newest, RootAuthorityLocator.resolve(root, MANAGER_UID, recording, observing));
        assertEquals(newest, RootAuthorityLocator.resolve(root, MANAGER_UID, recording, observing));
        assertEquals(List.of("prepare " + OTHER_UID + " locator=false",
                "prepare " + OTHER_UID + " locator=true"), events.stream()
                .filter(event -> event.startsWith("prepare ")).toList());
        assertTrue(events.contains("dir " + OTHER_UID));
        assertTrue(events.contains("dir " + OLD_UID));
        assertTrue(events.contains("file authorizations.bin"));
        assertTrue(events.contains("file import-complete"));
        assertTrue(events.contains("file user-0.authority.lock"));
        assertTrue(events.contains("file user-0.authority"));
        assertTrue(events.contains("sync " + root.getFileName()));
        // Every candidate was opened through the guard, not read around it.
        assertEquals(2, events.stream().filter("file authorizations.bin"::equals).count());
    }

    @Test public void authorityDirectorySelectsRecoverableStoreWithoutInitializingIt() throws Exception {
        Path root = root(), old = completeStore(root, OLD_UID, 1_000_000L);
        Path newer = completeStore(root, OTHER_UID, 2_000_000L);
        assertEquals(newer, RootAuthorityLocator.resolve(root, MANAGER_UID, GUARD, null));
        assertArrayEquals(locator(OTHER_UID), Files.readAllBytes(locatorFile(root)));
        assertEquals(3, children(old));
        assertEquals(3, children(newer));
    }
}
