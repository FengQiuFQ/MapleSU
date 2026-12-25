package dev.maplesu.manager.runtime.authorization;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;

/**
 * Read-only proof that a surviving numeric authority directory can be adopted as the
 * selected store without copying, merging or repairing a single decision byte.
 *
 * <p>Only the documents a reader/decision path actually consumes are validated:
 *
 *  <ul>
 *   <li>{@code authorizations.bin}: must exist, be a regular file guarded by
 *       [RootAuthorityLocator.Guard], and parse (the format is self-checksummed, so a
 *       truncated or corrupt file is rejected here);</li>
 *  <li>{@code import-complete}: the immutable owner marker must exist and name the same
 *       historical manager full UID as the directory; a store whose one-time import never
 *       finalized is not a complete authority;</li>
 *   <li>{@code superuser-journal.json}: when present it must parse under the strict
 *       reader. It is never treated as empty history: it may carry a revocation newer
 *       than the binary store, so a malformed journal rejects the candidate instead of
 *       being ignored;</li>
 *   <li>{@code superuser-journal.prev}: only the guarded regular file is checked. It is
 *       a best-effort, non-atomic rollback copy and is never consulted for a decision, so
 *       a truncated copy must not disqualify an otherwise readable store.</li>
 *  </ul>
 *
 * <p>Unknown sibling entries are intentionally ignored here; the adopting initializer
 * performs the strict whole-directory check (every file private, no foreign types)
 * before the locator is published. An absent {@code authorizations.bin} or marker makes
 * the directory non-adoptable, so recovery can never publish an empty authority over
 * surviving legacy data.
 */
final class RootAuthorityCandidate {
    /** The longest marker is 31 version bytes plus a 10 digit UID plus newline. */
    private static final int MAX_MARKER_BYTES = 64;

    static boolean valid(Path directory, int uid, RootAuthorityLocator.Guard guard) throws IOException {
        try {
            Path store = directory.resolve("authorizations.bin");
            if (!regular(store)) return false;
            guard.file(store);
            // Throws AUTH_STORE_* for truncated, corrupt, oversized or unparseable bytes.
            new FileAuthorizationStore(store).load();
            Path marker = directory.resolve("import-complete");
            if (!regular(marker)) return false;
            guard.file(marker);
            if (!java.util.Arrays.equals(read(marker, guard), RootAuthorizationMigration.marker(uid)))
                return false;
            Path journal = directory.resolve(SuperuserJournalStore.FILE);
            if (regular(journal)) {
                guard.file(journal);
                if (SuperuserJournalStore.read(journal.toFile()) == null) return false;
            }
            Path previous = directory.resolve(SuperuserJournalStore.PREV);
            if (regular(previous)) guard.file(previous);
            return true;
        } catch (IOException rejected) {
            // The directory is a candidate, not a selected authority: any guarded-read or
            // format failure only removes it from selection.
            return false;
        }
    }

    private static boolean regular(Path path) throws IOException {
        try {
            return Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS)
                    .isRegularFile();
        } catch (NoSuchFileException absent) {
            return false;
        }
    }

    private static byte[] read(Path file, RootAuthorityLocator.Guard guard) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (InputStream input = guard.read(file)) {
            byte[] buffer = new byte[256];
            for (int count; (count = input.read(buffer)) != -1; ) {
                if (bytes.size() + count > MAX_MARKER_BYTES) throw new IOException("AUTH_IMPORT_MARKER_INVALID");
                bytes.write(buffer, 0, count);
            }
        }
        return bytes.toByteArray();
    }

    private RootAuthorityCandidate() {}
}
