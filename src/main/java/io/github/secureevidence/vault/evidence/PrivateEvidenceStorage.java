package io.github.secureevidence.vault.evidence;

import jakarta.annotation.PreDestroy;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** A locked, pre-provisioned private directory. Only ciphertext is ever written. */
@Component
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
public class PrivateEvidenceStorage implements AutoCloseable {
    private final Path root;
    private final FileChannel lockChannel;
    private final FileLock lock;

    public PrivateEvidenceStorage(@Value("${vault.evidence.storage:}") String directory)
            throws IOException {
        if (directory.isBlank()) throw new IOException("Private evidence storage is required");
        root = Path.of(directory).toAbsolutePath().normalize();
        for (Path part = root; part != null; part = part.getParent())
            if (Files.isSymbolicLink(part))
                throw new IOException("Symlinked storage is prohibited");
        if (!Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS))
            throw new IOException("Provision a private storage directory first");
        checkPermissions(root);
        lockChannel =
                FileChannel.open(
                        root.resolve(".writer.lock"),
                        StandardOpenOption.CREATE,
                        StandardOpenOption.WRITE,
                        LinkOption.NOFOLLOW_LINKS);
        FileLock acquired;
        try {
            acquired = lockChannel.tryLock();
        } catch (IOException | RuntimeException exception) {
            lockChannel.close();
            throw new IOException("Evidence storage already in use");
        }
        if (acquired == null) {
            lockChannel.close();
            throw new IOException("Evidence storage already in use");
        }
        lock = acquired;
    }

    private static void checkPermissions(Path root) throws IOException {
        var posix =
                Files.getFileAttributeView(
                        root, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (posix != null) {
            for (var permission : posix.readAttributes().permissions())
                if (permission.name().startsWith("GROUP_")
                        || permission.name().startsWith("OTHERS_"))
                    throw new IOException("Evidence directory must be owner-only");
        } else {
            var acl =
                    Files.getFileAttributeView(
                            root, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            if (acl == null) throw new IOException("Storage permissions cannot be verified");
            var user =
                    root.getFileSystem()
                            .getUserPrincipalLookupService()
                            .lookupPrincipalByName(System.getProperty("user.name"));
            for (var entry : acl.getAcl()) {
                String name = entry.principal().getName();
                if (entry.type() == AclEntryType.ALLOW
                        && !entry.principal().equals(user)
                        && !name.equalsIgnoreCase("NT AUTHORITY\\SYSTEM")
                        && !name.equalsIgnoreCase("BUILTIN\\Administrators"))
                    throw new IOException(
                            "Evidence directory ACL must allow only runtime user, SYSTEM and Administrators");
            }
        }
    }

    public void write(UUID storageId, byte[] ciphertext) throws IOException {
        write(storageId, ciphertext, () -> {});
    }

    public void write(UUID storageId, byte[] ciphertext, Runnable afterExclusiveCreation)
            throws IOException {
        Path path = path(storageId);
        var attributes =
                Files.getFileAttributeView(root, PosixFileAttributeView.class) != null
                        ? new FileAttribute<?>[] {
                            PosixFilePermissions.asFileAttribute(
                                    PosixFilePermissions.fromString("rw-------"))
                        }
                        : new FileAttribute<?>[0];
        try (var channel =
                FileChannel.open(
                        path,
                        Set.of(
                                StandardOpenOption.CREATE_NEW,
                                StandardOpenOption.WRITE,
                                LinkOption.NOFOLLOW_LINKS),
                        attributes)) {
            afterExclusiveCreation.run();
            var buffer = ByteBuffer.wrap(ciphertext);
            while (buffer.hasRemaining()) channel.write(buffer);
            channel.force(true);
        }
        // Directory fsync is supported on POSIX. Windows uses file force; see durability limits.
        if (Files.getFileAttributeView(root, PosixFileAttributeView.class) != null)
            try (var directory = FileChannel.open(root, StandardOpenOption.READ)) {
                directory.force(true);
            }
    }

    public byte[] read(UUID storageId, int maximum) throws IOException {
        try (var channel =
                FileChannel.open(
                        path(storageId), StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            return readBounded(channel, maximum);
        }
    }

    // Package visibility permits deterministic channel-failure tests without weakening path opens.
    static byte[] readBounded(FileChannel channel, int maximum) throws IOException {
        long size = channel.size();
        if (size < 0 || maximum < 0 || size > maximum)
            throw new IOException("Invalid evidence object length");
        var buffer = ByteBuffer.allocate((int) size);
        while (buffer.hasRemaining())
            if (channel.read(buffer) < 0) throw new IOException("Truncated evidence object");
        // Detect growth using constant memory, never a second size-dependent allocation.
        if (channel.read(ByteBuffer.allocate(1)) != -1)
            throw new IOException("Evidence object grew during read");
        return buffer.array();
    }

    public void deleteFailed(UUID storageId) throws IOException {
        Files.deleteIfExists(path(storageId));
    }

    private Path path(UUID id) {
        return root.resolve(id.toString() + ".ev1");
    }

    @Override
    @PreDestroy
    public void close() throws IOException {
        lock.release();
        lockChannel.close();
    }
}
