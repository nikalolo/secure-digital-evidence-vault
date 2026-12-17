package io.github.secureevidence.vault.evidence;

import static org.assertj.core.api.Assertions.*;

import io.github.secureevidence.vault.PrivateTestDirectory;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class PrivateEvidenceStorageTests {
    @Test
    void exclusiveCreationAndWriterLockPreventReplacement() throws Exception {
        Path root = PrivateTestDirectory.create();
        try (var storage = new PrivateEvidenceStorage(root.toString())) {
            UUID id = UUID.randomUUID();
            storage.write(id, new byte[] {5, 6});
            assertThatThrownBy(() -> storage.write(id, new byte[] {7}))
                    .isInstanceOf(FileAlreadyExistsException.class);
            assertThat(storage.read(id, 10)).containsExactly(5, 6);
            assertThatThrownBy(() -> storage.read(id, 1)).isInstanceOf(java.io.IOException.class);
            assertThatThrownBy(() -> new PrivateEvidenceStorage(root.toString()))
                    .isInstanceOf(java.io.IOException.class);
        }
        try (var reopened = new PrivateEvidenceStorage(root.toString())) {
            assertThat(reopened).isNotNull();
        }
    }

    @Test
    void missingStorageFailsClosed() {
        assertThatThrownBy(() -> new PrivateEvidenceStorage(""))
                .isInstanceOf(java.io.IOException.class);
        assertThatThrownBy(() ->
                        new PrivateEvidenceStorage(
                                PrivateTestDirectory.create().resolve("missing").toString()))
                .isInstanceOf(java.io.IOException.class);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void changingFileAfterSizeSnapshotIsRejectedWithBoundedAllocation(boolean grow)
            throws Exception {
        Path file = PrivateTestDirectory.create().resolve("changing.ev1");
        Files.write(file, new byte[] {1, 2, 3, 4});
        try (var actual = FileChannel.open(file, StandardOpenOption.READ);
                var writer = FileChannel.open(file, StandardOpenOption.WRITE)) {
            var channel = org.mockito.Mockito.mock(FileChannel.class);
            org.mockito.Mockito.when(channel.size()).thenReturn(4L);
            var firstRead = new java.util.concurrent.atomic.AtomicBoolean(true);
            org.mockito.Mockito.when(
                            channel.read(org.mockito.ArgumentMatchers.any(ByteBuffer.class)))
                    .thenAnswer(invocation -> {
                        ByteBuffer buffer = invocation.getArgument(0);
                        assertThat(buffer.capacity()).isLessThanOrEqualTo(4);
                        if (firstRead.compareAndSet(true, false)) {
                            if (grow) {
                                writer.position(1_048_575);
                                writer.write(ByteBuffer.wrap(new byte[] {1}));
                            } else writer.truncate(2);
                        }
                        return actual.read(buffer);
                    });
            assertThatThrownBy(() -> PrivateEvidenceStorage.readBounded(channel, 4))
                    .isInstanceOf(java.io.IOException.class)
                    .hasMessage(
                            grow
                                    ? "Evidence object grew during read"
                                    : "Truncated evidence object");
            org.mockito.Mockito.verify(channel, org.mockito.Mockito.times(1)).size();
        }
    }

    @Test
    void oversizedSnapshotIsRejectedBeforeAnyRead() throws Exception {
        var channel = org.mockito.Mockito.mock(FileChannel.class);
        org.mockito.Mockito.when(channel.size()).thenReturn(Long.MAX_VALUE);
        assertThatThrownBy(() -> PrivateEvidenceStorage.readBounded(channel, 4))
                .isInstanceOf(java.io.IOException.class);
        org.mockito.Mockito.verify(channel, org.mockito.Mockito.never())
                .read(org.mockito.ArgumentMatchers.any(ByteBuffer.class));
    }

    @Test
    void regularFileCannotBeUsedAsStorageDirectory() throws Exception {
        Path file = PrivateTestDirectory.create().resolve("not-a-directory");
        Files.write(file, new byte[] {1});
        assertThatThrownBy(() -> new PrivateEvidenceStorage(file.toString()))
                .isInstanceOf(java.io.IOException.class);
    }

    @Test
    void symbolicLinkPathsAndObjectsAreRejected() throws Exception {
        Path parent = PrivateTestDirectory.create(), root = PrivateTestDirectory.create();
        if (System.getProperty("os.name").startsWith("Windows")) {
            verifyLinkMetadataAndNoFollowOpens(root);
            return;
        }
        Path link = parent.resolve("linked-root");
        Files.createSymbolicLink(link, root);
        assertThatThrownBy(() -> new PrivateEvidenceStorage(link.toString()))
                .isInstanceOf(java.io.IOException.class);
        Path nested = Files.createDirectory(root.resolve("nested"));
        assertThatThrownBy(() ->
                        new PrivateEvidenceStorage(link.resolve(nested.getFileName()).toString()))
                .isInstanceOf(java.io.IOException.class);
        try (var storage = new PrivateEvidenceStorage(root.toString())) {
            Path target = parent.resolve("preserve.ev1");
            Files.write(target, new byte[] {9, 8});
            UUID id = UUID.randomUUID();
            Files.createSymbolicLink(root.resolve(id + ".ev1"), target);
            assertThatThrownBy(() -> storage.read(id, 4)).isInstanceOf(java.io.IOException.class);
            assertThatThrownBy(() -> storage.write(id, new byte[] {7}))
                    .isInstanceOf(java.io.IOException.class);
            assertThat(Files.readAllBytes(target)).containsExactly(9, 8);
        }
    }

    private void verifyLinkMetadataAndNoFollowOpens(Path root) throws Exception {
        // Windows host lacks SeCreateSymbolicLinkPrivilege. Exercise the rejection
        // boundary deterministically; POSIX runs the native symlink fixture above.
        try (var files =
                org.mockito.Mockito.mockStatic(
                        Files.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            files.when(() -> Files.isSymbolicLink(root)).thenReturn(true);
            assertThatThrownBy(() -> new PrivateEvidenceStorage(root.toString()))
                    .isInstanceOf(java.io.IOException.class)
                    .hasMessage("Symlinked storage is prohibited");
        }
        try (var files =
                org.mockito.Mockito.mockStatic(
                        Files.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            files.when(() -> Files.isSymbolicLink(root.getParent())).thenReturn(true);
            assertThatThrownBy(() -> new PrivateEvidenceStorage(root.toString()))
                    .isInstanceOf(java.io.IOException.class)
                    .hasMessage("Symlinked storage is prohibited");
        }
        UUID id = UUID.randomUUID();
        Path object = root.resolve(id + ".ev1");
        try (var storage = new PrivateEvidenceStorage(root.toString())) {
            storage.write(id, new byte[] {9, 8});
            try (var channels =
                    org.mockito.Mockito.mockStatic(
                            FileChannel.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
                channels.when(() ->
                                FileChannel.open(
                                        object, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS))
                        .thenThrow(
                                new FileSystemException(
                                        object.toString(), null, "Symbolic link rejected"));
                channels.clearInvocations();
                assertThatThrownBy(() -> storage.read(id, 4))
                        .isInstanceOf(java.io.IOException.class);
                channels.verify(() ->
                        FileChannel.open(
                                object, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS));
            }
            assertThatThrownBy(() -> storage.write(id, new byte[] {7}))
                    .isInstanceOf(FileAlreadyExistsException.class);
            assertThat(Files.readAllBytes(object)).containsExactly(9, 8);
        }
    }
}
