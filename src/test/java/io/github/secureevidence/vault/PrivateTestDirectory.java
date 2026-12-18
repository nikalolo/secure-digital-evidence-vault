package io.github.secureevidence.vault;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.EnumSet;
import java.util.List;

/** Restrict generated test storage using the same OS mechanisms required in deployment. */
public final class PrivateTestDirectory {
    private PrivateTestDirectory() {}

    public static Path create() {
        try {
            Files.createDirectories(Path.of("target"));
            Path directory =
                    Files.createTempDirectory(Path.of("target"), "evidence-test-").toAbsolutePath();
            var posix = Files.getFileAttributeView(directory, PosixFileAttributeView.class);
            if (posix != null)
                Files.setPosixFilePermissions(
                        directory, PosixFilePermissions.fromString("rwx------"));
            else {
                var acl = Files.getFileAttributeView(directory, AclFileAttributeView.class);
                var user =
                        directory
                                .getFileSystem()
                                .getUserPrincipalLookupService()
                                .lookupPrincipalByName(System.getProperty("user.name"));
                acl.setAcl(
                        List.of(
                                AclEntry.newBuilder()
                                        .setType(AclEntryType.ALLOW)
                                        .setPrincipal(user)
                                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                                        .setFlags(
                                                AclEntryFlag.FILE_INHERIT,
                                                AclEntryFlag.DIRECTORY_INHERIT)
                                        .build()));
            }
            return directory;
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }
}
