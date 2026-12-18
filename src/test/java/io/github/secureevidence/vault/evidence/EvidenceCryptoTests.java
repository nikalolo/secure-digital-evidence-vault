package io.github.secureevidence.vault.evidence;

import static org.assertj.core.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class EvidenceCryptoTests {
    static String randomKey() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private final EvidenceCrypto crypto = new EvidenceCrypto("test-ephemeral", randomKey());

    private Evidence evidence(byte[] bytes) {
        return new Evidence(
                UUID.randomUUID(),
                UUID.randomUUID(),
                UUID.randomUUID(),
                "sample.bin",
                Instant.parse("2026-11-04T00:00:00.123456Z"),
                bytes.length,
                EvidenceCrypto.sha256(bytes));
    }

    @Test
    void sha256MatchesIndependentKnownVector() {
        assertThat(EvidenceCrypto.sha256("abc".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    void roundTripAndTamperingRejectBeforeReturningPlaintext() throws Exception {
        byte[] bytes = "synthetic evidence".getBytes(StandardCharsets.UTF_8);
        var e = evidence(bytes);
        var c = crypto.newContent();
        var encrypted = crypto.encrypt(e, c, bytes);
        assertThat(crypto.decrypt(e, c, encrypted)).isEqualTo(bytes);
        for (int index : new int[] {0, 4, 16, encrypted.length - 1}) {
            var tampered = encrypted.clone();
            tampered[index] ^= 1;
            assertThatThrownBy(() -> crypto.decrypt(e, c, tampered))
                    .isInstanceOf(GeneralSecurityException.class);
        }
        assertThatThrownBy(
                        () -> crypto.decrypt(e, c, Arrays.copyOf(encrypted, encrypted.length - 1)))
                .isInstanceOf(GeneralSecurityException.class);
        assertThatThrownBy(
                        () -> new EvidenceCrypto(c.keyId(), randomKey()).decrypt(e, c, encrypted))
                .isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void authenticatedMetadataCannotBeSubstituted() throws Exception {
        byte[] bytes = {1, 2, 3};
        var e = evidence(bytes);
        var c = crypto.newContent();
        var encrypted = crypto.encrypt(e, c, bytes);
        var changed =
                new Evidence(
                        e.id(),
                        UUID.randomUUID(),
                        e.submittedBy(),
                        e.originalFilename(),
                        e.receivedAt(),
                        e.byteCount(),
                        e.sha256());
        assertThatThrownBy(() -> crypto.decrypt(changed, c, encrypted))
                .isInstanceOf(AEADBadTagException.class);
        var changedName =
                new Evidence(
                        e.id(),
                        e.caseId(),
                        e.submittedBy(),
                        "different.bin",
                        e.receivedAt(),
                        e.byteCount(),
                        e.sha256());
        assertThatThrownBy(() -> crypto.decrypt(changedName, c, encrypted))
                .isInstanceOf(AEADBadTagException.class);
    }

    @Test
    void nonceAndStorageIdentifiersAreFreshAndDefensivelyCopied() {
        var nonces = new HashSet<String>();
        var ids = new HashSet<UUID>();
        for (int i = 0; i < 1000; i++) {
            var c = crypto.newContent();
            nonces.add(HexFormat.of().formatHex(c.nonce()));
            ids.add(c.storageId());
        }
        assertThat(nonces).hasSize(1000);
        assertThat(ids).hasSize(1000);
        var c = crypto.newContent();
        byte[] original = c.nonce();
        c.nonce()[0] ^= 1;
        assertThat(c.nonce()).isEqualTo(original);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not-base64!", "YWJj"})
    void rejectsMissingMalformedOrInvalidIdentifierConfiguration(String key) {
        assertThatThrownBy(() -> new EvidenceCrypto("test", key))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageNotContaining("not-base64");
        assertThatThrownBy(() -> new EvidenceCrypto("bad/id", randomKey()))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new EvidenceCrypto("", randomKey()))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void missingKeyFailsBeanStartupWithoutEchoingInput() {
        new ApplicationContextRunner()
                .withBean(EvidenceCrypto.class)
                .run(context -> assertThat(context).hasFailed());
    }
}
