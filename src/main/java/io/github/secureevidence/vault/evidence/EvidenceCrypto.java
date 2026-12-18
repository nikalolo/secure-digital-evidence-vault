package io.github.secureevidence.vault.evidence;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Component
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
public final class EvidenceCrypto {
    private final SecretKeySpec key;
    private final String keyId;
    private final SecureRandom random = new SecureRandom();

    public EvidenceCrypto(
            @Value("${vault.evidence.key-id:}") String keyId,
            @Value("${vault.evidence.key-base64:}") String encoded) {
        try {
            byte[] bytes = Base64.getDecoder().decode(encoded);
            if (!keyId.matches("[A-Za-z0-9_-]{1,64}") || bytes.length != 32)
                throw new IllegalArgumentException();
            this.key = new SecretKeySpec(bytes, "AES");
            this.keyId = keyId;
            Arrays.fill(bytes, (byte) 0);
        } catch (IllegalArgumentException exception) {
            // Never attach the decoder exception or rejected configuration.
            throw new IllegalStateException(
                    "Valid external AES-256 evidence key and key identifier are required");
        }
    }

    public EvidenceContent newContent() {
        byte[] nonce = new byte[12];
        random.nextBytes(nonce);
        return new EvidenceContent(UUID.randomUUID(), 1, keyId, nonce);
    }

    public static String sha256(byte[] plaintext) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(plaintext));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }

    /** V1: four-byte magic/version EV01, 12-byte nonce, ciphertext including 16-byte tag. */
    public byte[] encrypt(Evidence evidence, EvidenceContent content, byte[] plaintext)
            throws GeneralSecurityException {
        if (plaintext.length != evidence.byteCount()
                || !sha256(plaintext).equals(evidence.sha256()))
            throw new GeneralSecurityException("Acquisition mismatch");
        byte[] encrypted = cipher(Cipher.ENCRYPT_MODE, evidence, content).doFinal(plaintext);
        return ByteBuffer.allocate(16 + encrypted.length)
                .put(new byte[] {'E', 'V', 0, 1})
                .put(content.nonce())
                .put(encrypted)
                .array();
    }

    public byte[] decrypt(Evidence evidence, EvidenceContent content, byte[] object)
            throws GeneralSecurityException {
        if (object.length != evidence.byteCount() + 32
                || object.length < 33
                || !Arrays.equals(Arrays.copyOf(object, 4), new byte[] {'E', 'V', 0, 1})
                || !Arrays.equals(Arrays.copyOfRange(object, 4, 16), content.nonce()))
            throw new GeneralSecurityException("Invalid encrypted evidence format");
        byte[] plaintext =
                cipher(Cipher.DECRYPT_MODE, evidence, content)
                        .doFinal(object, 16, object.length - 16);
        if (!sha256(plaintext).equals(evidence.sha256())) {
            Arrays.fill(plaintext, (byte) 0);
            throw new DigestMismatchException();
        }
        return plaintext;
    }

    public static final class DigestMismatchException extends GeneralSecurityException {
        private DigestMismatchException() {
            super("Integrity mismatch");
        }
    }

    private Cipher cipher(int mode, Evidence e, EvidenceContent c) throws GeneralSecurityException {
        if (c.formatVersion() != 1 || !keyId.equals(c.keyId()))
            throw new GeneralSecurityException("Key or format unavailable");
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, key, new GCMParameterSpec(128, c.nonce()));
        cipher.updateAAD(aad(e, c));
        return cipher;
    }

    /** Fixed-order DataOutput big-endian fields, strings encoded as int length plus UTF-8. */
    private byte[] aad(Evidence e, EvidenceContent c) {
        try {
            var bytes = new ByteArrayOutputStream();
            var out = new DataOutputStream(bytes);
            out.writeInt(c.formatVersion());
            for (String field :
                    List.of(
                            e.id().toString(),
                            e.caseId().toString(),
                            e.submittedBy().toString(),
                            e.originalFilename(),
                            e.receivedAt().toString(),
                            e.sha256(),
                            c.storageId().toString(),
                            c.keyId())) {
                byte[] encoded = field.getBytes(StandardCharsets.UTF_8);
                out.writeInt(encoded.length);
                out.write(encoded);
            }
            out.writeLong(e.byteCount());
            out.write(c.nonce());
            out.flush();
            return bytes.toByteArray();
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }
}
