package io.github.secureevidence.vault.evidence;

import java.util.UUID;

public record EvidenceContent(UUID storageId, int formatVersion, String keyId, byte[] nonce) {
    public EvidenceContent {
        nonce = nonce.clone();
    }

    @Override
    public byte[] nonce() {
        return nonce.clone();
    }
}
