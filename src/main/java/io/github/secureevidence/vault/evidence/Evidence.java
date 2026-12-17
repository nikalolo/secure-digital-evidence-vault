package io.github.secureevidence.vault.evidence;

import java.time.Instant;
import java.util.UUID;

/** Acquisition facts; corrections must never replace this record. */
public record Evidence(
        UUID id,
        UUID caseId,
        UUID submittedBy,
        String originalFilename,
        Instant receivedAt,
        long byteCount,
        String sha256) {}
