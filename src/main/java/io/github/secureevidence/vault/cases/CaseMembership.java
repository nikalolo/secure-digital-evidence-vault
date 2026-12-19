package io.github.secureevidence.vault.cases;

import java.time.Instant;
import java.util.UUID;

public record CaseMembership(
        UUID caseId,
        UUID userId,
        Responsibility responsibility,
        boolean active,
        UUID assignedBy,
        Instant assignedAt) {
    public enum Responsibility {
        MANAGER,
        INVESTIGATOR,
        ANALYST,
        AUDITOR
    }
}
