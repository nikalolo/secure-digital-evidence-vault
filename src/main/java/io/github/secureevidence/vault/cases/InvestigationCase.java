package io.github.secureevidence.vault.cases;

import java.time.Instant;
import java.util.UUID;

public record InvestigationCase(
        UUID id,
        String title,
        String description,
        UUID responsibleInvestigator,
        UUID createdBy,
        Instant createdAt) {}
