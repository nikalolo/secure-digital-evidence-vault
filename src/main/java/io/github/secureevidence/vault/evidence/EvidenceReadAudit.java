package io.github.secureevidence.vault.evidence;

import jakarta.servlet.http.HttpServletRequest;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

@Component
public class EvidenceReadAudit {
    private static final String INSERT_READ_EVENT =
            """
            INSERT INTO vault.evidence_read_event(id,attempt_id,actor_id,case_id,evidence_id,operation,outcome) \
            VALUES (?,?,?,?,?,?,?)\
            """;

    private final JdbcTemplate jdbc;
    private final TransactionTemplate transaction;
    private static final Logger LOG = LoggerFactory.getLogger(EvidenceReadAudit.class);

    public EvidenceReadAudit(JdbcTemplate jdbc, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        transaction = new TransactionTemplate(manager);
    }

    // The read service has a NEVER guard. No suspended transaction or second connection.
    public void record(
            UUID attempt,
            UUID actor,
            UUID caseId,
            UUID evidenceId,
            String operation,
            String outcome) {
        transaction.executeWithoutResult(status ->
                jdbc.update(
                        INSERT_READ_EVENT,
                        UUID.randomUUID(),
                        attempt,
                        actor,
                        caseId,
                        evidenceId,
                        operation,
                        outcome));
    }

    /**
     * Filter failures have no reliably authenticated actor; never attribute supplied credentials.
     */
    public void rejected(HttpServletRequest request) {
        var match =
                Pattern.compile(
                                "/api/cases/([0-9a-fA-F-]{36})/evidence/([0-9a-fA-F-]{36})/(download|verify)")
                        .matcher(request.getServletPath());
        if (!match.matches()) return;
        try {
            record(
                    UUID.randomUUID(),
                    null,
                    UUID.fromString(match.group(1)),
                    UUID.fromString(match.group(2)),
                    match.group(3).equals("download") ? "DOWNLOAD" : "VERIFY",
                    "HTTP_REJECTED");
        } catch (RuntimeException exception) {
            LOG.error("Evidence HTTP rejection audit persistence failed");
        }
    }
}
