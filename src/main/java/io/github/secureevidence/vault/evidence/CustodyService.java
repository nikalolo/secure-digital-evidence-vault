package io.github.secureevidence.vault.evidence;

import io.github.secureevidence.vault.identity.IdentityService;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.annotation.*;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@Transactional(propagation = Propagation.NEVER)
public class CustodyService {
    private static final String CUSTODY_OPERATION =
            """
            SELECT (r->>'status')::int AS status, (r->'body')::text AS body \
            FROM (SELECT vault.custody_operation(?,?,?,?,?,?,?,?,?) AS r) q\
            """;

    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final TransactionTemplate transaction;
    private static final Logger LOG = LoggerFactory.getLogger(CustodyService.class);

    public CustodyService(
            JdbcTemplate jdbc, IdentityService identities, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        this.identities = identities;
        transaction = new TransactionTemplate(manager);
        transaction.setTimeout(10);
    }

    public record Command(UUID requestId, UUID recipientId, Long expectedVersion, String reason) {
        public Command {
            if (expectedVersion == null
                    || expectedVersion < 0
                    || reason == null
                    || reason.isBlank()
                    || reason.length() > 1000
                    || reason.chars().anyMatch(Character::isISOControl))
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
    }

    public String execute(
            UUID caseId, UUID evidenceId, String operation, Command command, long after) {
        Map<String, Object> result;
        try {
            UUID actor = identities.current().id();
            result =
                    transaction.execute(status ->
                            jdbc.queryForMap(
                                    CUSTODY_OPERATION,
                                    caseId,
                                    evidenceId,
                                    actor,
                                    operation,
                                    command == null ? null : command.requestId(),
                                    command == null ? null : command.recipientId(),
                                    command == null ? null : command.expectedVersion(),
                                    command == null ? null : command.reason(),
                                    after));
        } catch (DataAccessException | TransactionException exception) {
            LOG.error("Custody database or audit operation failed");
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        }
        // Return policy/conflict failures only after their audit transaction commits.
        int status = (Integer) result.get("status");
        if (status != 200) throw new ResponseStatusException(HttpStatusCode.valueOf(status));
        return (String) result.get("body");
    }
}
