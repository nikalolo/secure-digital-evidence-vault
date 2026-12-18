package io.github.secureevidence.vault.cases;

import io.github.secureevidence.vault.cases.CaseMembership.Responsibility;
import io.github.secureevidence.vault.identity.*;
import java.util.*;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
// Reject an ambient transaction: it could retain a connection during denial auditing.
@Transactional(propagation = Propagation.NEVER)
public class CaseService {
    private static final String INSERT_CASE =
            """
            INSERT INTO vault.investigation_case(id,title,description,responsible_investigator,created_by) \
            VALUES (?,?,?,?,?)\
            """;
    private static final String INSERT_INITIAL_MANAGER =
            """
            INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) \
            VALUES (?,?,'MANAGER',?)\
            """;
    private static final String FIND_AUTHORIZED_CASE =
            """
            SELECT c.* \
            FROM vault.investigation_case c \
            JOIN vault.case_membership m ON m.case_id=c.id \
            JOIN vault.user_identity u ON u.id=m.user_id \
            WHERE c.id=? \
            AND m.user_id=? \
            AND m.active \
            AND ((u.role='INVESTIGATOR' AND m.responsibility IN ('MANAGER','INVESTIGATOR')) OR u.role=m.responsibility AND u.role IN ('ANALYST','AUDITOR'))\
            """;
    private static final String LIST_AUTHORIZED_CASES =
            """
            SELECT c.* \
            FROM vault.investigation_case c \
            JOIN vault.case_membership m ON m.case_id=c.id \
            JOIN vault.user_identity u ON u.id=m.user_id \
            WHERE m.user_id=? \
            AND m.active \
            AND ((u.role='INVESTIGATOR' AND m.responsibility IN ('MANAGER','INVESTIGATOR')) OR u.role=m.responsibility AND u.role IN ('ANALYST','AUDITOR')) \
            ORDER BY c.created_at,c.id LIMIT 100\
            """;
    private static final String LOCK_CASE_GRANTS = "SELECT pg_advisory_xact_lock(?)";
    private static final String LOCK_GRANT_AUTHORIZATION =
            "SELECT vault.lock_membership_grant_authorization(?,?,?,?)";
    private static final String MEMBERSHIP_EXISTS =
            "SELECT EXISTS(SELECT 1 FROM vault.case_membership WHERE case_id=? AND user_id=?)";
    private static final String INSERT_MEMBERSHIP =
            """
            INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) \
            VALUES (?,?,?,?) \
            RETURNING *\
            """;
    private static final String INSERT_SECURITY_EVENT =
            """
            INSERT INTO vault.security_event(id,actor_id,case_id,action,target_user_id) \
            VALUES (?,?,?,?,?)\
            """;

    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final DenialRecorder denials;
    private final TransactionTemplate writes;
    private final TransactionTemplate reads;
    private static final Logger LOG = LoggerFactory.getLogger(CaseService.class);
    private static final RowMapper<InvestigationCase> MAPPER =
            (r, n) ->
                    new InvestigationCase(
                            r.getObject("id", UUID.class),
                            r.getString("title"),
                            r.getString("description"),
                            r.getObject("responsible_investigator", UUID.class),
                            r.getObject("created_by", UUID.class),
                            r.getTimestamp("created_at").toInstant());

    public CaseService(
            JdbcTemplate jdbc,
            IdentityService identities,
            DenialRecorder denials,
            PlatformTransactionManager transactions) {
        this.jdbc = jdbc;
        this.identities = identities;
        this.denials = denials;
        this.writes = new TransactionTemplate(transactions);
        this.reads = new TransactionTemplate(transactions);
        this.reads.setReadOnly(true);
    }

    public InvestigationCase create(String title, String description) {
        return execute(writes, () -> createCase(title, description));
    }

    private InvestigationCase createCase(String title, String description) {
        var actor = identities.current();
        requireInvestigator(actor, null, "CASE_CREATE_DENIED");
        if (title == null
                || title.isBlank()
                || title.length() > 200
                || description == null
                || description.length() > 4000
                || title.indexOf(0) >= 0
                || description.indexOf(0) >= 0)
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        var id = UUID.randomUUID();
        jdbc.update(INSERT_CASE, id, title.strip(), description, actor.id(), actor.id());
        jdbc.update(INSERT_INITIAL_MANAGER, id, actor.id(), actor.id());
        audit(actor.id(), id, "CASE_CREATED", actor.id());
        return findAuthorizedCase(id);
    }

    public InvestigationCase get(UUID id) {
        return execute(reads, () -> findAuthorizedCase(id));
    }

    private InvestigationCase findAuthorizedCase(UUID id) {
        var actor = identities.current();
        var result = jdbc.query(FIND_AUTHORIZED_CASE, MAPPER, id, actor.id());
        if (result.isEmpty()) {
            throw new CaseDenial(actor.id(), id, "CASE_ACCESS_DENIED", HttpStatus.NOT_FOUND);
        }
        return result.getFirst();
    }

    public List<InvestigationCase> list() {
        return execute(reads, this::listAuthorizedCases);
    }

    private List<InvestigationCase> listAuthorizedCases() {
        var actor = identities.current();
        return jdbc.query(LIST_AUTHORIZED_CASES, MAPPER, actor.id());
    }

    public CaseMembership assign(UUID caseId, UUID userId, Responsibility responsibility) {
        return execute(writes, () -> assignMembership(caseId, userId, responsibility));
    }

    private CaseMembership assignMembership(
            UUID caseId, UUID userId, Responsibility responsibility) {
        var actor = identities.current();
        // Grant serialization precedes policy locks; all are retained by this transaction.
        jdbc.queryForList(
                LOCK_CASE_GRANTS,
                caseId.getMostSignificantBits() ^ caseId.getLeastSignificantBits());
        int policy =
                jdbc.queryForObject(
                        LOCK_GRANT_AUTHORIZATION,
                        Integer.class,
                        caseId,
                        actor.id(),
                        userId,
                        responsibility == null ? null : responsibility.name());
        if (policy == 403) {
            throw new CaseDenial(actor.id(), caseId, "MEMBERSHIP_DENIED", HttpStatus.FORBIDDEN);
        }
        if (policy != 200) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        if (Boolean.TRUE.equals(
                jdbc.queryForObject(MEMBERSHIP_EXISTS, Boolean.class, caseId, userId)))
            throw new ResponseStatusException(HttpStatus.CONFLICT);
        audit(actor.id(), caseId, "MEMBERSHIP_ASSIGNED", userId);
        return jdbc.queryForObject(
                INSERT_MEMBERSHIP,
                (r, n) -> {
                    return new CaseMembership(
                            caseId,
                            userId,
                            responsibility,
                            r.getBoolean("active"),
                            actor.id(),
                            r.getTimestamp("assigned_at").toInstant());
                },
                caseId,
                userId,
                responsibility.name(),
                actor.id());
    }

    private void requireInvestigator(VaultPrincipal actor, UUID caseId, String action) {
        if (!identities.hasRole(actor, Role.INVESTIGATOR)) {
            throw new CaseDenial(actor.id(), caseId, action, HttpStatus.FORBIDDEN);
        }
    }

    private <T> T execute(TransactionTemplate transaction, Supplier<T> operation) {
        try {
            return transaction.execute(status -> operation.get());
        } catch (CaseDenial denial) {
            // execute() has rolled back AND released the business connection here.
            recordDenial(denial.actor, denial.caseId, denial.action);
            throw denial;
        }
    }

    private static final class CaseDenial extends ResponseStatusException {
        private final UUID actor;
        private final UUID caseId;
        private final String action;

        private CaseDenial(UUID actor, UUID caseId, String action, HttpStatus status) {
            super(status);
            this.actor = actor;
            this.caseId = caseId;
            this.action = action;
        }
    }

    private void recordDenial(UUID actor, UUID caseId, String action) {
        try {
            denials.record(actor, caseId, action);
        } catch (RuntimeException exception) {
            // Preserve the denial even if its independent audit transaction fails.
            LOG.error("Case denial audit persistence failed");
        }
    }

    private void audit(UUID actor, UUID caseId, String action, UUID target) {
        jdbc.update(INSERT_SECURITY_EVENT, UUID.randomUUID(), actor, caseId, action, target);
    }
}
