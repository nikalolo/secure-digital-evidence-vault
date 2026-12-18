package io.github.secureevidence.vault.evidence;

import io.github.secureevidence.vault.identity.IdentityService;
import java.nio.charset.StandardCharsets;
import java.sql.Timestamp;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@Transactional(propagation = Propagation.NEVER)
public class EvidenceMetadataService {
    public record Metadata(
            UUID id,
            String originalFilename,
            Instant receivedAt,
            UUID submittedBy,
            long byteCount,
            String sha256,
            String status) {}

    public record Page(List<Metadata> items, String nextCursor) {}

    private record Cursor(Instant receivedAt, UUID id) {}

    private record Result<T>(HttpStatus status, T body, int count) {}

    private static final String SELECT =
            "SELECT e.id,e.original_filename,e.received_at,e.submitted_by,e.byte_count,e.sha256,'READY' AS status "
                    + "FROM vault.evidence e JOIN vault.evidence_ingestion i ON i.evidence_id=e.id AND i.state='READY' WHERE e.case_id=?";
    private static final String LIST_FIRST_PAGE = SELECT + " ORDER BY e.received_at,e.id LIMIT ?";
    private static final String LIST_AFTER_CURSOR =
            SELECT + " AND (e.received_at,e.id)>(?,?) ORDER BY e.received_at,e.id LIMIT ?";
    private static final String LOCK_METADATA_AUTHORIZATION =
            "SELECT vault.lock_evidence_metadata_authorization(?,?)";
    private static final String INSERT_METADATA_EVENT =
            """
            INSERT INTO vault.evidence_metadata_event(id,actor_id,case_id,evidence_id,operation,outcome,returned_count) \
            VALUES (?,?,?,?,?,?,?)\
            """;
    private static final RowMapper<Metadata> MAPPER =
            (r, n) ->
                    new Metadata(
                            r.getObject("id", UUID.class),
                            r.getString("original_filename"),
                            r.getTimestamp("received_at").toInstant(),
                            r.getObject("submitted_by", UUID.class),
                            r.getLong("byte_count"),
                            r.getString("sha256"),
                            r.getString("status"));
    private static final Logger LOG = LoggerFactory.getLogger(EvidenceMetadataService.class);
    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final TransactionTemplate transaction;

    public EvidenceMetadataService(
            JdbcTemplate jdbc, IdentityService identities, PlatformTransactionManager manager) {
        this.jdbc = jdbc;
        this.identities = identities;
        transaction = new TransactionTemplate(manager);
        transaction.setTimeout(10);
    }

    public Page list(UUID caseId, int limit, String cursor) {
        return execute(
                caseId,
                null,
                "LIST",
                () -> {
                    if (limit < 1 || limit > 100)
                        throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
                    Cursor after = decode(caseId, cursor);
                    List<Metadata> rows =
                            after == null
                                    ? jdbc.query(LIST_FIRST_PAGE, MAPPER, caseId, limit + 1)
                                    : jdbc.query(
                                            LIST_AFTER_CURSOR,
                                            MAPPER,
                                            caseId,
                                            Timestamp.from(after.receivedAt),
                                            after.id,
                                            limit + 1);
                    boolean more = rows.size() > limit;
                    var items = List.copyOf(rows.subList(0, Math.min(limit, rows.size())));
                    return new Result<>(
                            HttpStatus.OK,
                            new Page(items, more ? encode(caseId, items.getLast()) : null),
                            items.size());
                });
    }

    public Metadata detail(UUID caseId, UUID evidenceId) {
        return execute(
                caseId,
                evidenceId,
                "DETAIL",
                () -> {
                    var rows = jdbc.query(SELECT + " AND e.id=?", MAPPER, caseId, evidenceId);
                    return rows.isEmpty()
                            ? new Result<>(HttpStatus.NOT_FOUND, null, 0)
                            : new Result<>(HttpStatus.OK, rows.getFirst(), 1);
                });
    }

    private <T> T execute(
            UUID caseId, UUID evidenceId, String operation, Supplier<Result<T>> read) {
        try {
            UUID actor = identities.current().id();
            if (caseId == null || (operation.equals("DETAIL") && evidenceId == null))
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            var result =
                    transaction.execute(status -> {
                        boolean allowed =
                                Boolean.TRUE.equals(
                                        jdbc.queryForObject(
                                                LOCK_METADATA_AUTHORIZATION,
                                                Boolean.class,
                                                caseId,
                                                actor));
                        Result<T> decision;
                        if (!allowed) decision = new Result<>(HttpStatus.NOT_FOUND, null, 0);
                        else {
                            try {
                                decision = read.get();
                            } catch (ResponseStatusException exception) {
                                if (exception.getStatusCode() != HttpStatus.BAD_REQUEST)
                                    throw exception;
                                decision = new Result<>(HttpStatus.BAD_REQUEST, null, 0);
                            }
                        }
                        String outcome =
                                !allowed
                                        ? "DENIED"
                                        : switch (decision.status) {
                                            case OK -> "ALLOWED";
                                            case NOT_FOUND -> "NOT_FOUND";
                                            case BAD_REQUEST -> "INVALID";
                                            default ->
                                                    throw new IllegalStateException(
                                                            "Unexpected metadata decision");
                                        };
                        jdbc.update(
                                INSERT_METADATA_EVENT,
                                UUID.randomUUID(),
                                actor,
                                caseId,
                                evidenceId,
                                operation,
                                outcome,
                                decision.count);
                        return decision;
                    });
            if (result.status != HttpStatus.OK) throw new ResponseStatusException(result.status);
            return result.body;
        } catch (DataAccessException | TransactionException exception) {
            LOG.error("Evidence metadata database or audit operation failed");
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        }
    }

    private static String encode(UUID caseId, Metadata last) {
        String value = "1|" + caseId + "|" + last.receivedAt + "|" + last.id;
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static Cursor decode(UUID caseId, String token) {
        if (token == null) return null;
        try {
            if (token.isEmpty() || token.length() > 200) throw new IllegalArgumentException();
            byte[] bytes = Base64.getUrlDecoder().decode(token);
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(token))
                throw new IllegalArgumentException();
            String[] fields = new String(bytes, StandardCharsets.UTF_8).split("\\|", -1);
            if (fields.length != 4
                    || !fields[0].equals("1")
                    || !fields[1].equals(caseId.toString())) throw new IllegalArgumentException();
            Instant time = Instant.parse(fields[2]);
            UUID id = UUID.fromString(fields[3]);
            if (!time.toString().equals(fields[2])
                    || !id.toString().equals(fields[3])
                    || time.getNano() % 1000 != 0
                    || time.isBefore(Instant.parse("0001-01-01T00:00:00Z"))
                    || time.isAfter(Instant.parse("9999-12-31T23:59:59.999999Z")))
                throw new IllegalArgumentException();
            return new Cursor(time, id);
        } catch (IllegalArgumentException | DateTimeException exception) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
    }
}
