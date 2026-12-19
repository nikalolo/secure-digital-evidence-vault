package io.github.secureevidence.vault.evidence;

import io.github.secureevidence.vault.cases.DenialRecorder;
import io.github.secureevidence.vault.identity.*;
import java.io.*;
import java.sql.Timestamp;
import java.util.*;
import java.util.concurrent.Semaphore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.*;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
@Transactional(propagation = Propagation.NEVER)
public class EvidenceIngestionService implements ApplicationRunner {
    private static final String LOCK_REQUEST = "SELECT pg_advisory_xact_lock(?)";
    private static final String FIND_PREVIOUS_ATTEMPT =
            """
            SELECT e.*,i.state \
            FROM vault.evidence e \
            JOIN vault.evidence_ingestion i ON i.evidence_id=e.id \
            WHERE e.submitted_by=? \
            AND e.request_id=?\
            """;
    private static final String LOCK_KEY_BUDGET = "SELECT pg_advisory_xact_lock(1,hashtext(?))";
    private static final String COUNT_KEY_USES =
            "SELECT count(*) FROM vault.evidence_content WHERE key_id=?";
    private static final String INSERT_EVIDENCE =
            """
            INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) \
            VALUES (?,?,?,?,?,?,?) \
            RETURNING received_at\
            """;
    private static final String INSERT_CONTENT =
            """
            INSERT INTO vault.evidence_content(evidence_id,storage_id,format_version,key_id,nonce) \
            VALUES (?,?,?,?,?)\
            """;
    private static final String INSERT_INGESTION =
            "INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)";
    private static final String MARK_OBJECT_CREATED =
            """
            UPDATE vault.evidence_ingestion SET object_created=true \
            WHERE evidence_id=? \
            AND state='STAGING' \
            AND NOT object_created\
            """;
    private static final String INSERT_INITIAL_CUSTODY =
            "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)";
    private static final String MARK_READY =
            """
            UPDATE vault.evidence_ingestion SET state='READY' \
            WHERE evidence_id=? \
            AND state='STAGING'\
            """;
    private static final String LOCK_INGESTION_AUTHORIZATION =
            "SELECT vault.lock_ingestion_authorization(?,?)";
    private static final String INSERT_EVENT =
            """
            INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) \
            VALUES (?,?,?,?,?)\
            """;
    private static final String LOCK_STAGING_EVIDENCE =
            """
            SELECT e.* \
            FROM vault.evidence e \
            JOIN vault.evidence_ingestion i ON i.evidence_id=e.id \
            WHERE e.id=? \
            AND i.state='STAGING' \
            FOR UPDATE OF i\
            """;
    private static final String INSERT_FAILED_EVENT =
            """
            INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome,operation) \
            VALUES (?,?,?,?,'FAILED',?)\
            """;
    private static final String MARK_FAILED =
            "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?";
    private static final String FIND_FAILED_OBJECT =
            """
            SELECT c.storage_id \
            FROM vault.evidence_content c \
            JOIN vault.evidence_ingestion i ON i.evidence_id=c.evidence_id \
            WHERE c.evidence_id=? \
            AND i.state='FAILED' \
            AND i.object_created\
            """;
    private static final String LIST_STAGING =
            "SELECT evidence_id FROM vault.evidence_ingestion WHERE state='STAGING'";
    private static final String LIST_FAILED =
            "SELECT evidence_id FROM vault.evidence_ingestion WHERE state='FAILED'";
    private static final String COUNT_STAGING =
            "SELECT count(*) FROM vault.evidence_ingestion WHERE state='STAGING'";

    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final DenialRecorder denials;
    private final EvidenceCrypto crypto;
    private final PrivateEvidenceStorage storage;
    private final TransactionTemplate transaction;
    private final int maxBytes;
    private final Semaphore capacity;
    private volatile boolean ready;
    private static final Logger LOG = LoggerFactory.getLogger(EvidenceIngestionService.class);

    public EvidenceIngestionService(
            JdbcTemplate jdbc,
            IdentityService identities,
            DenialRecorder denials,
            EvidenceCrypto crypto,
            PrivateEvidenceStorage storage,
            PlatformTransactionManager manager,
            @Value("${vault.evidence.max-bytes:10485760}") int maxBytes,
            @Value("${vault.evidence.concurrent-uploads:2}") int concurrent) {
        if (maxBytes < 1 || maxBytes > 16777216 || concurrent < 1 || concurrent > 8)
            throw new IllegalStateException("Invalid evidence resource limits");
        this.jdbc = jdbc;
        this.identities = identities;
        this.denials = denials;
        this.crypto = crypto;
        this.storage = storage;
        transaction = new TransactionTemplate(manager);
        this.maxBytes = maxBytes;
        capacity = new Semaphore(concurrent);
    }

    public Evidence ingest(UUID caseId, UUID requestId, String filename, InputStream input) {
        if (!ready) throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        try {
            return ingestInternal(caseId, requestId, filename, input);
        } catch (IngestionDenial denial) {
            recordDenial(denial);
            throw denial;
        }
    }

    private Evidence ingestInternal(
            UUID caseId, UUID requestId, String filename, InputStream input) {
        UUID actor = identities.current().id();
        authorize(caseId, actor);
        // Validate before taking a permit: the finally below releases one.
        if (invalidSubmission(requestId, filename))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        if (!capacity.tryAcquire())
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        byte[] plaintext = null;
        UUID evidenceId = null;
        try {
            // Bounded memory only: no servlet multipart parser or plaintext filesystem staging.
            plaintext = input.readNBytes(maxBytes + 1);
            if (plaintext.length > maxBytes)
                throw new ResponseStatusException(HttpStatus.PAYLOAD_TOO_LARGE);
            if (plaintext.length == 0) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
            var content = crypto.newContent();
            String hash = EvidenceCrypto.sha256(plaintext);
            int length = plaintext.length;
            Attempt attempt =
                    transaction.execute(status ->
                            reserveAttempt(
                                    caseId, actor, requestId, filename, content, hash, length));
            Evidence evidence = attempt.evidence();
            // evidenceId stays null for a replay, so the catch blocks never fail the original.
            if (attempt.existing()) return evidence;
            evidenceId = evidence.id();
            storage.write(
                    content.storageId(),
                    crypto.encrypt(evidence, content, plaintext),
                    () -> markObjectCreated(evidence.id()));
            // Read back and authenticate the persisted representation before publishing it.
            byte[] checked =
                    crypto.decrypt(
                            evidence, content, storage.read(content.storageId(), maxBytes + 32));
            Arrays.fill(checked, (byte) 0);
            transaction.executeWithoutResult(status -> publish(caseId, actor, evidence.id()));
            return evidence;
        } catch (ResponseStatusException exception) {
            if (evidenceId != null) fail(evidenceId);
            throw exception;
        } catch (Exception exception) {
            // A commit can have an ambiguous outcome. Recovery checks state before cleanup.
            if (evidenceId != null) fail(evidenceId);
            LOG.error("Evidence ingestion failed; reconciliation may be required");
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        } finally {
            if (plaintext != null) Arrays.fill(plaintext, (byte) 0);
            capacity.release();
        }
    }

    private static boolean invalidSubmission(UUID requestId, String filename) {
        return requestId == null
                || filename == null
                || filename.isBlank()
                || filename.length() > 200
                || filename.equals(".")
                || filename.equals("..")
                || filename.chars()
                        .anyMatch(c -> Character.isISOControl(c) || "/\\:".indexOf(c) >= 0);
    }

    // Runs inside the first transaction.
    private Attempt reserveAttempt(
            UUID caseId,
            UUID actor,
            UUID requestId,
            String filename,
            EvidenceContent content,
            String hash,
            int length) {
        authorize(caseId, actor);
        // Actor-scoped serialization prevents concurrent retry reservations.
        jdbc.queryForList(
                LOCK_REQUEST, actor.getMostSignificantBits() ^ requestId.getLeastSignificantBits());
        var previous = jdbc.queryForList(FIND_PREVIOUS_ATTEMPT, actor, requestId);
        if (!previous.isEmpty()) {
            var row = previous.getFirst();
            if (conflictsWithPrevious(row, caseId, filename, length, hash))
                throw new ResponseStatusException(HttpStatus.CONFLICT);
            // The replay is built from this request's values; only id and time come from the row.
            var original =
                    new Evidence(
                            (UUID) row.get("id"),
                            caseId,
                            actor,
                            filename,
                            ((Timestamp) row.get("received_at")).toInstant(),
                            length,
                            hash);
            return new Attempt(original, true);
        }
        return new Attempt(stage(caseId, actor, requestId, filename, content, hash, length), false);
    }

    private static boolean conflictsWithPrevious(
            Map<String, Object> row, UUID caseId, String filename, int length, String hash) {
        return !caseId.equals(row.get("case_id"))
                || !filename.equals(row.get("original_filename"))
                || length != ((Number) row.get("byte_count")).intValue()
                || !hash.equals(row.get("sha256"))
                || !"READY".equals(row.get("state"));
    }

    // Runs inside the first transaction.
    private Evidence stage(
            UUID caseId,
            UUID actor,
            UUID requestId,
            String filename,
            EvidenceContent content,
            String hash,
            int length) {
        // A conservative per-key budget, serialized across reservations and restarts.
        jdbc.queryForList(LOCK_KEY_BUDGET, content.keyId());
        if (jdbc.queryForObject(COUNT_KEY_USES, Long.class, content.keyId()) >= 1_000_000)
            throw new IllegalStateException("Evidence key acquisition budget exhausted");
        UUID id = UUID.randomUUID();
        var acquired =
                jdbc.queryForObject(
                        INSERT_EVIDENCE,
                        (r, n) ->
                                new Evidence(
                                        id,
                                        caseId,
                                        actor,
                                        filename,
                                        r.getTimestamp(1).toInstant(),
                                        length,
                                        hash),
                        id,
                        caseId,
                        actor,
                        filename,
                        length,
                        hash,
                        requestId);
        jdbc.update(
                INSERT_CONTENT,
                id,
                content.storageId(),
                content.formatVersion(),
                content.keyId(),
                content.nonce());
        jdbc.update(INSERT_INGESTION, id);
        event(id, caseId, actor, "STAGING");
        return acquired;
    }

    // Passed to storage.write, which runs it inside its CREATE_NEW block.
    private void markObjectCreated(UUID evidenceId) {
        transaction.executeWithoutResult(status -> {
            if (jdbc.update(MARK_OBJECT_CREATED, evidenceId) != 1)
                throw new IllegalStateException("Evidence object creation not reserved");
        });
    }

    // Runs inside the second transaction.
    private void publish(UUID caseId, UUID actor, UUID evidenceId) {
        authorize(caseId, actor);
        jdbc.update(INSERT_INITIAL_CUSTODY, evidenceId, actor);
        event(evidenceId, caseId, actor, "READY");
        if (jdbc.update(MARK_READY, evidenceId) != 1)
            throw new IllegalStateException("Evidence is not staged");
    }

    private record Attempt(Evidence evidence, boolean existing) {}

    private void authorize(UUID caseId, UUID actor) {
        boolean allowed =
                Boolean.TRUE.equals(
                        jdbc.queryForObject(
                                LOCK_INGESTION_AUTHORIZATION, Boolean.class, caseId, actor));
        if (!allowed) throw new IngestionDenial(actor, caseId);
    }

    /**
     * Denials inside an explicit transaction are recorded by the HTTP/service entry wrapper after
     * rollback.
     */
    private void recordDenial(IngestionDenial denial) {
        try {
            denials.record(denial.actor, denial.caseId, "EVIDENCE_INGEST_DENIED");
        } catch (RuntimeException exception) {
            LOG.error("Evidence denial audit persistence failed");
        }
    }

    private void event(UUID id, UUID caseId, UUID actor, String outcome) {
        jdbc.update(INSERT_EVENT, UUID.randomUUID(), id, caseId, actor, outcome);
    }

    private void fail(UUID id) {
        fail(id, false);
    }

    private void fail(UUID id, boolean recovery) {
        try {
            transaction.executeWithoutResult(status -> {
                var staged = jdbc.queryForList(LOCK_STAGING_EVIDENCE, id);
                if (!staged.isEmpty()) {
                    var row = staged.getFirst();
                    jdbc.update(
                            INSERT_FAILED_EVENT,
                            UUID.randomUUID(),
                            id,
                            row.get("case_id"),
                            row.get("submitted_by"),
                            recovery ? "RECOVERY" : "INGESTION");
                    jdbc.update(MARK_FAILED, id);
                }
            });
            cleanupFailed(id);
        } catch (RuntimeException | IOException exception) {
            LOG.error("Evidence reconciliation required");
        }
    }

    private void cleanupFailed(UUID id) throws IOException {
        var objects = jdbc.queryForList(FIND_FAILED_OBJECT, id);
        for (var object : objects) storage.deleteFailed((UUID) object.get("storage_id"));
    }

    @Override
    public void run(ApplicationArguments arguments) throws IOException {
        if (ready) throw new IllegalStateException("Recovery is startup-only");
        // Called before startup completes with the exclusive directory lock held. No live upload
        // exists.
        for (var row : jdbc.queryForList(LIST_STAGING)) fail((UUID) row.get("evidence_id"), true);
        for (var row : jdbc.queryForList(LIST_FAILED)) cleanupFailed((UUID) row.get("evidence_id"));
        if (jdbc.queryForObject(COUNT_STAGING, Long.class) != 0)
            throw new IllegalStateException("Incomplete evidence reconciliation; refusing startup");
        ready = true;
    }

    public static final class IngestionDenial extends ResponseStatusException {
        private final UUID actor, caseId;

        private IngestionDenial(UUID actor, UUID caseId) {
            super(HttpStatus.NOT_FOUND);
            this.actor = actor;
            this.caseId = caseId;
        }
    }
}
