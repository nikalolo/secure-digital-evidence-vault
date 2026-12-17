package io.github.secureevidence.vault.evidence;

import io.github.secureevidence.vault.cases.DenialRecorder;
import io.github.secureevidence.vault.identity.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.Semaphore;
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
    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final DenialRecorder denials;
    private final EvidenceCrypto crypto;
    private final PrivateEvidenceStorage storage;
    private final TransactionTemplate transaction;
    private final int maxBytes;
    private final Semaphore capacity;
    private volatile boolean ready;
    private static final org.slf4j.Logger LOG =
            org.slf4j.LoggerFactory.getLogger(EvidenceIngestionService.class);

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
        if (requestId == null
                || filename == null
                || filename.isBlank()
                || filename.length() > 200
                || filename.equals(".")
                || filename.equals("..")
                || filename.chars()
                        .anyMatch(c -> Character.isISOControl(c) || "/\\:".indexOf(c) >= 0))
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
                    transaction.execute(status -> {
                        authorize(caseId, actor);
                        // Actor-scoped serialization prevents concurrent retry reservations.
                        jdbc.queryForList(
                                "SELECT pg_advisory_xact_lock(?)",
                                actor.getMostSignificantBits()
                                        ^ requestId.getLeastSignificantBits());
                        var previous =
                                jdbc.queryForList(
                                        "SELECT e.*,i.state FROM vault.evidence e JOIN vault.evidence_ingestion i ON i.evidence_id=e.id WHERE e.submitted_by=? AND e.request_id=?",
                                        actor,
                                        requestId);
                        if (!previous.isEmpty()) {
                            var row = previous.getFirst();
                            if (!caseId.equals(row.get("case_id"))
                                    || !filename.equals(row.get("original_filename"))
                                    || length != ((Number) row.get("byte_count")).intValue()
                                    || !hash.equals(row.get("sha256"))
                                    || !"READY".equals(row.get("state")))
                                throw new ResponseStatusException(HttpStatus.CONFLICT);
                            var original =
                                    new Evidence(
                                            (UUID) row.get("id"),
                                            caseId,
                                            actor,
                                            filename,
                                            ((java.sql.Timestamp) row.get("received_at"))
                                                    .toInstant(),
                                            length,
                                            hash);
                            return new Attempt(original, true);
                        }
                        // A conservative per-key budget, serialized across reservations and
                        // restarts.
                        jdbc.queryForList(
                                "SELECT pg_advisory_xact_lock(1,hashtext(?))", content.keyId());
                        if (jdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence_content WHERE key_id=?",
                                        Long.class,
                                        content.keyId())
                                >= 1_000_000)
                            throw new IllegalStateException(
                                    "Evidence key acquisition budget exhausted");
                        UUID id = UUID.randomUUID();
                        var acquired =
                                jdbc.queryForObject(
                                        "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) VALUES (?,?,?,?,?,?,?) RETURNING received_at",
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
                                "INSERT INTO vault.evidence_content(evidence_id,storage_id,format_version,key_id,nonce) VALUES (?,?,?,?,?)",
                                id,
                                content.storageId(),
                                content.formatVersion(),
                                content.keyId(),
                                content.nonce());
                        jdbc.update(
                                "INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
                        event(id, caseId, actor, "STAGING");
                        return new Attempt(acquired, false);
                    });
            Evidence evidence = attempt.evidence();
            if (attempt.existing()) return evidence;
            evidenceId = evidence.id();
            storage.write(
                    content.storageId(),
                    crypto.encrypt(evidence, content, plaintext),
                    () ->
                            transaction.executeWithoutResult(status -> {
                                if (jdbc.update(
                                                "UPDATE vault.evidence_ingestion SET object_created=true WHERE evidence_id=? AND state='STAGING' AND NOT object_created",
                                                evidence.id())
                                        != 1)
                                    throw new IllegalStateException(
                                            "Evidence object creation not reserved");
                            }));
            // Read back and authenticate the persisted representation before publishing it.
            byte[] checked =
                    crypto.decrypt(
                            evidence, content, storage.read(content.storageId(), maxBytes + 32));
            Arrays.fill(checked, (byte) 0);
            transaction.executeWithoutResult(status -> {
                authorize(caseId, actor);
                jdbc.update(
                        "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)",
                        evidence.id(),
                        actor);
                event(evidence.id(), caseId, actor, "READY");
                if (jdbc.update(
                                "UPDATE vault.evidence_ingestion SET state='READY' WHERE evidence_id=? AND state='STAGING'",
                                evidence.id())
                        != 1) throw new IllegalStateException("Evidence is not staged");
            });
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

    private record Attempt(Evidence evidence, boolean existing) {}

    private void authorize(UUID caseId, UUID actor) {
        boolean allowed =
                Boolean.TRUE.equals(
                        jdbc.queryForObject(
                                "SELECT vault.lock_ingestion_authorization(?,?)",
                                Boolean.class,
                                caseId,
                                actor));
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
        jdbc.update(
                "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,?)",
                UUID.randomUUID(),
                id,
                caseId,
                actor,
                outcome);
    }

    private void fail(UUID id) {
        fail(id, false);
    }

    private void fail(UUID id, boolean recovery) {
        try {
            transaction.executeWithoutResult(status -> {
                var staged =
                        jdbc.queryForList(
                                "SELECT e.* FROM vault.evidence e JOIN vault.evidence_ingestion i ON i.evidence_id=e.id WHERE e.id=? AND i.state='STAGING' FOR UPDATE OF i",
                                id);
                if (!staged.isEmpty()) {
                    var row = staged.getFirst();
                    jdbc.update(
                            "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome,operation) VALUES (?,?,?,?,'FAILED',?)",
                            UUID.randomUUID(),
                            id,
                            row.get("case_id"),
                            row.get("submitted_by"),
                            recovery ? "RECOVERY" : "INGESTION");
                    jdbc.update(
                            "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?",
                            id);
                }
            });
            cleanupFailed(id);
        } catch (RuntimeException | IOException exception) {
            LOG.error("Evidence reconciliation required");
        }
    }

    private void cleanupFailed(UUID id) throws IOException {
        var objects =
                jdbc.queryForList(
                        "SELECT c.storage_id FROM vault.evidence_content c JOIN vault.evidence_ingestion i ON i.evidence_id=c.evidence_id WHERE c.evidence_id=? AND i.state='FAILED' AND i.object_created",
                        id);
        for (var object : objects) storage.deleteFailed((UUID) object.get("storage_id"));
    }

    @Override
    public void run(ApplicationArguments arguments) throws IOException {
        if (ready) throw new IllegalStateException("Recovery is startup-only");
        // Called before startup completes with the exclusive directory lock held. No live upload
        // exists.
        for (var row :
                jdbc.queryForList(
                        "SELECT evidence_id FROM vault.evidence_ingestion WHERE state='STAGING'"))
            fail((UUID) row.get("evidence_id"), true);
        for (var row :
                jdbc.queryForList(
                        "SELECT evidence_id FROM vault.evidence_ingestion WHERE state='FAILED'"))
            cleanupFailed((UUID) row.get("evidence_id"));
        if (jdbc.queryForObject(
                        "SELECT count(*) FROM vault.evidence_ingestion WHERE state='STAGING'",
                        Long.class)
                != 0)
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
