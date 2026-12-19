package io.github.secureevidence.vault.evidence;

import io.github.secureevidence.vault.identity.IdentityService;
import java.io.IOException;
import java.nio.file.NoSuchFileException;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.concurrent.Semaphore;
import javax.crypto.AEADBadTagException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.annotation.*;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

@Service
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
@Transactional(propagation = Propagation.NEVER)
public class EvidenceReadService {
    private static final String LOAD_SNAPSHOT =
            """
            SELECT e.*,i.state,c.storage_id,c.format_version,c.key_id,c.nonce \
            FROM vault.evidence e \
            LEFT JOIN vault.evidence_ingestion i ON i.evidence_id=e.id \
            LEFT JOIN vault.evidence_content c ON c.evidence_id=e.id \
            WHERE e.id=? \
            AND e.case_id=?\
            """;
    private static final String LOCK_READ_AUTHORIZATION =
            "SELECT vault.lock_evidence_read_authorization(?,?)";

    // Format V1 acquisitions have an absolute 16 MiB ingestion ceiling. A lower new
    // upload limit must not render previously acquired evidence unreadable.
    private static final int MAX_BYTES = 16777216;
    private final JdbcTemplate jdbc;
    private final IdentityService identities;
    private final EvidenceCrypto crypto;
    private final PrivateEvidenceStorage storage;
    private final EvidenceReadAudit audit;
    private final TransactionTemplate transaction;
    private final Semaphore capacity;
    private static final Logger LOG = LoggerFactory.getLogger(EvidenceReadService.class);

    public EvidenceReadService(
            JdbcTemplate jdbc,
            IdentityService identities,
            EvidenceCrypto crypto,
            PrivateEvidenceStorage storage,
            EvidenceReadAudit audit,
            PlatformTransactionManager manager,
            @Value("${vault.evidence.concurrent-reads:2}") int concurrent) {
        if (concurrent < 1 || concurrent > 8)
            throw new IllegalStateException("Invalid evidence read limit");
        this.jdbc = jdbc;
        this.identities = identities;
        this.crypto = crypto;
        this.storage = storage;
        this.audit = audit;
        transaction = new TransactionTemplate(manager);
        capacity = new Semaphore(concurrent);
    }

    public record Verification(String outcome) {}

    @FunctionalInterface
    public interface Delivery {
        void write(String filename, byte[] bytes) throws IOException;
    }

    public Verification verify(UUID caseId, UUID evidenceId) {
        return read(caseId, evidenceId, null);
    }

    public void download(UUID caseId, UUID evidenceId, Delivery delivery) {
        Objects.requireNonNull(delivery);
        read(caseId, evidenceId, delivery);
    }

    private Verification read(UUID caseId, UUID evidenceId, Delivery delivery) {
        UUID attempt = UUID.randomUUID();
        String operation = delivery == null ? "VERIFY" : "DOWNLOAD";
        byte[] plaintext = null;
        boolean admitted = false;
        try {
            // Inside the try: identity lookup failures map to 503 like other database errors.
            UUID actor = identities.current().id();
            Snapshot snapshot =
                    transaction.execute(
                            status -> loadSnapshot(attempt, actor, caseId, evidenceId, operation));
            if (snapshot == null) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            if (!"READY".equals(snapshot.state)) {
                audit.record(attempt, actor, caseId, evidenceId, operation, "NOT_READY");
                throw new ResponseStatusException(HttpStatus.CONFLICT);
            }
            if (!capacity.tryAcquire()) {
                audit.record(attempt, actor, caseId, evidenceId, operation, "BUSY");
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
            }
            admitted = true;
            Decryption decryption = decryptAndClassify(snapshot);
            // Take ownership at once so the finally below always zeroes it.
            plaintext = decryption.plaintext();
            String outcome = decryption.outcome();
            // Persist the observation and recheck policy under shared row locks before release.
            boolean allowed =
                    Boolean.TRUE.equals(
                            transaction.execute(status ->
                                    recheckBeforeRelease(
                                            attempt,
                                            actor,
                                            caseId,
                                            evidenceId,
                                            operation,
                                            delivery,
                                            outcome)));
            if (!allowed) throw new ResponseStatusException(HttpStatus.NOT_FOUND);
            if (delivery == null) return new Verification(outcome);
            if (!outcome.equals("VERIFIED")) throw new ResponseStatusException(HttpStatus.CONFLICT);
            try {
                delivery.write(snapshot.evidence.originalFilename(), plaintext);
            } catch (IOException | RuntimeException exception) {
                completion(attempt, actor, caseId, evidenceId, "DELIVERY_FAILED");
                throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
            }
            completion(attempt, actor, caseId, evidenceId, "SERVER_WRITE_COMPLETED");
            return new Verification(outcome);
        } catch (DataAccessException | TransactionException exception) {
            LOG.error("Evidence read audit or database operation failed");
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE);
        } finally {
            if (plaintext != null) Arrays.fill(plaintext, (byte) 0);
            if (admitted) capacity.release();
        }
    }

    // Runs inside the first transaction.
    private Snapshot loadSnapshot(
            UUID attempt, UUID actor, UUID caseId, UUID evidenceId, String operation) {
        if (!authorized(caseId, actor)) {
            audit.record(attempt, actor, caseId, evidenceId, operation, "DENIED");
            return null;
        }
        var rows =
                jdbc.query(
                        LOAD_SNAPSHOT,
                        (r, n) ->
                                new Snapshot(
                                        new Evidence(
                                                evidenceId,
                                                caseId,
                                                r.getObject("submitted_by", UUID.class),
                                                r.getString("original_filename"),
                                                r.getTimestamp("received_at").toInstant(),
                                                r.getLong("byte_count"),
                                                r.getString("sha256")),
                                        r.getObject("storage_id") == null
                                                ? null
                                                : new EvidenceContent(
                                                        r.getObject("storage_id", UUID.class),
                                                        r.getInt("format_version"),
                                                        r.getString("key_id"),
                                                        r.getBytes("nonce")),
                                        r.getString("state")),
                        evidenceId,
                        caseId);
        audit.record(
                attempt,
                actor,
                caseId,
                evidenceId,
                operation,
                rows.isEmpty() ? "DENIED" : "AUTHORIZED");
        return rows.isEmpty() ? null : rows.getFirst();
    }

    // Plaintext is non-null only for VERIFIED; the caller owns and zeroes it.
    private Decryption decryptAndClassify(Snapshot snapshot) {
        try {
            if (snapshot.content == null
                    || snapshot.evidence.byteCount() < 1
                    || snapshot.evidence.byteCount() > MAX_BYTES)
                throw new GeneralSecurityException("Invalid evidence metadata");
            return new Decryption(
                    "VERIFIED",
                    crypto.decrypt(
                            snapshot.evidence,
                            snapshot.content,
                            storage.read(snapshot.content.storageId(), MAX_BYTES + 32)));
        } catch (NoSuchFileException exception) {
            return new Decryption("MISSING", null);
        } catch (EvidenceCrypto.DigestMismatchException exception) {
            return new Decryption("MISMATCH", null);
        } catch (AEADBadTagException exception) {
            return new Decryption("AUTHENTICATION_FAILED", null);
        } catch (IOException | GeneralSecurityException exception) {
            return new Decryption("ERROR", null);
        }
    }

    // Runs inside the second transaction.
    private boolean recheckBeforeRelease(
            UUID attempt,
            UUID actor,
            UUID caseId,
            UUID evidenceId,
            String operation,
            Delivery delivery,
            String outcome) {
        boolean permitted = authorized(caseId, actor);
        audit.record(attempt, actor, caseId, evidenceId, operation, outcome);
        if (!permitted) audit.record(attempt, actor, caseId, evidenceId, operation, "DENIED");
        else if (delivery != null && outcome.equals("VERIFIED"))
            audit.record(attempt, actor, caseId, evidenceId, operation, "RELEASE_AUTHORIZED");
        return permitted;
    }

    private boolean authorized(UUID caseId, UUID actor) {
        return Boolean.TRUE.equals(
                jdbc.queryForObject(LOCK_READ_AUTHORIZATION, Boolean.class, caseId, actor));
    }

    private void completion(
            UUID attempt, UUID actor, UUID caseId, UUID evidenceId, String outcome) {
        try {
            audit.record(attempt, actor, caseId, evidenceId, "DOWNLOAD", outcome);
        } catch (RuntimeException exception) {
            // Bytes may already be committed. No fallback success event or claim of receipt.
            LOG.error("Evidence delivery outcome audit persistence failed");
        }
    }

    private record Snapshot(Evidence evidence, EvidenceContent content, String state) {}

    private record Decryption(String outcome, byte[] plaintext) {}
}
