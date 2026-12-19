package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import io.github.secureevidence.vault.evidence.Evidence;
import io.github.secureevidence.vault.evidence.EvidenceContent;
import io.github.secureevidence.vault.evidence.EvidenceCrypto;
import io.github.secureevidence.vault.evidence.EvidenceReadService;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import org.assertj.core.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.jdbc.CannotGetJdbcConnectionException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

class EvidenceReadIT extends IntegrationTestBase {
    private int readEvents(ReadFixture f, String outcome) {
        return runtimeJdbc.queryForObject(
                "SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id=? AND outcome=?",
                Integer.class,
                f.id,
                outcome);
    }

    @Test
    void downloadsExactAcquisitionAndVerifiesWithoutChangingEvidenceOrCustody(CapturedOutput output)
            throws Exception {
        try (var f = readable("sample.bin")) {
            var acquisition =
                    runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id);
            var custody =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.initial_custody WHERE evidence_id=?", f.id);
            var content =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.evidence_content WHERE evidence_id=?", f.id);
            byte[] original = Files.readAllBytes(objectPath(f));
            var response = download(f, f.owner);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.body()).isEqualTo(f.bytes);
            assertThat(response.headers().firstValue("Content-Type"))
                    .contains("application/octet-stream");
            assertThat(response.headers().firstValue("Cache-Control")).contains("no-store");
            assertThat(response.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
            assertThat(response.headers().firstValue("Content-Disposition"))
                    .contains("attachment; filename=\"sample.bin\"");
            var verified = verify(f, true);
            assertThat(verified.statusCode()).isEqualTo(200);
            assertThat(verified.body()).isEqualTo("{\"outcome\":\"VERIFIED\"}");
            assertThat(verified.headers().firstValue("Cache-Control")).contains("no-store");
            assertThat(readEvents(f, "AUTHORIZED")).isEqualTo(2);
            assertThat(readEvents(f, "VERIFIED")).isEqualTo(2);
            assertThat(readEvents(f, "SERVER_WRITE_COMPLETED")).isEqualTo(1);
            assertThat(runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id))
                    .isEqualTo(acquisition);
            assertThat(
                            runtimeJdbc.queryForMap(
                                    "SELECT * FROM vault.initial_custody WHERE evidence_id=?",
                                    f.id))
                    .isEqualTo(custody);
            var contentAfter =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.evidence_content WHERE evidence_id=?", f.id);
            assertThat((byte[]) contentAfter.remove("nonce"))
                    .isEqualTo((byte[]) content.remove("nonce"));
            assertThat(contentAfter).isEqualTo(content);
            assertThat(Files.readAllBytes(objectPath(f))).isEqualTo(original);
            assertThat(output.toString()).doesNotContain(EVIDENCE_KEY, LOGIN_PASSWORD, LOGIN_HASH);
        }
    }

    @Test
    void readAuthorizationDeniesMissingMembershipAdminAuditorAndCrossCase() throws Exception {
        try (var f = readable("sample.bin")) {
            for (String prefix : new String[] {"other", "admin", "auditor", "analyst"}) {
                String user = name(f.users, prefix);
                assertThat(download(f, user).statusCode()).isEqualTo(404);
                assertThat(api(f.client, user, "POST", f.path("verify"), "", true).statusCode())
                        .isEqualTo(404);
            }
            // Explicit auditor membership still carries no evidence-byte permission.
            api(
                    f.client,
                    f.owner,
                    "POST",
                    "/api/cases/" + f.caseId + "/memberships",
                    assignment(f.users.get(name(f.users, "auditor")), "AUDITOR"),
                    true);
            assertThat(download(f, name(f.users, "auditor")).statusCode()).isEqualTo(404);
            String second = create(f.client, f.owner);
            for (String op : new String[] {"download", "verify"}) {
                var response =
                        api(
                                f.client,
                                f.owner,
                                op.equals("verify") ? "POST" : "GET",
                                "/api/cases/" + second + "/evidence/" + f.id + "/" + op,
                                "",
                                true);
                assertThat(response.statusCode()).isEqualTo(404);
                assertThat(response.body()).doesNotContain("sample.bin");
            }
            assertThat(readEvents(f, "DENIED")).isEqualTo(11);
            assertThat(readEvents(f, "VERIFIED")).isZero();
        }
    }

    @Test
    void explicitAnalystCanReadAndVerifyButRevokedOrInactiveUsersCannot() throws Exception {
        try (var f = readable("sample.bin")) {
            String analyst = name(f.users, "analyst");
            UUID user = f.users.get(analyst);
            assertThat(
                            api(
                                            f.client,
                                            f.owner,
                                            "POST",
                                            "/api/cases/" + f.caseId + "/memberships",
                                            assignment(user, "ANALYST"),
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
            assertThat(download(f, analyst).body()).isEqualTo(f.bytes);
            assertThat(api(f.client, analyst, "POST", f.path("verify"), "", true).body())
                    .isEqualTo("{\"outcome\":\"VERIFIED\"}");
            migrationJdbc()
                    .update(
                            "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                            UUID.fromString(f.caseId),
                            user);
            assertThat(download(f, analyst).statusCode()).isEqualTo(404);
            migrationJdbc()
                    .update(
                            "UPDATE vault.user_identity SET active=false WHERE id=?",
                            f.users.get(f.owner));
            assertThat(download(f, f.owner).statusCode()).isEqualTo(401);
        }
    }

    @Test
    void unauthenticatedAndCsrfRejectedReadsAreAuditedWithoutTrustingCredentials()
            throws Exception {
        try (var f = readable("sample.bin")) {
            assertThat(download(f, null).statusCode()).isEqualTo(401);
            assertThat(verify(f, false).statusCode()).isEqualTo(403);
            var token = api(f.client, f.owner, "GET", "/api/auth/csrf", "", false);
            assertThat(
                            f.client
                                    .send(
                                            HttpRequest.newBuilder(uri(f.path("verify")))
                                                    .header(
                                                            "X-CSRF-TOKEN",
                                                            json(token.body(), "token"))
                                                    .POST(HttpRequest.BodyPublishers.noBody())
                                                    .build(),
                                            HttpResponse.BodyHandlers.ofString())
                                    .statusCode())
                    .isEqualTo(401);
            assertThat(readEvents(f, "HTTP_REJECTED")).isEqualTo(3);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id=? AND actor_id IS NOT NULL",
                                    Integer.class,
                                    f.id))
                    .isZero();
            assertThat(readEvents(f, "AUTHORIZED")).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"STAGING", "FAILED"})
    void onlyReadyEvidenceCanBeRead(String state) throws Exception {
        try (var f = readable("sample.bin")) {
            // Simulate pre-existing interrupted acquisitions without weakening production triggers.
            UUID id =
                    insertAcquisition(runtimeJdbc, UUID.fromString(f.caseId), f.users.get(f.owner));
            runtimeJdbc.update("INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
            if (state.equals("FAILED")) {
                runtimeJdbc.update(
                        "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'FAILED')",
                        UUID.randomUUID(),
                        id,
                        UUID.fromString(f.caseId),
                        f.users.get(f.owner));
                runtimeJdbc.update(
                        "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?",
                        id);
            }
            var target = new ReadFixture(f.client, f.owner, f.users, f.caseId, id, f.bytes);
            assertThat(download(target, f.owner).statusCode()).isEqualTo(409);
            assertThat(verify(target, true).statusCode()).isEqualTo(409);
            assertThat(readEvents(target, "NOT_READY")).isEqualTo(2);
        }
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "tag",
                "ciphertext",
                "header",
                "truncate",
                "missing",
                "wrong-key",
                "unavailable-key",
                "missing-metadata",
                "digest"
            })
    void corruptedOrUnavailableEvidenceNeverReleasesBytesAndPersistsObservation(String fault)
            throws Exception {
        try (var f = readable("sample.bin")) {
            var path = objectPath(f);
            byte[] original = Files.readAllBytes(path);
            String expected;
            switch (fault) {
                case "tag", "ciphertext", "header", "truncate" -> {
                    byte[] changed = original.clone();
                    if (fault.equals("truncate"))
                        changed = Arrays.copyOf(changed, changed.length - 1);
                    else
                        changed[
                                        fault.equals("header")
                                                ? 0
                                                : fault.equals("tag") ? changed.length - 1 : 16] ^=
                                1;
                    Files.write(path, changed);
                    expected =
                            fault.equals("tag") || fault.equals("ciphertext")
                                    ? "AUTHENTICATION_FAILED"
                                    : "ERROR";
                }
                case "missing" -> {
                    Files.delete(path);
                    expected = "MISSING";
                }
                case "wrong-key" -> {
                    // Re-encrypt the same metadata under an unrelated ephemeral key.
                    var c = readContent(f);
                    var e = readEvidence(f);
                    Files.write(
                            path,
                            new EvidenceCrypto(c.keyId(), generatedEvidenceKey())
                                    .encrypt(e, c, f.bytes));
                    expected = "AUTHENTICATION_FAILED";
                }
                case "unavailable-key" -> {
                    migrationJdbc()
                            .update(
                                    "UPDATE vault.evidence_content SET key_id='unavailable-version' WHERE evidence_id=?",
                                    f.id);
                    expected = "ERROR";
                }
                case "missing-metadata" -> {
                    migrationJdbc()
                            .update("DELETE FROM vault.evidence_content WHERE evidence_id=?", f.id);
                    expected = "ERROR";
                }
                case "digest" -> {
                    // A valid GCM object with the original AAD but different plaintext
                    // exercises the independent hash check (changing DB hash alone breaks AAD).
                    Files.write(path, validTagWithWrongPlaintext(f));
                    expected = "MISMATCH";
                }
                default -> throw new AssertionError(fault);
            }
            var response = download(f, f.owner);
            assertThat(response.statusCode()).isEqualTo(409);
            assertThat(response.headers().firstValue("Content-Disposition")).isEmpty();
            var result = verify(f, true);
            assertThat(result.statusCode()).isEqualTo(200);
            assertThat(result.body()).isEqualTo("{\"outcome\":\"" + expected + "\"}");
            assertThat(readEvents(f, expected)).isEqualTo(2);
            assertThat(readEvents(f, "RELEASE_AUTHORIZED")).isZero();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    String.class,
                                    f.id))
                    .isEqualTo("READY");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT custodian_id FROM vault.initial_custody WHERE evidence_id=?",
                                    UUID.class,
                                    f.id))
                    .isEqualTo(f.users.get(f.owner));
        }
    }

    private EvidenceContent readContent(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT * FROM vault.evidence_content WHERE evidence_id=?",
                (r, n) ->
                        new EvidenceContent(
                                r.getObject("storage_id", UUID.class),
                                r.getInt("format_version"),
                                r.getString("key_id"),
                                r.getBytes("nonce")),
                f.id);
    }

    private Evidence readEvidence(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT * FROM vault.evidence WHERE id=?",
                (r, n) ->
                        new Evidence(
                                f.id,
                                UUID.fromString(f.caseId),
                                r.getObject("submitted_by", UUID.class),
                                r.getString("original_filename"),
                                r.getTimestamp("received_at").toInstant(),
                                r.getLong("byte_count"),
                                r.getString("sha256")),
                f.id);
    }

    private byte[] validTagWithWrongPlaintext(ReadFixture f) throws Exception {
        var e = readEvidence(f);
        var c = readContent(f);
        var aad = new ByteArrayOutputStream();
        var out = new DataOutputStream(aad);
        out.writeInt(1);
        for (String field :
                List.of(
                        e.id().toString(),
                        e.caseId().toString(),
                        e.submittedBy().toString(),
                        e.originalFilename(),
                        e.receivedAt().toString(),
                        e.sha256(),
                        c.storageId().toString(),
                        c.keyId())) {
            byte[] encoded = field.getBytes(StandardCharsets.UTF_8);
            out.writeInt(encoded.length);
            out.write(encoded);
        }
        out.writeLong(e.byteCount());
        out.write(c.nonce());
        out.flush();
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                Cipher.ENCRYPT_MODE,
                new SecretKeySpec(Base64.getDecoder().decode(EVIDENCE_KEY), "AES"),
                new GCMParameterSpec(128, c.nonce()));
        cipher.updateAAD(aad.toByteArray());
        byte[] wrong = f.bytes.clone();
        wrong[0] ^= 1;
        return ByteBuffer.allocate(wrong.length + 32)
                .put(new byte[] {'E', 'V', 0, 1})
                .put(c.nonce())
                .put(cipher.doFinal(wrong))
                .array();
    }

    @Test
    void dangerousDisplayFilenameCannotInjectOrChangeDownloadDisposition() throws Exception {
        try (var f = readable("odd\";evil=<script>.html")) {
            var response = download(f, f.owner);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(response.headers().firstValue("Content-Disposition"))
                    .contains("attachment; filename=\"odd__evil__script_.html\"");
            assertThat(response.body()).isEqualTo(f.bytes);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"download", "verify"})
    void initialReadPolicyReloadPoolExhaustionFailsClosed(String operation, CapturedOutput output)
            throws Exception {
        try (var f = readable("sample.bin")) {
            var before = new LinkedHashMap<String, List<String>>();
            for (String table :
                    List.of(
                            "evidence",
                            "evidence_content",
                            "evidence_ingestion",
                            "initial_custody",
                            "evidence_event",
                            "evidence_read_event")) {
                String column = table.equals("evidence") ? "id" : "evidence_id";
                before.put(
                        table,
                        runtimeJdbc.queryForList(
                                "SELECT row_to_json(t)::text FROM vault."
                                        + table
                                        + " t WHERE "
                                        + column
                                        + "=? ORDER BY 1",
                                String.class,
                                f.id));
            }
            var path = objectPath(f);
            byte[] ciphertext = Files.readAllBytes(path);
            var pool = context.getBean(DataSource.class).unwrap(HikariDataSource.class);
            assertThat(pool.getMaximumPoolSize()).isEqualTo(2);
            assertThat(pool.getConnectionTimeout()).isEqualTo(3000);
            var failures = new AtomicInteger();
            // Authentication uses the real DB first. Only the subsequent service policy
            // reload holds both connections, forcing a real, bounded acquisition timeout.
            Mockito.doAnswer(
                            invocation -> {
                                var authentication =
                                        SecurityContextHolder.getContext().getAuthentication();
                                assertThat(authentication.isAuthenticated()).isTrue();
                                assertThat(authentication.getName()).isEqualTo(f.owner);
                                assertThat(
                                                TransactionSynchronizationManager
                                                        .isActualTransactionActive())
                                        .isFalse();
                                try (var first = pool.getConnection();
                                        var second = pool.getConnection()) {
                                    assertThat(pool.getHikariPoolMXBean().getActiveConnections())
                                            .isEqualTo(2);
                                    try {
                                        return invocation.callRealMethod();
                                    } catch (CannotGetJdbcConnectionException exception) {
                                        failures.incrementAndGet();
                                        throw exception;
                                    }
                                }
                            })
                    .when(identities)
                    .current();
            Mockito.clearInvocations(evidenceStorage, evidenceCrypto);
            var delivery = Mockito.mock(EvidenceReadService.Delivery.class);
            try {
                var token = api(f.client, f.owner, "GET", "/api/auth/csrf", "", false);
                var request =
                        HttpRequest.newBuilder(uri(f.path(operation)))
                                .timeout(Duration.ofSeconds(15))
                                .header("Authorization", auth(f.owner, LOGIN_PASSWORD));
                if (operation.equals("verify"))
                    request.header("X-CSRF-TOKEN", json(token.body(), "token"))
                            .POST(HttpRequest.BodyPublishers.noBody());
                else request.GET();
                var response = f.client.send(request.build(), HttpResponse.BodyHandlers.ofString());
                assertThat(response.statusCode()).isEqualTo(503);
                assertThat(response.headers().firstValue("Content-Disposition")).isEmpty();
                assertThat(response.body())
                        .doesNotContain(
                                new String(f.bytes, StandardCharsets.ISO_8859_1),
                                "VERIFIED",
                                EVIDENCE_KEY,
                                LOGIN_PASSWORD,
                                LOGIN_HASH);
                var reads = context.getBean(EvidenceReadService.class);
                asUser(
                        f.owner,
                        () ->
                                Assertions.assertThatThrownBy(
                                                () -> {
                                                    if (operation.equals("download"))
                                                        reads.download(
                                                                UUID.fromString(f.caseId),
                                                                f.id,
                                                                delivery);
                                                    else
                                                        reads.verify(
                                                                UUID.fromString(f.caseId), f.id);
                                                })
                                        .isInstanceOfSatisfying(
                                                ResponseStatusException.class,
                                                exception ->
                                                        assertThat(
                                                                        exception
                                                                                .getStatusCode()
                                                                                .value())
                                                                .isEqualTo(503)));
                assertThat(failures.get()).isEqualTo(2);
                Mockito.verifyNoInteractions(delivery, evidenceStorage, evidenceCrypto);
                assertThat(output.toString())
                        .contains("Evidence read audit or database operation failed")
                        .doesNotContain(
                                EVIDENCE_KEY,
                                LOGIN_PASSWORD,
                                LOGIN_HASH,
                                RUNTIME_PASSWORD,
                                MIGRATION_PASSWORD);
            } finally {
                Mockito.reset(identities);
            }
            for (var entry : before.entrySet()) {
                String column = entry.getKey().equals("evidence") ? "id" : "evidence_id";
                assertThat(
                                runtimeJdbc.queryForList(
                                        "SELECT row_to_json(t)::text FROM vault."
                                                + entry.getKey()
                                                + " t WHERE "
                                                + column
                                                + "=? ORDER BY 1",
                                        String.class,
                                        f.id))
                        .isEqualTo(entry.getValue());
            }
            assertThat(Files.readAllBytes(path)).isEqualTo(ciphertext);
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
            assertThat(verify(f, true).body()).isEqualTo("{\"outcome\":\"VERIFIED\"}");
        }
    }

    @Test
    void requiredReadAuditFailurePreventsReleaseAndVerificationAcknowledgment() throws Exception {
        try (var f = readable("sample.bin")) {
            migrationJdbc().execute("REVOKE INSERT ON vault.evidence_read_event FROM runtime_test");
            try {
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
                assertThat(verify(f, true).statusCode()).isEqualTo(503);
                assertThat(download(f, name(f.users, "other")).statusCode()).isEqualTo(503);
                assertThat(download(f, null).statusCode()).isEqualTo(401);
                assertThat(readEvents(f, "AUTHORIZED")).isZero();
            } finally {
                migrationJdbc()
                        .execute("GRANT INSERT ON vault.evidence_read_event TO runtime_test");
            }
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
            Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "DELETE FROM vault.evidence_read_event WHERE evidence_id=?",
                                    f.id))
                    .isInstanceOf(DataAccessException.class);
            Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "UPDATE vault.evidence_read_event SET outcome='VERIFIED' WHERE evidence_id=?",
                                    f.id))
                    .isInstanceOf(DataAccessException.class);
        }
    }

    @Test
    void revocationAfterDecryptionBlocksReleaseAndAuditsDenial() throws Exception {
        try (var f = readable("sample.bin")) {
            Mockito.doAnswer(
                            invocation -> {
                                var result = invocation.callRealMethod();
                                migrationJdbc()
                                        .update(
                                                "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                                                UUID.fromString(f.caseId),
                                                f.users.get(f.owner));
                                return result;
                            })
                    .when(evidenceStorage)
                    .read(ArgumentMatchers.any(), ArgumentMatchers.anyInt());
            try {
                assertThat(download(f, f.owner).statusCode()).isEqualTo(404);
            } finally {
                Mockito.reset(evidenceStorage);
            }
            assertThat(readEvents(f, "VERIFIED")).isEqualTo(1);
            assertThat(readEvents(f, "DENIED")).isEqualTo(1);
            assertThat(readEvents(f, "RELEASE_AUTHORIZED")).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"database", "release"})
    void finalReadAuditFailureRollsBackObservationAndReleaseAuthorization(String failure)
            throws Exception {
        try (var f = readable("sample.bin")) {
            if (failure.equals("database")) {
                Mockito.doAnswer(
                                invocation -> {
                                    var result = invocation.callRealMethod();
                                    migrationJdbc()
                                            .execute(
                                                    "REVOKE INSERT ON vault.evidence_read_event FROM runtime_test");
                                    return result;
                                })
                        .when(evidenceStorage)
                        .read(ArgumentMatchers.any(), ArgumentMatchers.anyInt());
            } else {
                Mockito.doAnswer(
                                invocation -> {
                                    Object[] parameters =
                                            (Object[]) invocation.getRawArguments()[1];
                                    if (Arrays.asList(parameters).contains("RELEASE_AUTHORIZED"))
                                        throw new DataAccessResourceFailureException(
                                                "Synthetic release audit failure");
                                    return invocation.callRealMethod();
                                })
                        .when(runtimeJdbc)
                        .update(
                                ArgumentMatchers.startsWith(
                                        "INSERT INTO vault.evidence_read_event"),
                                ArgumentMatchers.any(Object[].class));
            }
            try {
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
                assertThat(readEvents(f, "AUTHORIZED")).isEqualTo(1);
                assertThat(readEvents(f, "VERIFIED")).isZero();
                assertThat(readEvents(f, "RELEASE_AUTHORIZED")).isZero();
            } finally {
                Mockito.reset(evidenceStorage, runtimeJdbc);
                migrationJdbc()
                        .execute("GRANT INSERT ON vault.evidence_read_event TO runtime_test");
            }
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
        }
    }

    @Test
    void readServiceRejectsAmbientTransactionsAndUnauthenticatedCalls() {
        var service = context.getBean(EvidenceReadService.class);
        Assertions.assertThatThrownBy(() -> service.verify(UUID.randomUUID(), UUID.randomUUID()))
                .isInstanceOf(AccessDeniedException.class);
        var transaction = new TransactionTemplate(transactionManager);
        Assertions.assertThatThrownBy(() ->
                        transaction.execute(
                                status -> service.verify(UUID.randomUUID(), UUID.randomUUID())))
                .isInstanceOf(IllegalTransactionStateException.class);
    }

    @Test
    void concurrentDownloadAndVerificationAreBoundedThroughDeliveryAndUseTwoConnectionPool()
            throws Exception {
        try (var f = readable("sample.bin");
                var verificationClient = browser();
                var workers = Executors.newFixedThreadPool(2)) {
            // Independent clients must not race cookie/CSRF session updates while testing read
            // admission.
            var verificationFixture =
                    new ReadFixture(verificationClient, f.owner, f.users, f.caseId, f.id, f.bytes);
            var entered = new CountDownLatch(2);
            var release = new CountDownLatch(1);
            Mockito.doAnswer(
                            invocation -> {
                                entered.countDown();
                                if (!release.await(15, TimeUnit.SECONDS))
                                    throw new AssertionError("Read release timeout");
                                return invocation.callRealMethod();
                            })
                    .when(evidenceStorage)
                    .read(ArgumentMatchers.any(), ArgumentMatchers.anyInt());
            var first = workers.submit(() -> download(f, f.owner));
            var second = workers.submit(() -> verify(verificationFixture, true));
            try {
                boolean bothEntered = entered.await(15, TimeUnit.SECONDS);
                if (!bothEntered) {
                    if (first.isDone())
                        assertThat(first.get().statusCode())
                                .as("download before read barrier")
                                .isEqualTo(200);
                    if (second.isDone())
                        assertThat(second.get().statusCode())
                                .as("verification before read barrier")
                                .isEqualTo(200);
                }
                assertThat(bothEntered).isTrue();
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
            } finally {
                release.countDown();
            }
            try {
                assertThat(first.get(15, TimeUnit.SECONDS).body()).isEqualTo(f.bytes);
                assertThat(second.get(15, TimeUnit.SECONDS).body())
                        .isEqualTo("{\"outcome\":\"VERIFIED\"}");
            } finally {
                Mockito.reset(evidenceStorage);
            }
            var service = context.getBean(EvidenceReadService.class);
            var delivering = new CountDownLatch(2);
            var finish = new CountDownLatch(1);
            Runnable slow =
                    () ->
                            asUser(
                                    f.owner,
                                    () ->
                                            service.download(
                                                    UUID.fromString(f.caseId),
                                                    f.id,
                                                    (filename, bytes) -> {
                                                        delivering.countDown();
                                                        try {
                                                            if (!finish.await(15, TimeUnit.SECONDS))
                                                                throw new IOException();
                                                        } catch (InterruptedException exception) {
                                                            Thread.currentThread().interrupt();
                                                            throw new IOException();
                                                        }
                                                    }));
            var a = workers.submit(slow);
            var b = workers.submit(slow);
            try {
                assertThat(delivering.await(15, TimeUnit.SECONDS)).isTrue();
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
            } finally {
                finish.countDown();
            }
            a.get(15, TimeUnit.SECONDS);
            b.get(15, TimeUnit.SECONDS);
        } finally {
            Mockito.reset(evidenceStorage);
        }
    }

    @Test
    void failedDeliveryAndPostReleaseAuditFailureAreNeverMisreported(CapturedOutput output)
            throws Exception {
        try (var f = readable("sample.bin")) {
            var service = context.getBean(EvidenceReadService.class);
            asUser(
                    f.owner,
                    () ->
                            Assertions.assertThatThrownBy(() ->
                                            service.download(
                                                    UUID.fromString(f.caseId),
                                                    f.id,
                                                    (filename, bytes) -> {
                                                        throw new IOException();
                                                    }))
                                    .isInstanceOf(ResponseStatusException.class));
            assertThat(readEvents(f, "DELIVERY_FAILED")).isEqualTo(1);
            assertThat(readEvents(f, "SERVER_WRITE_COMPLETED")).isZero();
            asUser(
                    f.owner,
                    () ->
                            service.download(
                                    UUID.fromString(f.caseId),
                                    f.id,
                                    (filename, bytes) ->
                                            migrationJdbc()
                                                    .execute(
                                                            "REVOKE INSERT ON vault.evidence_read_event FROM runtime_test")));
            try {
                assertThat(output.toString())
                        .contains("Evidence delivery outcome audit persistence failed");
                assertThat(readEvents(f, "SERVER_WRITE_COMPLETED")).isZero();
            } finally {
                migrationJdbc()
                        .execute("GRANT INSERT ON vault.evidence_read_event TO runtime_test");
            }
        }
    }
}
