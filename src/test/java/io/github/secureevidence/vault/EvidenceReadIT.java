package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class EvidenceReadIT extends IntegrationTestBase {
    private int readEvents(ReadFixture f, String outcome) {
        return runtimeJdbc.queryForObject(
                "SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id=? AND outcome=?",
                Integer.class,
                f.id,
                outcome);
    }

    @Test
    void downloadsExactAcquisitionAndVerifiesWithoutChangingEvidenceOrCustody(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        try (var f = readable("sample.bin")) {
            var acquisition =
                    runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id);
            var custody =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.initial_custody WHERE evidence_id=?", f.id);
            var content =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.evidence_content WHERE evidence_id=?", f.id);
            byte[] original = java.nio.file.Files.readAllBytes(objectPath(f));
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
            assertThat(java.nio.file.Files.readAllBytes(objectPath(f))).isEqualTo(original);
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

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"STAGING", "FAILED"})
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

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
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
            byte[] original = java.nio.file.Files.readAllBytes(path);
            String expected;
            switch (fault) {
                case "tag", "ciphertext", "header", "truncate" -> {
                    byte[] changed = original.clone();
                    if (fault.equals("truncate"))
                        changed = java.util.Arrays.copyOf(changed, changed.length - 1);
                    else
                        changed[
                                        fault.equals("header")
                                                ? 0
                                                : fault.equals("tag") ? changed.length - 1 : 16] ^=
                                1;
                    java.nio.file.Files.write(path, changed);
                    expected =
                            fault.equals("tag") || fault.equals("ciphertext")
                                    ? "AUTHENTICATION_FAILED"
                                    : "ERROR";
                }
                case "missing" -> {
                    java.nio.file.Files.delete(path);
                    expected = "MISSING";
                }
                case "wrong-key" -> {
                    // Re-encrypt the same metadata under an unrelated ephemeral key.
                    var c = readContent(f);
                    var e = readEvidence(f);
                    java.nio.file.Files.write(
                            path,
                            new io.github.secureevidence.vault.evidence.EvidenceCrypto(
                                            c.keyId(), generatedEvidenceKey())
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
                    java.nio.file.Files.write(path, validTagWithWrongPlaintext(f));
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

    private io.github.secureevidence.vault.evidence.EvidenceContent readContent(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT * FROM vault.evidence_content WHERE evidence_id=?",
                (r, n) ->
                        new io.github.secureevidence.vault.evidence.EvidenceContent(
                                r.getObject("storage_id", UUID.class),
                                r.getInt("format_version"),
                                r.getString("key_id"),
                                r.getBytes("nonce")),
                f.id);
    }

    private io.github.secureevidence.vault.evidence.Evidence readEvidence(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT * FROM vault.evidence WHERE id=?",
                (r, n) ->
                        new io.github.secureevidence.vault.evidence.Evidence(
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
        var aad = new java.io.ByteArrayOutputStream();
        var out = new java.io.DataOutputStream(aad);
        out.writeInt(1);
        for (String field :
                java.util.List.of(
                        e.id().toString(),
                        e.caseId().toString(),
                        e.submittedBy().toString(),
                        e.originalFilename(),
                        e.receivedAt().toString(),
                        e.sha256(),
                        c.storageId().toString(),
                        c.keyId())) {
            byte[] encoded = field.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            out.writeInt(encoded.length);
            out.write(encoded);
        }
        out.writeLong(e.byteCount());
        out.write(c.nonce());
        out.flush();
        var cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(
                javax.crypto.Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(
                        java.util.Base64.getDecoder().decode(EVIDENCE_KEY), "AES"),
                new javax.crypto.spec.GCMParameterSpec(128, c.nonce()));
        cipher.updateAAD(aad.toByteArray());
        byte[] wrong = f.bytes.clone();
        wrong[0] ^= 1;
        return java.nio.ByteBuffer.allocate(wrong.length + 32)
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

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"download", "verify"})
    void initialReadPolicyReloadPoolExhaustionFailsClosed(
            String operation, org.springframework.boot.test.system.CapturedOutput output)
            throws Exception {
        try (var f = readable("sample.bin")) {
            var before = new java.util.LinkedHashMap<String, java.util.List<String>>();
            for (String table :
                    java.util.List.of(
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
            byte[] ciphertext = java.nio.file.Files.readAllBytes(path);
            var pool =
                    context.getBean(DataSource.class)
                            .unwrap(com.zaxxer.hikari.HikariDataSource.class);
            assertThat(pool.getMaximumPoolSize()).isEqualTo(2);
            assertThat(pool.getConnectionTimeout()).isEqualTo(3000);
            var failures = new java.util.concurrent.atomic.AtomicInteger();
            // Authentication uses the real DB first. Only the subsequent service policy
            // reload holds both connections, forcing a real, bounded acquisition timeout.
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                var authentication =
                                        org.springframework.security.core.context
                                                .SecurityContextHolder.getContext()
                                                .getAuthentication();
                                assertThat(authentication.isAuthenticated()).isTrue();
                                assertThat(authentication.getName()).isEqualTo(f.owner);
                                assertThat(
                                                org.springframework.transaction.support
                                                        .TransactionSynchronizationManager
                                                        .isActualTransactionActive())
                                        .isFalse();
                                try (var first = pool.getConnection();
                                        var second = pool.getConnection()) {
                                    assertThat(pool.getHikariPoolMXBean().getActiveConnections())
                                            .isEqualTo(2);
                                    try {
                                        return invocation.callRealMethod();
                                    } catch (
                                            org.springframework.jdbc
                                                            .CannotGetJdbcConnectionException
                                                    exception) {
                                        failures.incrementAndGet();
                                        throw exception;
                                    }
                                }
                            })
                    .when(identities)
                    .current();
            org.mockito.Mockito.clearInvocations(evidenceStorage, evidenceCrypto);
            var delivery =
                    org.mockito.Mockito.mock(
                            io.github.secureevidence.vault.evidence.EvidenceReadService.Delivery
                                    .class);
            try {
                var token = api(f.client, f.owner, "GET", "/api/auth/csrf", "", false);
                var request =
                        HttpRequest.newBuilder(uri(f.path(operation)))
                                .timeout(java.time.Duration.ofSeconds(15))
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
                                new String(f.bytes, java.nio.charset.StandardCharsets.ISO_8859_1),
                                "VERIFIED",
                                EVIDENCE_KEY,
                                LOGIN_PASSWORD,
                                LOGIN_HASH);
                var reads =
                        context.getBean(
                                io.github.secureevidence.vault.evidence.EvidenceReadService.class);
                asUser(
                        f.owner,
                        () ->
                                org.assertj.core.api.Assertions.assertThatThrownBy(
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
                                                org.springframework.web.server
                                                        .ResponseStatusException.class,
                                                exception ->
                                                        assertThat(
                                                                        exception
                                                                                .getStatusCode()
                                                                                .value())
                                                                .isEqualTo(503)));
                assertThat(failures.get()).isEqualTo(2);
                org.mockito.Mockito.verifyNoInteractions(delivery, evidenceStorage, evidenceCrypto);
                assertThat(output.toString())
                        .contains("Evidence read audit or database operation failed")
                        .doesNotContain(
                                EVIDENCE_KEY,
                                LOGIN_PASSWORD,
                                LOGIN_HASH,
                                RUNTIME_PASSWORD,
                                MIGRATION_PASSWORD);
            } finally {
                org.mockito.Mockito.reset(identities);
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
            assertThat(java.nio.file.Files.readAllBytes(path)).isEqualTo(ciphertext);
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
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "DELETE FROM vault.evidence_read_event WHERE evidence_id=?",
                                    f.id))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "UPDATE vault.evidence_read_event SET outcome='VERIFIED' WHERE evidence_id=?",
                                    f.id))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
        }
    }

    @Test
    void revocationAfterDecryptionBlocksReleaseAndAuditsDenial() throws Exception {
        try (var f = readable("sample.bin")) {
            org.mockito.Mockito.doAnswer(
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
                    .read(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.anyInt());
            try {
                assertThat(download(f, f.owner).statusCode()).isEqualTo(404);
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
            assertThat(readEvents(f, "VERIFIED")).isEqualTo(1);
            assertThat(readEvents(f, "DENIED")).isEqualTo(1);
            assertThat(readEvents(f, "RELEASE_AUTHORIZED")).isZero();
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"database", "release"})
    void finalReadAuditFailureRollsBackObservationAndReleaseAuthorization(String failure)
            throws Exception {
        try (var f = readable("sample.bin")) {
            if (failure.equals("database")) {
                org.mockito.Mockito.doAnswer(
                                invocation -> {
                                    var result = invocation.callRealMethod();
                                    migrationJdbc()
                                            .execute(
                                                    "REVOKE INSERT ON vault.evidence_read_event FROM runtime_test");
                                    return result;
                                })
                        .when(evidenceStorage)
                        .read(
                                org.mockito.ArgumentMatchers.any(),
                                org.mockito.ArgumentMatchers.anyInt());
            } else {
                org.mockito.Mockito.doAnswer(
                                invocation -> {
                                    Object[] parameters =
                                            (Object[]) invocation.getRawArguments()[1];
                                    if (java.util.Arrays.asList(parameters)
                                            .contains("RELEASE_AUTHORIZED"))
                                        throw new org.springframework.dao
                                                .DataAccessResourceFailureException(
                                                "Synthetic release audit failure");
                                    return invocation.callRealMethod();
                                })
                        .when(runtimeJdbc)
                        .update(
                                org.mockito.ArgumentMatchers.startsWith(
                                        "INSERT INTO vault.evidence_read_event"),
                                org.mockito.ArgumentMatchers.any(Object[].class));
            }
            try {
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
                assertThat(readEvents(f, "AUTHORIZED")).isEqualTo(1);
                assertThat(readEvents(f, "VERIFIED")).isZero();
                assertThat(readEvents(f, "RELEASE_AUTHORIZED")).isZero();
            } finally {
                org.mockito.Mockito.reset(evidenceStorage, runtimeJdbc);
                migrationJdbc()
                        .execute("GRANT INSERT ON vault.evidence_read_event TO runtime_test");
            }
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
        }
    }

    @Test
    void readServiceRejectsAmbientTransactionsAndUnauthenticatedCalls() {
        var service =
                context.getBean(io.github.secureevidence.vault.evidence.EvidenceReadService.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.verify(UUID.randomUUID(), UUID.randomUUID()))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        var transaction =
                new org.springframework.transaction.support.TransactionTemplate(transactionManager);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        transaction.execute(
                                status -> service.verify(UUID.randomUUID(), UUID.randomUUID())))
                .isInstanceOf(
                        org.springframework.transaction.IllegalTransactionStateException.class);
    }

    @Test
    void concurrentDownloadAndVerificationAreBoundedThroughDeliveryAndUseTwoConnectionPool()
            throws Exception {
        try (var f = readable("sample.bin");
                var verificationClient = browser();
                var workers = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            // Independent clients must not race cookie/CSRF session updates while testing read
            // admission.
            var verificationFixture =
                    new ReadFixture(verificationClient, f.owner, f.users, f.caseId, f.id, f.bytes);
            var entered = new java.util.concurrent.CountDownLatch(2);
            var release = new java.util.concurrent.CountDownLatch(1);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                entered.countDown();
                                if (!release.await(15, java.util.concurrent.TimeUnit.SECONDS))
                                    throw new AssertionError("Read release timeout");
                                return invocation.callRealMethod();
                            })
                    .when(evidenceStorage)
                    .read(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.anyInt());
            var first = workers.submit(() -> download(f, f.owner));
            var second = workers.submit(() -> verify(verificationFixture, true));
            try {
                boolean bothEntered = entered.await(15, java.util.concurrent.TimeUnit.SECONDS);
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
                assertThat(first.get(15, java.util.concurrent.TimeUnit.SECONDS).body())
                        .isEqualTo(f.bytes);
                assertThat(second.get(15, java.util.concurrent.TimeUnit.SECONDS).body())
                        .isEqualTo("{\"outcome\":\"VERIFIED\"}");
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
            var service =
                    context.getBean(
                            io.github.secureevidence.vault.evidence.EvidenceReadService.class);
            var delivering = new java.util.concurrent.CountDownLatch(2);
            var finish = new java.util.concurrent.CountDownLatch(1);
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
                                                            if (!finish.await(
                                                                    15,
                                                                    java.util.concurrent.TimeUnit
                                                                            .SECONDS))
                                                                throw new java.io.IOException();
                                                        } catch (InterruptedException exception) {
                                                            Thread.currentThread().interrupt();
                                                            throw new java.io.IOException();
                                                        }
                                                    }));
            var a = workers.submit(slow);
            var b = workers.submit(slow);
            try {
                assertThat(delivering.await(15, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                assertThat(download(f, f.owner).statusCode()).isEqualTo(503);
            } finally {
                finish.countDown();
            }
            a.get(15, java.util.concurrent.TimeUnit.SECONDS);
            b.get(15, java.util.concurrent.TimeUnit.SECONDS);
        } finally {
            org.mockito.Mockito.reset(evidenceStorage);
        }
    }

    @Test
    void failedDeliveryAndPostReleaseAuditFailureAreNeverMisreported(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        try (var f = readable("sample.bin")) {
            var service =
                    context.getBean(
                            io.github.secureevidence.vault.evidence.EvidenceReadService.class);
            asUser(
                    f.owner,
                    () ->
                            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                            service.download(
                                                    UUID.fromString(f.caseId),
                                                    f.id,
                                                    (filename, bytes) -> {
                                                        throw new java.io.IOException();
                                                    }))
                                    .isInstanceOf(
                                            org.springframework.web.server.ResponseStatusException
                                                    .class));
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
