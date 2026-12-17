package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class EvidenceIngestionIT extends IntegrationTestBase {
    @Test
    void authorizedIngestionPersistsHashCiphertextCustodyAndAudit(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        byte[] bytes = "abc".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        try (var client = browser()) {
            String caseId = create(client, owner);
            UUID retry = UUID.randomUUID();
            var response = upload(client, owner, caseId, "original.bin", retry, bytes, true);
            assertThat(response.statusCode()).isEqualTo(201);
            UUID id = UUID.fromString(json(response.body(), "id"));
            assertThat(json(response.body(), "sha256"))
                    .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
            assertThat(json(response.body(), "submittedBy")).isEqualTo(users.get(owner).toString());
            assertThat(json(response.body(), "caseId")).isEqualTo(caseId);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    String.class,
                                    id))
                    .isEqualTo("READY");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT custodian_id FROM vault.initial_custody WHERE evidence_id=?",
                                    UUID.class,
                                    id))
                    .isEqualTo(users.get(owner));
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_event WHERE evidence_id=? AND actor_id=? AND case_id=? AND outcome IN ('STAGING','READY') AND recorded_at IS NOT NULL",
                                    Integer.class,
                                    id,
                                    users.get(owner),
                                    UUID.fromString(caseId)))
                    .isEqualTo(2);
            var row =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.evidence_content WHERE evidence_id=?", id);
            var content =
                    new io.github.secureevidence.vault.evidence.EvidenceContent(
                            (UUID) row.get("storage_id"),
                            1,
                            (String) row.get("key_id"),
                            (byte[]) row.get("nonce"));
            var evidence =
                    new io.github.secureevidence.vault.evidence.Evidence(
                            id,
                            UUID.fromString(caseId),
                            users.get(owner),
                            "original.bin",
                            java.time.Instant.parse(json(response.body(), "receivedAt")),
                            3,
                            json(response.body(), "sha256"));
            byte[] ciphertext = evidenceStorage.read(content.storageId(), 1056);
            assertThat(ciphertext).hasSize(35).isNotEqualTo(bytes);
            assertThat(
                            context.getBean(
                                            io.github.secureevidence.vault.evidence.EvidenceCrypto
                                                    .class)
                                    .decrypt(evidence, content, ciphertext))
                    .isEqualTo(bytes);
            var replay = upload(client, owner, caseId, "original.bin", retry, bytes, true);
            assertThat(replay.statusCode()).isEqualTo(201);
            assertThat(json(replay.body(), "id")).isEqualTo(id.toString());
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            caseId,
                                            "original.bin",
                                            retry,
                                            new byte[] {4},
                                            true)
                                    .statusCode())
                    .isEqualTo(409);
            var separate =
                    upload(client, owner, caseId, "original.bin", UUID.randomUUID(), bytes, true);
            assertThat(separate.statusCode()).isEqualTo(201);
            assertThat(json(separate.body(), "id")).isNotEqualTo(id.toString());
            assertThat(output.toString()).doesNotContain(EVIDENCE_KEY, LOGIN_PASSWORD, LOGIN_HASH);
        }
    }

    @Test
    void uploadRequiresAuthenticationCsrfAndCaseScopedInvestigatorGrant() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator"),
                other = name(users, "other"),
                analyst = name(users, "analyst");
        try (var client = browser()) {
            String first = create(client, owner), second = create(client, other);
            assertThat(
                            upload(
                                            client,
                                            null,
                                            first,
                                            "file.bin",
                                            UUID.randomUUID(),
                                            new byte[] {1},
                                            false)
                                    .statusCode())
                    .isIn(401, 403);
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            first,
                                            "file.bin",
                                            UUID.randomUUID(),
                                            new byte[] {1},
                                            false)
                                    .statusCode())
                    .isEqualTo(403);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + first + "/memberships",
                                            assignment(users.get(analyst), "ANALYST"),
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
            for (String user :
                    new String[] {other, analyst, name(users, "admin"), name(users, "auditor")})
                assertThat(
                                upload(
                                                client,
                                                user,
                                                first,
                                                "file.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(404);
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            second,
                                            "file.bin",
                                            UUID.randomUUID(),
                                            new byte[] {1},
                                            true)
                                    .statusCode())
                    .isEqualTo(404);
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            UUID.randomUUID().toString(),
                                            "file.bin",
                                            UUID.randomUUID(),
                                            new byte[] {1},
                                            true)
                                    .statusCode())
                    .isEqualTo(404);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id IN (?,?)",
                                    Integer.class,
                                    UUID.fromString(first),
                                    UUID.fromString(second)))
                    .isZero();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='EVIDENCE_INGEST_DENIED'",
                                    Integer.class,
                                    UUID.fromString(first)))
                    .isEqualTo(4);
        }
    }

    @Test
    void rejectsMaliciousFilenamesEmptyAndOversizedBodies() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String id = create(client, owner);
            for (String filename :
                    new String[] {
                        "../file.bin", "..\\file.bin", "C:payload.bin", ".", "..", "x".repeat(201)
                    })
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                id,
                                                filename,
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .as(filename)
                        .isEqualTo(400);
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            id,
                                            "sample.bin",
                                            UUID.randomUUID(),
                                            new byte[0],
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            id,
                                            "sample.bin",
                                            UUID.randomUUID(),
                                            new byte[1025],
                                            true)
                                    .statusCode())
                    .isEqualTo(413);
            asUser(
                    owner,
                    () -> {
                        var service =
                                context.getBean(
                                        io.github.secureevidence.vault.evidence
                                                .EvidenceIngestionService.class);
                        for (String filename : new String[] {"", " ", "bad\u0000file", "bad\nfile"})
                            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                            service.ingest(
                                                    UUID.fromString(id),
                                                    UUID.randomUUID(),
                                                    filename,
                                                    new java.io.ByteArrayInputStream(
                                                            new byte[] {1})))
                                    .isInstanceOf(
                                            org.springframework.web.server.ResponseStatusException
                                                    .class);
                    });
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isZero();
        }
    }

    @Test
    void filesystemFailureNeverPublishesAndCleansEncryptedPartialObject() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String id = create(client, owner);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                invocation.callRealMethod();
                                throw new java.io.IOException("synthetic write failure");
                            })
                    .when(evidenceStorage)
                    .write(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any());
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                id,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1, 2},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
            assertFailedIngestion(UUID.fromString(id));
        }
    }

    private void assertFailedIngestion(UUID caseId) {
        var rows =
                runtimeJdbc.queryForList(
                        "SELECT e.id,i.state,c.storage_id FROM vault.evidence e JOIN vault.evidence_ingestion i ON i.evidence_id=e.id JOIN vault.evidence_content c ON c.evidence_id=e.id WHERE e.case_id=?",
                        caseId);
        assertThat(rows).hasSize(1);
        var row = rows.getFirst();
        assertThat(row.get("state")).isEqualTo("FAILED");
        assertThat(
                        java.nio.file.Files.exists(
                                EVIDENCE_STORAGE.resolve(row.get("storage_id") + ".ev1")))
                .isFalse();
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.evidence_event WHERE evidence_id=? AND outcome='FAILED'",
                                Integer.class,
                                row.get("id")))
                .isEqualTo(1);
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.initial_custody WHERE evidence_id=?",
                                Integer.class,
                                row.get("id")))
                .isZero();
    }

    @Test
    void readyAuditFailureRollsBackPublicationAndInitialCustody() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String id = create(client, owner);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                Object[] args = (Object[]) invocation.getRawArguments()[1];
                                if (java.util.Arrays.asList(args).contains("READY"))
                                    throw new org.springframework.dao
                                            .DataAccessResourceFailureException(
                                            "synthetic audit failure");
                                return invocation.callRealMethod();
                            })
                    .when(runtimeJdbc)
                    .update(
                            org.mockito.ArgumentMatchers.startsWith(
                                    "INSERT INTO vault.evidence_event"),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                id,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(runtimeJdbc);
            }
            assertFailedIngestion(UUID.fromString(id));
        }
    }

    @Test
    void reservationAuditDatabaseFailureLeavesNoMetadataOrObjects() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var migration = migrationJdbc();
        try (var client = browser()) {
            String id = create(client, owner);
            migration.execute("REVOKE INSERT ON vault.evidence_event FROM runtime_test");
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                id,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                migration.execute("GRANT INSERT ON vault.evidence_event TO runtime_test");
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isZero();
        }
    }

    @Test
    void revocationDuringStorageWriteBlocksFinalizationAndRecordsDenial() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String id = create(client, owner);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                invocation.callRealMethod();
                                migrationJdbc()
                                        .update(
                                                "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                                                UUID.fromString(id),
                                                users.get(owner));
                                return null;
                            })
                    .when(evidenceStorage)
                    .write(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any());
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                id,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(404);
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
            assertFailedIngestion(UUID.fromString(id));
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='EVIDENCE_INGEST_DENIED'",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isEqualTo(1);
        }
    }

    private UUID stage(UUID caseId, UUID actor, UUID storageId, byte[] nonce) {
        UUID id = UUID.randomUUID();
        runtimeJdbc.update(
                "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) VALUES (?,?,?,'staged.bin',1,?,?)",
                id,
                caseId,
                actor,
                "0".repeat(64),
                UUID.randomUUID());
        runtimeJdbc.update(
                "INSERT INTO vault.evidence_content(evidence_id,storage_id,format_version,key_id,nonce) VALUES (?,?,1,'ephemeral-test',?)",
                id,
                storageId,
                nonce);
        runtimeJdbc.update("INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
        runtimeJdbc.update(
                "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'STAGING')",
                UUID.randomUUID(),
                id,
                caseId,
                actor);
        return id;
    }

    @Test
    void startupRecoveryFailsInterruptedAttemptsWithoutTouchingReadyObjects() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            var ready =
                    upload(
                            client,
                            owner,
                            caseId,
                            "ready.bin",
                            UUID.randomUUID(),
                            new byte[] {9},
                            true);
            assertThat(ready.statusCode()).isEqualTo(201);
            UUID readyId = UUID.fromString(json(ready.body(), "id"));
            UUID readyStorage =
                    runtimeJdbc.queryForObject(
                            "SELECT storage_id FROM vault.evidence_content WHERE evidence_id=?",
                            UUID.class,
                            readyId);
            byte[] readyBytes = evidenceStorage.read(readyStorage, 1056);
            var interrupted = new java.util.ArrayList<UUID>();
            for (int i = 0; i < 3; i++) {
                var c =
                        context.getBean(
                                        io.github.secureevidence.vault.evidence.EvidenceCrypto
                                                .class)
                                .newContent();
                interrupted.add(
                        stage(UUID.fromString(caseId), users.get(owner), c.storageId(), c.nonce()));
                if (i > 0)
                    evidenceStorage.write(
                            c.storageId(),
                            i == 1 ? new byte[] {'E', 'V'} : new byte[33],
                            () ->
                                    runtimeJdbc.update(
                                            "UPDATE vault.evidence_ingestion SET object_created=true WHERE evidence_id=?",
                                            interrupted.getLast()));
            }
            var recovery =
                    new io.github.secureevidence.vault.evidence.EvidenceIngestionService(
                            runtimeJdbc,
                            context.getBean(
                                    io.github.secureevidence.vault.identity.IdentityService.class),
                            context.getBean(
                                    io.github.secureevidence.vault.cases.DenialRecorder.class),
                            context.getBean(
                                    io.github.secureevidence.vault.evidence.EvidenceCrypto.class),
                            evidenceStorage,
                            context.getBean(
                                    org.springframework.transaction.PlatformTransactionManager
                                            .class),
                            1024,
                            2);
            recovery.run(new org.springframework.boot.DefaultApplicationArguments(new String[0]));
            for (var id : interrupted) {
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                        String.class,
                                        id))
                        .isEqualTo("FAILED");
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT operation FROM vault.evidence_event WHERE evidence_id=? AND outcome='FAILED'",
                                        String.class,
                                        id))
                        .isEqualTo("RECOVERY");
                UUID object =
                        runtimeJdbc.queryForObject(
                                "SELECT storage_id FROM vault.evidence_content WHERE evidence_id=?",
                                UUID.class,
                                id);
                assertThat(java.nio.file.Files.exists(EVIDENCE_STORAGE.resolve(object + ".ev1")))
                        .isFalse();
            }
            assertThat(evidenceStorage.read(readyStorage, 1056)).isEqualTo(readyBytes);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    String.class,
                                    readyId))
                    .isEqualTo("READY");
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            recovery.run(
                                    new org.springframework.boot.DefaultApplicationArguments(
                                            new String[0])))
                    .isInstanceOf(IllegalStateException.class);
        }
    }

    @Test
    void runtimeCannotRewriteAcquisitionCipherMetadataAuditOrTerminalState() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            var response =
                    upload(
                            client,
                            owner,
                            caseId,
                            "sample.bin",
                            UUID.randomUUID(),
                            new byte[] {1},
                            true);
            UUID id = UUID.fromString(json(response.body(), "id"));
            for (String sql :
                    new String[] {
                        "UPDATE vault.evidence SET original_filename='changed' WHERE id=?",
                        "UPDATE vault.evidence_content SET key_id='other' WHERE evidence_id=?",
                        "DELETE FROM vault.evidence_event WHERE evidence_id=?",
                        "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?"
                    })
                org.assertj.core.api.Assertions.assertThatThrownBy(
                                () -> runtimeJdbc.update(sql, id))
                        .isInstanceOf(org.springframework.dao.DataAccessException.class);
            var existing =
                    runtimeJdbc.queryForMap(
                            "SELECT key_id,nonce FROM vault.evidence_content WHERE evidence_id=?",
                            id);
            UUID second = UUID.randomUUID();
            runtimeJdbc.update(
                    "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) VALUES (?,?,?,'other.bin',1,?,?)",
                    second,
                    UUID.fromString(caseId),
                    users.get(owner),
                    "0".repeat(64),
                    UUID.randomUUID());
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "INSERT INTO vault.evidence_content(evidence_id,storage_id,format_version,key_id,nonce) VALUES (?,?,1,?,?)",
                                    second,
                                    UUID.randomUUID(),
                                    existing.get("key_id"),
                                    existing.get("nonce")))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        }
    }

    @Test
    void storageCollisionCannotDeleteOrOverwriteAnExistingObject() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var content = evidenceCrypto.newContent();
        byte[] preserved = {12, 34, 56};
        evidenceStorage.write(content.storageId(), preserved);
        try (var client = browser()) {
            String caseId = create(client, owner);
            org.mockito.Mockito.doReturn(content).when(evidenceCrypto).newContent();
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                caseId,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(evidenceCrypto);
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.evidence_ingestion i JOIN vault.evidence e ON e.id=i.evidence_id WHERE e.case_id=?",
                                    String.class,
                                    UUID.fromString(caseId)))
                    .isEqualTo("FAILED");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT object_created FROM vault.evidence_ingestion i JOIN vault.evidence e ON e.id=i.evidence_id WHERE e.case_id=?",
                                    Boolean.class,
                                    UUID.fromString(caseId)))
                    .isFalse();
            newRecoveryService()
                    .run(new org.springframework.boot.DefaultApplicationArguments(new String[0]));
            assertThat(evidenceStorage.read(content.storageId(), 1056)).isEqualTo(preserved);
        }
    }

    private io.github.secureevidence.vault.evidence.EvidenceIngestionService newRecoveryService() {
        return new io.github.secureevidence.vault.evidence.EvidenceIngestionService(
                runtimeJdbc,
                context.getBean(io.github.secureevidence.vault.identity.IdentityService.class),
                context.getBean(io.github.secureevidence.vault.cases.DenialRecorder.class),
                evidenceCrypto,
                evidenceStorage,
                context.getBean(org.springframework.transaction.PlatformTransactionManager.class),
                1024,
                2);
    }

    @Test
    void unavailableFailureAuditRetainsStagingAndCiphertextUntilRecovery() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                Object[] args = (Object[]) invocation.getRawArguments()[1];
                                if (java.util.Arrays.asList(args).contains("READY")
                                        || ((String) invocation.getArgument(0))
                                                .contains("'FAILED'"))
                                    throw new org.springframework.dao
                                            .DataAccessResourceFailureException(
                                            "synthetic unavailable audit");
                                return invocation.callRealMethod();
                            })
                    .when(runtimeJdbc)
                    .update(
                            org.mockito.ArgumentMatchers.startsWith(
                                    "INSERT INTO vault.evidence_event"),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                caseId,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(runtimeJdbc);
            }
            var row =
                    runtimeJdbc.queryForMap(
                            "SELECT i.evidence_id,i.state,c.storage_id FROM vault.evidence_ingestion i JOIN vault.evidence_content c ON c.evidence_id=i.evidence_id JOIN vault.evidence e ON e.id=i.evidence_id WHERE e.case_id=?",
                            UUID.fromString(caseId));
            assertThat(row.get("state")).isEqualTo("STAGING");
            assertThat(
                            java.nio.file.Files.exists(
                                    EVIDENCE_STORAGE.resolve(row.get("storage_id") + ".ev1")))
                    .isTrue();
            newRecoveryService()
                    .run(new org.springframework.boot.DefaultApplicationArguments(new String[0]));
            assertFailedIngestion(UUID.fromString(caseId));
        }
    }

    @Test
    void keyReservationBudgetExhaustionFailsBeforeCreatingEvidence() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            org.mockito.Mockito.doReturn(1_000_000L)
                    .when(runtimeJdbc)
                    .queryForObject(
                            org.mockito.ArgumentMatchers.eq(
                                    "SELECT count(*) FROM vault.evidence_content WHERE key_id=?"),
                            org.mockito.ArgumentMatchers.eq(Long.class),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                caseId,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(runtimeJdbc);
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(caseId)))
                    .isZero();
        }
    }

    @Test
    void abortedBodyIsNotPersistedAndReleasesAdmissionCapacity() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            asUser(
                    owner,
                    () -> {
                        var service =
                                context.getBean(
                                        io.github.secureevidence.vault.evidence
                                                .EvidenceIngestionService.class);
                        for (int i = 0; i < 3; i++) {
                            var broken =
                                    new java.io.InputStream() {
                                        @Override
                                        public int read() throws java.io.IOException {
                                            throw new java.io.IOException(
                                                    "synthetic disconnected client");
                                        }
                                    };
                            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                            service.ingest(
                                                    UUID.fromString(caseId),
                                                    UUID.randomUUID(),
                                                    "sample.bin",
                                                    broken))
                                    .isInstanceOf(
                                            org.springframework.web.server.ResponseStatusException
                                                    .class)
                                    .satisfies(exception ->
                                            assertThat(
                                                            ((org.springframework.web.server
                                                                                    .ResponseStatusException)
                                                                            exception)
                                                                    .getStatusCode()
                                                                    .value())
                                                    .isEqualTo(503));
                        }
                    });
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(caseId)))
                    .isZero();
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            caseId,
                                            "sample.bin",
                                            UUID.randomUUID(),
                                            new byte[] {1},
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
        }
    }

    @Test
    void ambiguousFinalCommitPreservesReadyObjectAndCanBeReplayed() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var finalizing = new java.util.concurrent.atomic.AtomicBoolean();
        try (var client = browser()) {
            String caseId = create(client, owner);
            UUID retry = UUID.randomUUID();
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                var result = invocation.callRealMethod();
                                finalizing.set(true);
                                return result;
                            })
                    .when(runtimeJdbc)
                    .update(
                            org.mockito.ArgumentMatchers.startsWith(
                                    "UPDATE vault.evidence_ingestion SET state='READY'"),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                invocation.callRealMethod();
                                if (finalizing.compareAndSet(true, false))
                                    throw new org.springframework.transaction
                                            .TransactionSystemException(
                                            "synthetic lost commit acknowledgement");
                                return null;
                            })
                    .when(transactionManager)
                    .commit(org.mockito.ArgumentMatchers.any());
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                caseId,
                                                "sample.bin",
                                                retry,
                                                new byte[] {1},
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(runtimeJdbc, transactionManager);
            }
            var row =
                    runtimeJdbc.queryForMap(
                            "SELECT i.state,c.storage_id,e.id FROM vault.evidence e JOIN vault.evidence_content c ON c.evidence_id=e.id JOIN vault.evidence_ingestion i ON i.evidence_id=e.id WHERE e.case_id=?",
                            UUID.fromString(caseId));
            assertThat(row.get("state")).isEqualTo("READY");
            assertThat(
                            java.nio.file.Files.exists(
                                    EVIDENCE_STORAGE.resolve(row.get("storage_id") + ".ev1")))
                    .isTrue();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_event WHERE evidence_id=? AND outcome='FAILED'",
                                    Integer.class,
                                    row.get("id")))
                    .isZero();
            var replay = upload(client, owner, caseId, "sample.bin", retry, new byte[] {1}, true);
            assertThat(replay.statusCode()).isEqualTo(201);
            assertThat(json(replay.body(), "id")).isEqualTo(row.get("id").toString());
        }
    }

    @Test
    void concurrentAdmissionRejectsExcessCallBeforeReadingItsBody() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser();
                var worker = java.util.concurrent.Executors.newSingleThreadExecutor()) {
            String caseId = create(client, owner);
            var service =
                    new io.github.secureevidence.vault.evidence.EvidenceIngestionService(
                            runtimeJdbc,
                            context.getBean(
                                    io.github.secureevidence.vault.identity.IdentityService.class),
                            context.getBean(
                                    io.github.secureevidence.vault.cases.DenialRecorder.class),
                            evidenceCrypto,
                            evidenceStorage,
                            transactionManager,
                            1024,
                            1);
            service.run(new org.springframework.boot.DefaultApplicationArguments(new String[0]));
            var reading = new java.util.concurrent.CountDownLatch(1);
            var release = new java.util.concurrent.CountDownLatch(1);
            var blocked =
                    new java.io.InputStream() {
                        private boolean done;

                        @Override
                        public int read() throws java.io.IOException {
                            if (done) return -1;
                            done = true;
                            reading.countDown();
                            try {
                                if (!release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                                    throw new java.io.IOException("Timed out");
                            } catch (InterruptedException exception) {
                                Thread.currentThread().interrupt();
                                throw new java.io.IOException("Interrupted");
                            }
                            return 1;
                        }
                    };
            var admitted =
                    worker.submit(() ->
                            asUser(
                                    owner,
                                    () ->
                                            service.ingest(
                                                    UUID.fromString(caseId),
                                                    UUID.randomUUID(),
                                                    "first.bin",
                                                    blocked)));
            try {
                assertThat(reading.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                asUser(
                        owner,
                        () ->
                                org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                                service.ingest(
                                                        UUID.fromString(caseId),
                                                        UUID.randomUUID(),
                                                        "excess.bin",
                                                        new java.io.InputStream() {
                                                            @Override
                                                            public int read() {
                                                                throw new AssertionError(
                                                                        "Excess body must not be read");
                                                            }
                                                        }))
                                        .isInstanceOf(
                                                org.springframework.web.server
                                                        .ResponseStatusException.class)
                                        .satisfies(exception ->
                                                assertThat(
                                                                ((org.springframework.web.server
                                                                                        .ResponseStatusException)
                                                                                exception)
                                                                        .getStatusCode()
                                                                        .value())
                                                        .isEqualTo(503)));
            } finally {
                release.countDown();
            }
            admitted.get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(caseId)))
                    .isEqualTo(1);
        }
    }

    @Test
    void evidenceServiceRejectsUnauthenticatedAndAmbientTransactionalCalls() {
        var service =
                context.getBean(
                        io.github.secureevidence.vault.evidence.EvidenceIngestionService.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        service.ingest(
                                UUID.randomUUID(),
                                UUID.randomUUID(),
                                "sample.bin",
                                new java.io.ByteArrayInputStream(new byte[] {1})))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        var transaction =
                new org.springframework.transaction.support.TransactionTemplate(
                        context.getBean(
                                org.springframework.transaction.PlatformTransactionManager.class));
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        transaction.execute(status ->
                                service.ingest(
                                        UUID.randomUUID(),
                                        UUID.randomUUID(),
                                        "sample.bin",
                                        new java.io.ByteArrayInputStream(new byte[] {1}))))
                .isInstanceOf(
                        org.springframework.transaction.IllegalTransactionStateException.class);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({
        "READY,false",
        "FAILED,false",
        "STAGING,true",
        "READY,true",
        "FAILED,true"
    })
    void runtimeInsertGuardRejectsTerminalAndPreOwnedStates(String state, boolean owned)
            throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            UUID caseId = UUID.fromString(create(client, owner));
            UUID evidence = insertAcquisition(runtimeJdbc, caseId, users.get(owner));
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.update(
                                    "INSERT INTO vault.evidence_ingestion(evidence_id,state,object_created) VALUES (?,?,?)",
                                    evidence,
                                    state,
                                    owned))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    Integer.class,
                                    evidence))
                    .isZero();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_event WHERE evidence_id=?",
                                    Integer.class,
                                    evidence))
                    .isZero();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.initial_custody WHERE evidence_id=?",
                                    Integer.class,
                                    evidence))
                    .isZero();
            runtimeJdbc.update(
                    "INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", evidence);
            var initial =
                    runtimeJdbc.queryForMap(
                            "SELECT state,object_created FROM vault.evidence_ingestion WHERE evidence_id=?",
                            evidence);
            assertThat(initial.get("state")).isEqualTo("STAGING");
            assertThat(initial.get("object_created")).isEqualTo(false);
        }
    }

    @Test
    void unauthenticatedUploadWithValidCsrfStateIsRejected() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            var csrf = api(client, owner, "GET", "/api/auth/csrf", "", false);
            var request =
                    HttpRequest.newBuilder(uri("/api/cases/" + caseId + "/evidence"))
                            .header("Content-Type", "application/octet-stream")
                            .header("X-Evidence-Filename", "sample.bin")
                            .header("Idempotency-Key", UUID.randomUUID().toString())
                            .header("X-CSRF-TOKEN", json(csrf.body(), "token"))
                            .POST(HttpRequest.BodyPublishers.ofByteArray(new byte[] {1}))
                            .build();
            assertThat(client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode())
                    .isEqualTo(401);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                    Integer.class,
                                    UUID.fromString(caseId)))
                    .isZero();
        }
    }

    @Test
    void concurrentSameKeyRetryConflictsWhileStagingThenReplaysOneAcquisition() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var writing = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        try (var client = browser();
                var workers = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            String caseId = create(client, owner);
            UUID retry = UUID.randomUUID();
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                writing.countDown();
                                if (!release.await(15, java.util.concurrent.TimeUnit.SECONDS))
                                    throw new AssertionError("Timed out waiting to write");
                                return invocation.callRealMethod();
                            })
                    .when(evidenceStorage)
                    .write(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any());
            java.util.concurrent.Future<HttpResponse<String>> first;
            try {
                first =
                        workers.submit(() ->
                                upload(
                                        client,
                                        owner,
                                        caseId,
                                        "sample.bin",
                                        retry,
                                        new byte[] {1},
                                        true));
                assertThat(writing.await(15, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                var concurrent =
                        workers.submit(() ->
                                upload(
                                        client,
                                        owner,
                                        caseId,
                                        "sample.bin",
                                        retry,
                                        new byte[] {1},
                                        true));
                assertThat(concurrent.get(10, java.util.concurrent.TimeUnit.SECONDS).statusCode())
                        .isEqualTo(409);
            } finally {
                release.countDown();
            }
            try {
                var result = first.get(10, java.util.concurrent.TimeUnit.SECONDS);
                assertThat(result.statusCode()).isEqualTo(201);
                var replay =
                        upload(client, owner, caseId, "sample.bin", retry, new byte[] {1}, true);
                assertThat(replay.statusCode()).isEqualTo(201);
                assertThat(json(replay.body(), "id")).isEqualTo(json(result.body(), "id"));
                UUID id = UUID.fromString(json(result.body(), "id"));
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence WHERE case_id=?",
                                        Integer.class,
                                        UUID.fromString(caseId)))
                        .isEqualTo(1);
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence_content WHERE evidence_id=?",
                                        Integer.class,
                                        id))
                        .isEqualTo(1);
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.initial_custody WHERE evidence_id=?",
                                        Integer.class,
                                        id))
                        .isEqualTo(1);
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence_event WHERE evidence_id=? AND outcome='READY'",
                                        Integer.class,
                                        id))
                        .isEqualTo(1);
                org.mockito.Mockito.verify(evidenceStorage, org.mockito.Mockito.times(1))
                        .write(
                                org.mockito.ArgumentMatchers.any(),
                                org.mockito.ArgumentMatchers.any(),
                                org.mockito.ArgumentMatchers.any());
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
        } finally {
            release.countDown();
            org.mockito.Mockito.reset(evidenceStorage);
        }
    }

    @Test
    void partialCiphertextWriteFailureCleansOnlyFailedObjectAndPreservesReady(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String marker = "synthetic-partial-" + UUID.randomUUID();
        try (var client = browser()) {
            String readyCase = create(client, owner), failedCase = create(client, owner);
            var ready =
                    upload(
                            client,
                            owner,
                            readyCase,
                            "ready.bin",
                            UUID.randomUUID(),
                            new byte[] {9},
                            true);
            assertThat(ready.statusCode()).isEqualTo(201);
            UUID readyId = UUID.fromString(json(ready.body(), "id"));
            UUID object =
                    runtimeJdbc.queryForObject(
                            "SELECT storage_id FROM vault.evidence_content WHERE evidence_id=?",
                            UUID.class,
                            readyId);
            byte[] original = evidenceStorage.read(object, 1056);
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                UUID id = invocation.getArgument(0);
                                byte[] ciphertext = invocation.getArgument(1);
                                Runnable created = invocation.getArgument(2);
                                var path = EVIDENCE_STORAGE.resolve(id + ".ev1");
                                try (var channel =
                                        java.nio.channels.FileChannel.open(
                                                path,
                                                java.nio.file.StandardOpenOption.CREATE_NEW,
                                                java.nio.file.StandardOpenOption.WRITE,
                                                java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                                    created.run();
                                    channel.write(java.nio.ByteBuffer.wrap(ciphertext, 0, 7));
                                    channel.force(true);
                                    assertThat(java.nio.file.Files.size(path)).isEqualTo(7);
                                    throw new java.io.IOException(
                                            "Synthetic partial ciphertext write failure");
                                }
                            })
                    .when(evidenceStorage)
                    .write(
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any(),
                            org.mockito.ArgumentMatchers.any());
            try {
                assertThat(
                                upload(
                                                client,
                                                owner,
                                                failedCase,
                                                "sample.bin",
                                                UUID.randomUUID(),
                                                marker.getBytes(
                                                        java.nio.charset.StandardCharsets.UTF_8),
                                                true)
                                        .statusCode())
                        .isEqualTo(503);
            } finally {
                org.mockito.Mockito.reset(evidenceStorage);
            }
            assertFailedIngestion(UUID.fromString(failedCase));
            newRecoveryService()
                    .run(new org.springframework.boot.DefaultApplicationArguments(new String[0]));
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    String.class,
                                    readyId))
                    .isEqualTo("READY");
            assertThat(evidenceStorage.read(object, 1056)).isEqualTo(original);
            assertThat(output.toString())
                    .doesNotContain(marker, EVIDENCE_KEY, LOGIN_PASSWORD, LOGIN_HASH);
        }
    }
}
