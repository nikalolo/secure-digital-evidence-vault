package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class EvidenceMetadataIT extends IntegrationTestBase {
    private record MetadataFixture(java.util.Map<String, UUID> users, String owner, UUID caseId) {}

    private MetadataFixture metadataFixture() {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var id = new java.util.concurrent.atomic.AtomicReference<UUID>();
        asUser(
                owner,
                () ->
                        id.set(
                                context.getBean(
                                                io.github.secureevidence.vault.cases.CaseService
                                                        .class)
                                        .create("Discovery", "Synthetic metadata fixture")
                                        .id()));
        return new MetadataFixture(users, owner, id.get());
    }

    private UUID metadataEvidence(MetadataFixture f, String state) {
        UUID id = UUID.randomUUID();
        // Database-only fixtures deliberately need no ciphertext: READY metadata
        // describes publication, not a fresh observation of byte integrity.
        new org.springframework.transaction.support.TransactionTemplate(transactionManager)
                .executeWithoutResult(status -> {
                    UUID actor = f.users.get(f.owner);
                    runtimeJdbc.update(
                            "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,received_at,byte_count,sha256,request_id) VALUES (?,?,?,?,?,1,?,?)",
                            id,
                            f.caseId,
                            actor,
                            "metadata-" + id + ".bin",
                            java.sql.Timestamp.from(
                                    java.time.Instant.parse("2025-01-01T00:00:00.123456Z")),
                            io.github.secureevidence.vault.evidence.EvidenceCrypto.sha256(
                                    new byte[] {1}),
                            UUID.randomUUID());
                    if (state.equals("ABSENT")) return;
                    runtimeJdbc.update(
                            "INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
                    if (state.equals("STAGING")) return;
                    if (state.equals("READY")) {
                        runtimeJdbc.update(
                                "UPDATE vault.evidence_ingestion SET object_created=true WHERE evidence_id=?",
                                id);
                        runtimeJdbc.update(
                                "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)",
                                id,
                                actor);
                    }
                    runtimeJdbc.update(
                            "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,?)",
                            UUID.randomUUID(),
                            id,
                            f.caseId,
                            actor,
                            state);
                    runtimeJdbc.update(
                            "UPDATE vault.evidence_ingestion SET state=? WHERE evidence_id=?",
                            state,
                            id);
                });
        return id;
    }

    private java.util.Map<String, Object> metadataJson(String value) {
        return context.getBean(tools.jackson.databind.ObjectMapper.class)
                .readValue(
                        value,
                        new tools.jackson.core.type.TypeReference<
                                java.util.Map<String, Object>>() {});
    }

    @SuppressWarnings("unchecked")
    private java.util.List<java.util.Map<String, Object>> metadataItems(
            java.util.Map<String, Object> page) {
        return (java.util.List<java.util.Map<String, Object>>) page.get("items");
    }

    private String metadataPath(UUID caseId) {
        return "/api/cases/" + caseId + "/evidence";
    }

    private void metadataGrant(MetadataFixture f, String user, String responsibility) {
        asUser(
                f.owner,
                () ->
                        context.getBean(io.github.secureevidence.vault.cases.CaseService.class)
                                .assign(
                                        f.caseId,
                                        f.users.get(user),
                                        io.github.secureevidence.vault.cases.CaseMembership
                                                .Responsibility.valueOf(responsibility)));
    }

    private java.util.Map<String, java.util.List<String>> evidenceSnapshot(
            UUID caseId, UUID evidenceId) {
        var snapshot = new java.util.HashMap<String, java.util.List<String>>();
        snapshot.put(
                "evidence",
                runtimeJdbc.queryForList(
                        "SELECT to_jsonb(t)::text FROM vault.evidence t WHERE id=?",
                        String.class,
                        evidenceId));
        snapshot.put(
                "security_event",
                runtimeJdbc.queryForList(
                        "SELECT to_jsonb(t)::text FROM vault.security_event t WHERE case_id=? ORDER BY id",
                        String.class,
                        caseId));
        for (String table :
                java.util.List.of(
                        "evidence_content",
                        "evidence_ingestion",
                        "evidence_event",
                        "initial_custody",
                        "evidence_read_event",
                        "custody_state",
                        "custody_transfer",
                        "custody_event",
                        "custody_audit"))
            snapshot.put(
                    table,
                    runtimeJdbc.queryForList(
                            "SELECT to_jsonb(t)::text FROM vault."
                                    + table
                                    + " t WHERE evidence_id=? ORDER BY to_jsonb(t)::text",
                            String.class,
                            evidenceId));
        return snapshot;
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"MANAGER", "INVESTIGATOR", "ANALYST", "AUDITOR"})
    void metadataAuthorizedRolesReceiveOnlyPublicAcquisitionFields(String responsibility)
            throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        String user = f.owner;
        if (!responsibility.equals("MANAGER")) {
            user =
                    name(
                            f.users,
                            responsibility.equals("INVESTIGATOR")
                                    ? "other"
                                    : responsibility.toLowerCase());
            metadataGrant(f, user, responsibility);
        }
        try (var client = browser()) {
            var listing = api(client, user, "GET", metadataPath(f.caseId), "", false);
            var detail = api(client, user, "GET", metadataPath(f.caseId) + "/" + id, "", false);
            assertThat(listing.statusCode()).isEqualTo(200);
            assertThat(detail.statusCode()).isEqualTo(200);
            assertThat(listing.headers().firstValue("Cache-Control").orElse(""))
                    .contains("no-store");
            assertThat(detail.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
            var page = metadataJson(listing.body());
            var row = metadataJson(detail.body());
            assertThat(page.keySet()).containsExactlyInAnyOrder("items", "nextCursor");
            assertThat(metadataItems(page)).containsExactly(row);
            assertThat(page.get("nextCursor")).isNull();
            assertThat(row.keySet())
                    .containsExactlyInAnyOrder(
                            "id",
                            "originalFilename",
                            "receivedAt",
                            "submittedBy",
                            "byteCount",
                            "sha256",
                            "status");
            assertThat(row.get("id")).isEqualTo(id.toString());
            assertThat(row.get("originalFilename")).isEqualTo("metadata-" + id + ".bin");
            assertThat(row.get("receivedAt")).isEqualTo("2025-01-01T00:00:00.123456Z");
            assertThat(row.get("submittedBy")).isEqualTo(f.users.get(f.owner).toString());
            assertThat(((Number) row.get("byteCount")).longValue()).isEqualTo(1);
            assertThat(row.get("sha256"))
                    .isEqualTo(
                            io.github.secureevidence.vault.evidence.EvidenceCrypto.sha256(
                                    new byte[] {1}));
            assertThat(row.get("status")).isEqualTo("READY");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND actor_id=? AND outcome='ALLOWED' AND returned_count=1",
                                    Integer.class,
                                    f.caseId,
                                    f.users.get(user)))
                    .isEqualTo(2);
            if (responsibility.equals("AUDITOR")) {
                assertThat(
                                api(
                                                client,
                                                user,
                                                "GET",
                                                metadataPath(f.caseId) + "/" + id + "/download",
                                                "",
                                                false)
                                        .statusCode())
                        .isEqualTo(404);
                assertThat(
                                api(
                                                client,
                                                user,
                                                "POST",
                                                metadataPath(f.caseId) + "/" + id + "/verify",
                                                "",
                                                true)
                                        .statusCode())
                        .isEqualTo(404);
            }
        }
    }

    @Test
    void metadataPaginationTraversesBeyondOneHundredWithStableTimestampTies() throws Exception {
        var f = metadataFixture();
        var expected = new java.util.ArrayList<String>();
        for (int n = 0; n < 105; n++) expected.add(metadataEvidence(f, "READY").toString());
        expected.sort(String::compareTo);
        try (var client = browser()) {
            var first = api(client, f.owner, "GET", metadataPath(f.caseId), "", false);
            assertThat(first.statusCode()).isEqualTo(200);
            assertThat(metadataItems(metadataJson(first.body()))).hasSize(50);
            assertThat(api(client, f.owner, "GET", metadataPath(f.caseId), "", false).body())
                    .isEqualTo(first.body());
            var actual = new java.util.ArrayList<String>();
            String cursor = null;
            int pages = 0;
            do {
                var response =
                        api(
                                client,
                                f.owner,
                                "GET",
                                metadataPath(f.caseId)
                                        + (cursor == null ? "" : "?cursor=" + cursor),
                                "",
                                false);
                assertThat(response.statusCode()).isEqualTo(200);
                var page = metadataJson(response.body());
                var items = metadataItems(page);
                assertThat(items.size()).isBetween(1, 50);
                items.forEach(row -> actual.add((String) row.get("id")));
                cursor = (String) page.get("nextCursor");
                assertThat(++pages).isLessThanOrEqualTo(3);
            } while (cursor != null);
            assertThat(pages).isEqualTo(3);
            assertThat(actual).containsExactlyElementsOf(expected).doesNotHaveDuplicates();
            var maximum =
                    metadataJson(
                            api(
                                            client,
                                            f.owner,
                                            "GET",
                                            metadataPath(f.caseId) + "?limit=100",
                                            "",
                                            false)
                                    .body());
            assertThat(metadataItems(maximum)).hasSize(100);
            assertThat(maximum.get("nextCursor")).isNotNull();
            var last =
                    metadataJson(
                            api(
                                            client,
                                            f.owner,
                                            "GET",
                                            metadataPath(f.caseId)
                                                    + "?limit=100&cursor="
                                                    + maximum.get("nextCursor"),
                                            "",
                                            false)
                                    .body());
            assertThat(metadataItems(last)).hasSize(5);
            assertThat(last.get("nextCursor")).isNull();
        }
    }

    @Test
    void metadataEmptyListAndUnknownDetailAreExplicitAndAudited() throws Exception {
        var f = metadataFixture();
        UUID missing = UUID.randomUUID();
        try (var client = browser()) {
            var empty = api(client, f.owner, "GET", metadataPath(f.caseId), "", false);
            assertThat(empty.statusCode()).isEqualTo(200);
            var page = metadataJson(empty.body());
            assertThat(metadataItems(page)).isEmpty();
            assertThat(page.get("nextCursor")).isNull();
            assertThat(
                            api(
                                            client,
                                            f.owner,
                                            "GET",
                                            metadataPath(f.caseId) + "/" + missing,
                                            "",
                                            false)
                                    .statusCode())
                    .isEqualTo(404);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND operation='LIST' AND outcome='ALLOWED' AND returned_count=0",
                                    Integer.class,
                                    f.caseId))
                    .isEqualTo(1);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND evidence_id=? AND outcome='NOT_FOUND'",
                                    Integer.class,
                                    f.caseId,
                                    missing))
                    .isEqualTo(1);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {
                "limit=0",
                "limit=-1",
                "limit=101",
                "limit=wat",
                "limit=2147483648",
                "cursor=",
                "cursor=not_base64!"
            })
    void metadataInvalidPaginationReturnsBoundedErrors(String query) throws Exception {
        var f = metadataFixture();
        try (var client = browser()) {
            var response =
                    api(client, f.owner, "GET", metadataPath(f.caseId) + "?" + query, "", false);
            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.body())
                    .doesNotContain("Exception", "SELECT ", LOGIN_HASH, LOGIN_PASSWORD);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND outcome='ALLOWED'",
                                    Integer.class,
                                    f.caseId))
                    .isZero();
            boolean bindingFailure = query.equals("limit=wat") || query.equals("limit=2147483648");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND outcome='INVALID'",
                                    Integer.class,
                                    f.caseId))
                    .isEqualTo(bindingFailure ? 0 : 1);
        }
    }

    @Test
    void metadataCursorRejectsWrongCaseVersionTimestampAndOversizedValues() throws Exception {
        var f = metadataFixture();
        var payloads =
                java.util.List.of(
                        "2|" + f.caseId + "|2025-01-01T00:00:00Z|" + UUID.randomUUID(),
                        "1|" + UUID.randomUUID() + "|2025-01-01T00:00:00Z|" + UUID.randomUUID(),
                        "1|" + f.caseId + "|+10000-01-01T00:00:00Z|" + UUID.randomUUID(),
                        "1|" + f.caseId + "|2025-01-01T00:00:00.123456789Z|" + UUID.randomUUID(),
                        "1|" + f.caseId + "|nonsense|" + UUID.randomUUID());
        try (var client = browser()) {
            for (String value : payloads) {
                String token =
                        java.util.Base64.getUrlEncoder()
                                .withoutPadding()
                                .encodeToString(
                                        value.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                assertThat(
                                api(
                                                client,
                                                f.owner,
                                                "GET",
                                                metadataPath(f.caseId) + "?cursor=" + token,
                                                "",
                                                false)
                                        .statusCode())
                        .isEqualTo(400);
            }
            assertThat(
                            api(
                                            client,
                                            f.owner,
                                            "GET",
                                            metadataPath(f.caseId) + "?cursor=" + "A".repeat(201),
                                            "",
                                            false)
                                    .statusCode())
                    .isEqualTo(400);
        }
    }

    @Test
    void metadataUnauthenticatedRequestsAreDeniedBeforeDiscovery() throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        try (var client = browser()) {
            for (String path :
                    java.util.List.of(metadataPath(f.caseId), metadataPath(f.caseId) + "/" + id)) {
                var response =
                        client.send(
                                HttpRequest.newBuilder(uri(path)).GET().build(),
                                HttpResponse.BodyHandlers.ofString());
                assertThat(response.statusCode()).isEqualTo(401);
                assertThat(response.body()).doesNotContain("originalFilename", "sha256");
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=?",
                                    Integer.class,
                                    f.caseId))
                    .isZero();
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void metadataAdminIsDeniedEvenWithAnOldManagerMembership(boolean assigned) throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        String admin = name(f.users, "admin");
        if (assigned)
            migrationJdbc()
                    .update(
                            "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'MANAGER',?)",
                            f.caseId,
                            f.users.get(admin),
                            f.users.get(f.owner));
        try (var client = browser()) {
            for (String path :
                    java.util.List.of(metadataPath(f.caseId), metadataPath(f.caseId) + "/" + id))
                assertThat(api(client, admin, "GET", path, "", false).statusCode()).isEqualTo(404);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND actor_id=? AND outcome='DENIED'",
                                    Integer.class,
                                    f.caseId,
                                    f.users.get(admin)))
                    .isEqualTo(2);
        }
    }

    @Test
    void metadataCaseIsolationHidesCrossCaseAndUnknownEvidence() throws Exception {
        var first = metadataFixture();
        var second = metadataFixture();
        UUID one = metadataEvidence(first, "READY"), two = metadataEvidence(second, "READY");
        try (var client = browser()) {
            for (String path :
                    java.util.List.of(
                            metadataPath(second.caseId),
                            metadataPath(second.caseId) + "/" + two,
                            metadataPath(first.caseId) + "/" + two,
                            metadataPath(first.caseId) + "/" + UUID.randomUUID(),
                            metadataPath(UUID.randomUUID()))) {
                var response = api(client, first.owner, "GET", path, "", false);
                assertThat(response.statusCode()).isEqualTo(404);
                assertThat(response.body())
                        .doesNotContain("originalFilename", "sha256", "byteCount");
            }
            var page =
                    metadataJson(
                            api(client, first.owner, "GET", metadataPath(first.caseId), "", false)
                                    .body());
            assertThat(metadataItems(page))
                    .extracting(row -> row.get("id"))
                    .containsExactly(one.toString());
            assertThat(
                            api(
                                            client,
                                            second.owner,
                                            "GET",
                                            metadataPath(first.caseId) + "/" + one,
                                            "",
                                            false)
                                    .statusCode())
                    .isEqualTo(404);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"revoked", "inactive", "role", "incompatible-membership"})
    void metadataReloadsCurrentIdentityAndMembershipPolicy(String change) throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        try (var client = browser()) {
            assertThat(api(client, f.owner, "GET", metadataPath(f.caseId), "", false).statusCode())
                    .isEqualTo(200);
            switch (change) {
                case "revoked" ->
                        migrationJdbc()
                                .update(
                                        "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                                        f.caseId,
                                        f.users.get(f.owner));
                case "inactive" ->
                        migrationJdbc()
                                .update(
                                        "UPDATE vault.user_identity SET active=false WHERE id=?",
                                        f.users.get(f.owner));
                case "role" ->
                        migrationJdbc()
                                .update(
                                        "UPDATE vault.user_identity SET role='ADMIN' WHERE id=?",
                                        f.users.get(f.owner));
                default ->
                        migrationJdbc()
                                .update(
                                        "UPDATE vault.case_membership SET responsibility='ANALYST' WHERE case_id=? AND user_id=?",
                                        f.caseId,
                                        f.users.get(f.owner));
            }
            for (String path :
                    java.util.List.of(metadataPath(f.caseId), metadataPath(f.caseId) + "/" + id))
                assertThat(api(client, f.owner, "GET", path, "", false).statusCode())
                        .isEqualTo(change.equals("inactive") ? 401 : 404);
        }
    }

    @Test
    void metadataHidesStagingFailedAndMissingPublicationRows() throws Exception {
        var f = metadataFixture();
        UUID ready = metadataEvidence(f, "READY");
        var hidden =
                java.util.List.of(
                        metadataEvidence(f, "STAGING"),
                        metadataEvidence(f, "FAILED"),
                        metadataEvidence(f, "ABSENT"));
        try (var client = browser()) {
            var page =
                    metadataJson(
                            api(client, f.owner, "GET", metadataPath(f.caseId), "", false).body());
            assertThat(metadataItems(page))
                    .extracting(row -> row.get("id"))
                    .containsExactly(ready.toString());
            for (UUID id : hidden)
                assertThat(
                                api(
                                                client,
                                                f.owner,
                                                "GET",
                                                metadataPath(f.caseId) + "/" + id,
                                                "",
                                                false)
                                        .statusCode())
                        .isEqualTo(404);
        }
    }

    @Test
    void metadataNeverReadsCiphertextAndPreservesAcquisitionCustodyAndAuditHistories()
            throws Exception {
        try (var f = readable("sensitive\"-metadata.bin")) {
            UUID caseId = UUID.fromString(f.caseId);
            String analyst = recipient(f);
            UUID transfer = UUID.randomUUID();
            custody(f, f.owner, "REQUEST", transfer, f.users.get(analyst), 0, "Before metadata");
            var before = evidenceSnapshot(caseId, f.id);
            byte[] ciphertext = java.nio.file.Files.readAllBytes(objectPath(f));
            org.mockito.Mockito.clearInvocations(evidenceStorage, evidenceCrypto);
            var listing = api(f.client, f.owner, "GET", metadataPath(caseId), "", false);
            var detail =
                    api(f.client, f.owner, "GET", metadataPath(caseId) + "/" + f.id, "", false);
            assertThat(listing.statusCode()).isEqualTo(200);
            assertThat(detail.statusCode()).isEqualTo(200);
            org.mockito.Mockito.verifyNoInteractions(evidenceStorage, evidenceCrypto);
            assertThat(evidenceSnapshot(caseId, f.id)).isEqualTo(before);
            assertThat(java.nio.file.Files.readAllBytes(objectPath(f))).isEqualTo(ciphertext);
            assertThat(detail.body())
                    .doesNotContain(
                            "storageId",
                            "storage_id",
                            "keyId",
                            "nonce",
                            "requestId",
                            "password",
                            EVIDENCE_KEY,
                            LOGIN_HASH,
                            EVIDENCE_STORAGE.toString());
            custody(f, analyst, "ACCEPT", transfer, null, 1, "After metadata");
            assertThat(custodian(f)).isEqualTo(f.users.get(analyst));
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
            assertThat(verify(f, true).statusCode()).isEqualTo(200);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"LIST", "DETAIL"})
    void metadataRequiredAuditFailureBlocksResponseAndRecovers(
            String operation, org.springframework.boot.test.system.CapturedOutput output)
            throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        var before = evidenceSnapshot(f.caseId, id);
        String path = metadataPath(f.caseId) + (operation.equals("DETAIL") ? "/" + id : "");
        try (var client = browser()) {
            migrationJdbc()
                    .execute("REVOKE INSERT ON vault.evidence_metadata_event FROM runtime_test");
            try {
                var response = api(client, f.owner, "GET", path, "", false);
                assertThat(response.statusCode()).isEqualTo(503);
                assertThat(response.body()).doesNotContain("originalFilename", "sha256");
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=?",
                                        Integer.class,
                                        f.caseId))
                        .isZero();
                assertThat(evidenceSnapshot(f.caseId, id)).isEqualTo(before);
                assertThat(output.toString())
                        .contains("Evidence metadata database or audit operation failed")
                        .doesNotContain(LOGIN_HASH, LOGIN_PASSWORD, EVIDENCE_KEY);
            } finally {
                migrationJdbc()
                        .execute("GRANT INSERT ON vault.evidence_metadata_event TO runtime_test");
            }
            assertThat(api(client, f.owner, "GET", path, "", false).statusCode()).isEqualTo(200);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"revocation", "actor-inactive", "actor-role"})
    void metadataPolicyLocksRemainHeldThroughAuditCommit(String change) throws Exception {
        var f = metadataFixture();
        UUID id = metadataEvidence(f, "READY");
        var policy = new MembershipFixture(f.caseId, f.users.get(f.owner), id, f.owner);
        var checked = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var readerPid = new java.util.concurrent.atomic.AtomicInteger();
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            Object result = invocation.callRealMethod();
                            assertThat(result).isEqualTo(true);
                            readerPid.set(
                                    runtimeJdbc.queryForObject(
                                            "SELECT pg_backend_pid()", Integer.class));
                            checked.countDown();
                            if (!release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                                throw new AssertionError("Metadata release timed out");
                            return result;
                        })
                .when(runtimeJdbc)
                .queryForObject(
                        org.mockito.ArgumentMatchers.contains(
                                "vault.lock_evidence_metadata_authorization"),
                        org.mockito.ArgumentMatchers.eq(Boolean.class),
                        org.mockito.ArgumentMatchers.any(Object[].class));
        try (var workers = java.util.concurrent.Executors.newFixedThreadPool(2);
                var writer = migrationJdbc().getDataSource().getConnection();
                var monitor =
                        java.sql.DriverManager.getConnection(
                                POSTGRES.getJdbcUrl(),
                                POSTGRES.getUsername(),
                                POSTGRES.getPassword())) {
            try {
                try (var statement = writer.createStatement()) {
                    statement.execute("SET statement_timeout='10s'");
                }
                int writerPid = backendPid(writer);
                var read =
                        workers.submit(() ->
                                asUser(
                                        f.owner,
                                        () ->
                                                assertThat(
                                                                context.getBean(
                                                                                io.github
                                                                                        .secureevidence
                                                                                        .vault
                                                                                        .evidence
                                                                                        .EvidenceMetadataService
                                                                                        .class)
                                                                        .detail(f.caseId, id)
                                                                        .id())
                                                        .isEqualTo(id)));
                assertThat(checked.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                var mutation =
                        workers.submit(() -> {
                            mutateMembershipPolicy(writer, policy, change);
                            return true;
                        });
                awaitDatabaseBlock(monitor, readerPid.get(), writerPid);
                assertThat(mutation.isDone()).isFalse();
                release.countDown();
                read.get(10, java.util.concurrent.TimeUnit.SECONDS);
                assertThat(mutation.get(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id=? AND outcome='ALLOWED'",
                                        Integer.class,
                                        f.caseId))
                        .isEqualTo(1);
            } finally {
                release.countDown();
                org.mockito.Mockito.reset(runtimeJdbc);
            }
        } finally {
            release.countDown();
            org.mockito.Mockito.reset(runtimeJdbc);
        }
    }

    @Test
    void metadataServiceRejectsMissingAuthenticationAndAmbientTransactions() {
        var service =
                context.getBean(
                        io.github.secureevidence.vault.evidence.EvidenceMetadataService.class);
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.list(UUID.randomUUID(), 50, null))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.detail(UUID.randomUUID(), UUID.randomUUID()))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        var transaction =
                new org.springframework.transaction.support.TransactionTemplate(transactionManager);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        transaction.execute(status -> service.list(UUID.randomUUID(), 50, null)))
                .isInstanceOf(
                        org.springframework.transaction.IllegalTransactionStateException.class);
    }

    @Test
    void metadataDatabasePrivilegesAndHelperRemainRestricted() {
        for (String privilege : java.util.List.of("UPDATE", "DELETE", "TRUNCATE")) {
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT has_table_privilege(current_user,'vault.evidence_metadata_event',?)",
                                    Boolean.class,
                                    privilege))
                    .isFalse();
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.execute(
                                    privilege.equals("TRUNCATE")
                                            ? "TRUNCATE vault.evidence_metadata_event"
                                            : privilege.equals("DELETE")
                                                    ? "DELETE FROM vault.evidence_metadata_event"
                                                    : "UPDATE vault.evidence_metadata_event SET returned_count=0"))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
        }
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT prosecdef AND proconfig @> ARRAY['search_path=pg_catalog, vault'] AND pg_get_userbyid(proowner)='migration_test' FROM pg_proc WHERE oid='vault.lock_evidence_metadata_authorization(uuid,uuid)'::regprocedure",
                                Boolean.class))
                .isTrue();
        assertThat(
                        migrationJdbc()
                                .queryForObject(
                                        "SELECT NOT EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.oid='vault.lock_evidence_metadata_authorization(uuid,uuid)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')",
                                        Boolean.class))
                .isTrue();
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM pg_indexes WHERE schemaname='vault' AND indexname='evidence_case_acquisition_idx'",
                                Integer.class))
                .isEqualTo(1);
    }
}
