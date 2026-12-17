package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class CustodyIT extends IntegrationTestBase {
    private void custodyError(Runnable work, int status) {
        org.assertj.core.api.Assertions.assertThatThrownBy(work::run)
                .isInstanceOfSatisfying(
                        org.springframework.web.server.ResponseStatusException.class,
                        exception ->
                                assertThat(exception.getStatusCode().value()).isEqualTo(status));
    }

    @Test
    void custodyAcceptancePreservesEvidenceAndSupportsIdempotentReturnTransfer() throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            var acquisition =
                    runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id);
            var initial =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.initial_custody WHERE evidence_id=?", f.id);
            byte[] encrypted = java.nio.file.Files.readAllBytes(objectPath(f));
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Analysis responsibility");
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Analysis responsibility");
            custody(f, analyst, "ACCEPT", id, null, 1, "Accepted responsibility");
            custody(f, analyst, "ACCEPT", id, null, 1, "Accepted responsibility");
            assertThat(custodian(f)).isEqualTo(f.users.get(analyst));
            UUID back = UUID.randomUUID();
            custody(f, analyst, "REQUEST", back, f.users.get(f.owner), 2, "Return");
            custody(f, f.owner, "ACCEPT", back, null, 3, "Return accepted");
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            assertThat(
                            runtimeJdbc.queryForList(
                                    "SELECT sequence FROM vault.custody_event WHERE evidence_id=? ORDER BY sequence",
                                    Long.class,
                                    f.id))
                    .containsExactly(0L, 1L, 2L, 3L, 4L);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=? AND action='TRANSFER_ACCEPTED'",
                                    Integer.class,
                                    f.id))
                    .isEqualTo(2);
            assertThat(runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id))
                    .isEqualTo(acquisition);
            assertThat(
                            runtimeJdbc.queryForMap(
                                    "SELECT * FROM vault.initial_custody WHERE evidence_id=?",
                                    f.id))
                    .isEqualTo(initial);
            assertThat(java.nio.file.Files.readAllBytes(objectPath(f))).isEqualTo(encrypted);
            assertThat(download(f, analyst).body()).isEqualTo(f.bytes);
            assertThat(verify(f, true).body()).contains("VERIFIED");
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"REJECT", "CANCEL", "EXPIRE"})
    void custodyNonAcceptancePreservesOwnerAndTerminalState(String action) throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Analysis");
            if (action.equals("EXPIRE")) {
                custodyError(() -> custody(f, f.owner, action, id, null, 1, "Expired"), 409);
                migrationJdbc()
                        .update(
                                "UPDATE vault.custody_transfer SET expires_at=clock_timestamp()-interval '1 second' WHERE id=?",
                                id);
                custodyError(() -> custody(f, analyst, "ACCEPT", id, null, 1, "Too late"), 409);
            }
            String actor = action.equals("REJECT") ? analyst : f.owner;
            custody(f, actor, action, id, null, 1, "Resolution");
            custody(f, actor, action, id, null, 1, "Resolution");
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            custodyError(() -> custody(f, analyst, "ACCEPT", id, null, 2, "Conflict"), 409);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isEqualTo(3);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"admin", "auditor", "other", "inactive", "revoked", "cross-case"})
    void custodyDenialsAreCaseScopedAndPersisted(String fault) throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f), actor = f.owner;
            UUID id = UUID.randomUUID();
            if (java.util.Set.of("admin", "auditor", "other").contains(fault))
                actor = name(f.users, fault);
            if (fault.equals("inactive"))
                migrationJdbc()
                        .update(
                                "UPDATE vault.user_identity SET active=false WHERE id=?",
                                f.users.get(actor));
            if (fault.equals("revoked"))
                migrationJdbc()
                        .update(
                                "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                                UUID.fromString(f.caseId),
                                f.users.get(actor));
            if (fault.equals("cross-case")) {
                var other =
                        new ReadFixture(
                                f.client,
                                f.owner,
                                f.users,
                                create(f.client, f.owner),
                                f.id,
                                f.bytes);
                custodyError(
                        () ->
                                custody(
                                        other,
                                        f.owner,
                                        "REQUEST",
                                        id,
                                        f.users.get(analyst),
                                        0,
                                        "Forbidden"),
                        404);
            } else if (fault.equals("inactive")) {
                org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                custody(
                                        f,
                                        f.owner,
                                        "REQUEST",
                                        id,
                                        f.users.get(analyst),
                                        0,
                                        "Forbidden"))
                        .isInstanceOf(
                                org.springframework.security.access.AccessDeniedException.class);
            } else {
                String denied = actor;
                custodyError(
                        () ->
                                custody(
                                        f,
                                        denied,
                                        "REQUEST",
                                        id,
                                        f.users.get(analyst),
                                        0,
                                        "Forbidden"),
                        404);
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_transfer WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isZero();
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            if (!fault.equals("inactive"))
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.custody_audit WHERE evidence_id=? AND status=404",
                                        Integer.class,
                                        f.id))
                        .isEqualTo(1);
        }
    }

    @Test
    void custodyRechecksBothPartiesAndRejectsWrongActorsStaleVersionsAndConflictingRequests()
            throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            custodyError(
                    () -> custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 5, "Stale"),
                    409);
            custodyError(
                    () -> custody(f, f.owner, "REQUEST", id, f.users.get(f.owner), 0, "Self"), 400);
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Request");
            custodyError(
                    () ->
                            custody(
                                    f,
                                    f.owner,
                                    "REQUEST",
                                    UUID.randomUUID(),
                                    f.users.get(analyst),
                                    1,
                                    "Second"),
                    409);
            custodyError(
                    () -> custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Changed"),
                    409);
            custodyError(() -> custody(f, f.owner, "ACCEPT", id, null, 1, "Impersonate"), 404);
            custodyError(() -> custody(f, analyst, "CANCEL", id, null, 1, "Impersonate"), 404);
            custodyError(() -> custody(f, analyst, "ACCEPT", id, null, 0, "Stale"), 409);
            migrationJdbc()
                    .update(
                            "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                            UUID.fromString(f.caseId),
                            f.users.get(f.owner));
            custodyError(
                    () -> custody(f, analyst, "ACCEPT", id, null, 1, "Revoked requester"), 404);
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            migrationJdbc()
                    .update(
                            "UPDATE vault.case_membership SET active=true WHERE case_id=? AND user_id=?",
                            UUID.fromString(f.caseId),
                            f.users.get(f.owner));
            migrationJdbc()
                    .update(
                            "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                            UUID.fromString(f.caseId),
                            f.users.get(analyst));
            custodyError(
                    () -> custody(f, analyst, "ACCEPT", id, null, 1, "Revoked recipient"), 404);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"CANCEL", "REJECT", "EXPIRE", "REQUEST"})
    void custodyConcurrentTransitionsHaveExactlyOneWinner(String competing) throws Exception {
        try (var f = readable("custody.bin");
                var workers = java.util.concurrent.Executors.newFixedThreadPool(2)) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            boolean requests = competing.equals("REQUEST");
            if (!requests) custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Request");
            if (competing.equals("EXPIRE"))
                migrationJdbc()
                        .update(
                                "UPDATE vault.custody_transfer SET expires_at=clock_timestamp()-interval '1 second' WHERE id=?",
                                id);
            var start = new java.util.concurrent.CountDownLatch(1);
            var ready = new java.util.concurrent.CountDownLatch(2);
            java.util.concurrent.Callable<Integer> first =
                    () -> {
                        ready.countDown();
                        if (!start.await(10, java.util.concurrent.TimeUnit.SECONDS))
                            throw new AssertionError();
                        try {
                            custody(
                                    f,
                                    requests ? f.owner : analyst,
                                    requests ? "REQUEST" : "ACCEPT",
                                    id,
                                    requests ? f.users.get(analyst) : null,
                                    requests ? 0 : 1,
                                    "First");
                            return 200;
                        } catch (org.springframework.web.server.ResponseStatusException exception) {
                            return exception.getStatusCode().value();
                        }
                    };
            java.util.concurrent.Callable<Integer> second =
                    () -> {
                        ready.countDown();
                        if (!start.await(10, java.util.concurrent.TimeUnit.SECONDS))
                            throw new AssertionError();
                        try {
                            custody(
                                    f,
                                    competing.equals("REJECT") ? analyst : f.owner,
                                    competing,
                                    requests ? UUID.randomUUID() : id,
                                    requests ? f.users.get(analyst) : null,
                                    requests ? 0 : 1,
                                    "Second");
                            return 200;
                        } catch (org.springframework.web.server.ResponseStatusException exception) {
                            return exception.getStatusCode().value();
                        }
                    };
            var a = workers.submit(first);
            var b = workers.submit(second);
            try {
                assertThat(ready.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
            } finally {
                start.countDown();
            }
            assertThat(
                            java.util.List.of(
                                    a.get(15, java.util.concurrent.TimeUnit.SECONDS),
                                    b.get(15, java.util.concurrent.TimeUnit.SECONDS)))
                    .containsExactlyInAnyOrder(200, 409);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isEqualTo(requests ? 2 : 3);
        }
    }

    @Test
    void custodyRuntimeCannotWriteProjectionsHistoryOrAuditAndAuditFailureRollsBack()
            throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            for (String table :
                    java.util.List.of(
                            "custody_state",
                            "custody_transfer",
                            "custody_event",
                            "custody_audit")) {
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT has_table_privilege(current_user,?,'INSERT') OR has_table_privilege(current_user,?,'UPDATE') OR has_table_privilege(current_user,?,'DELETE') OR has_table_privilege(current_user,?,'TRUNCATE')",
                                        Boolean.class,
                                        "vault." + table,
                                        "vault." + table,
                                        "vault." + table,
                                        "vault." + table))
                        .isFalse();
                org.assertj.core.api.Assertions.assertThatThrownBy(
                                () -> runtimeJdbc.update("DELETE FROM vault." + table))
                        .isInstanceOf(org.springframework.dao.DataAccessException.class);
            }
            var migration = migrationJdbc();
            migration.execute(
                    "CREATE FUNCTION vault.fail_custody_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic audit failure'; END $$");
            migration.execute(
                    "CREATE TRIGGER fail_custody_audit BEFORE INSERT ON vault.custody_audit FOR EACH ROW EXECUTE FUNCTION vault.fail_custody_audit()");
            try {
                custodyError(
                        () ->
                                custody(
                                        f,
                                        f.owner,
                                        "REQUEST",
                                        id,
                                        f.users.get(analyst),
                                        0,
                                        "Request"),
                        503);
            } finally {
                migration.execute("DROP TRIGGER fail_custody_audit ON vault.custody_audit");
                migration.execute("DROP FUNCTION vault.fail_custody_audit()");
            }
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_transfer WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isZero();
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT version FROM vault.custody_state WHERE evidence_id=?",
                                    Long.class,
                                    f.id))
                    .isZero();
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Request");
            migration.execute(
                    "CREATE FUNCTION vault.fail_custody_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic audit failure'; END $$");
            migration.execute(
                    "CREATE TRIGGER fail_custody_audit BEFORE INSERT ON vault.custody_audit FOR EACH ROW EXECUTE FUNCTION vault.fail_custody_audit()");
            try {
                custodyError(() -> custody(f, analyst, "ACCEPT", id, null, 1, "Accept"), 503);
            } finally {
                migration.execute("DROP TRIGGER fail_custody_audit ON vault.custody_audit");
                migration.execute("DROP FUNCTION vault.fail_custody_audit()");
            }
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.custody_transfer WHERE id=?",
                                    String.class,
                                    id))
                    .isEqualTo("PENDING");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isEqualTo(2);
        }
    }

    @Test
    void custodyHttpEnforcesCsrfAndAuditorHistoryWithoutByteAccess() throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            String root = "/api/cases/" + f.caseId + "/evidence/" + f.id + "/custody";
            String body =
                    "{\"requestId\":\""
                            + id
                            + "\",\"recipientId\":\""
                            + f.users.get(analyst)
                            + "\",\"expectedVersion\":0,\"reason\":\"Analysis\"}";
            assertThat(api(f.client, f.owner, "POST", root + "/requests", body, false).statusCode())
                    .isEqualTo(403);
            assertThat(api(f.client, f.owner, "POST", root + "/requests", body, true).statusCode())
                    .isEqualTo(200);
            assertThat(
                            api(
                                            f.client,
                                            analyst,
                                            "POST",
                                            root + "/requests/" + id + "/accept",
                                            "{\"expectedVersion\":1,\"reason\":\"Accept\"}",
                                            true)
                                    .statusCode())
                    .isEqualTo(200);
            String auditor = name(f.users, "auditor");
            assertThat(
                            api(
                                            f.client,
                                            f.owner,
                                            "POST",
                                            "/api/cases/" + f.caseId + "/memberships",
                                            assignment(f.users.get(auditor), "AUDITOR"),
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
            var history = api(f.client, auditor, "GET", root, "", false);
            assertThat(history.statusCode()).isEqualTo(200);
            assertThat(history.body())
                    .contains("TRANSFER_ACCEPTED", f.users.get(analyst).toString());
            assertThat(history.headers().firstValue("Cache-Control")).contains("no-store");
            assertThat(api(f.client, auditor, "GET", root + "?after=2", "", false).body())
                    .contains("\"events\": []");
            assertThat(download(f, auditor).statusCode()).isEqualTo(404);
            assertThat(api(f.client, name(f.users, "admin"), "GET", root, "", false).statusCode())
                    .isEqualTo(404);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"STAGING", "FAILED"})
    void custodyRequiresReadyEvidence(String state) throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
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
            custodyError(
                    () ->
                            custody(
                                    target,
                                    f.owner,
                                    "REQUEST",
                                    UUID.randomUUID(),
                                    f.users.get(analyst),
                                    0,
                                    "Not ready"),
                    409);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=?",
                                    Integer.class,
                                    id))
                    .isZero();
        }
    }

    @Test
    void custodyPolicyLocksPreventRevocationUntilAcceptanceCommits() throws Exception {
        try (var f = readable("custody.bin")) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Request");
            var attempted = new java.util.concurrent.atomic.AtomicInteger();
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                var result = invocation.callRealMethod();
                                // The real function has completed but its enclosing transaction has
                                // not committed.
                                // A bounded PostgreSQL lock timeout proves each policy row remains
                                // locked.
                                try (var connection =
                                                migrationJdbc().getDataSource().getConnection();
                                        var statement = connection.createStatement()) {
                                    statement.execute("SET lock_timeout='100ms'");
                                    for (UUID actor :
                                            java.util.List.of(
                                                    f.users.get(f.owner), f.users.get(analyst))) {
                                        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                                        statement.executeUpdate(
                                                                "UPDATE vault.user_identity SET active=false WHERE id='"
                                                                        + actor
                                                                        + "'"))
                                                .isInstanceOfSatisfying(
                                                        java.sql.SQLException.class,
                                                        exception ->
                                                                assertThat(exception.getSQLState())
                                                                        .isEqualTo("55P03"));
                                        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                                        statement.executeUpdate(
                                                                "UPDATE vault.case_membership SET active=false WHERE case_id='"
                                                                        + f.caseId
                                                                        + "' AND user_id='"
                                                                        + actor
                                                                        + "'"))
                                                .isInstanceOfSatisfying(
                                                        java.sql.SQLException.class,
                                                        exception ->
                                                                assertThat(exception.getSQLState())
                                                                        .isEqualTo("55P03"));
                                        attempted.incrementAndGet();
                                    }
                                }
                                return result;
                            })
                    .when(runtimeJdbc)
                    .queryForMap(
                            org.mockito.ArgumentMatchers.contains("vault.custody_operation"),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            try {
                custody(f, analyst, "ACCEPT", id, null, 1, "Accept");
            } finally {
                org.mockito.Mockito.reset(runtimeJdbc);
            }
            assertThat(attempted.get()).isEqualTo(2);
            assertThat(custodian(f)).isEqualTo(f.users.get(analyst));
            migrationJdbc()
                    .update(
                            "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                            UUID.fromString(f.caseId),
                            f.users.get(analyst));
            custodyError(() -> custody(f, analyst, "HISTORY", null, null, 0, "Read"), 404);
            assertThat(custodian(f)).isEqualTo(f.users.get(analyst));
        }
    }

    @Test
    void custodyServiceRejectsAmbientTransactionsAndMissingAuthentication() {
        var service = context.getBean(io.github.secureevidence.vault.evidence.CustodyService.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        service.execute(UUID.randomUUID(), UUID.randomUUID(), "HISTORY", null, -1))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        var tx =
                new org.springframework.transaction.support.TransactionTemplate(transactionManager);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        tx.execute(status ->
                                service.execute(
                                        UUID.randomUUID(), UUID.randomUUID(), "HISTORY", null, -1)))
                .isInstanceOf(
                        org.springframework.transaction.IllegalTransactionStateException.class);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {"STAGING", "FAILED", "incorrect-user", "immediate"})
    void runtimeInitialCustodyCannotCommitWithoutValidPublication(String fault) throws Exception {
        try (var f = readable("publication.bin")) {
            UUID actor = f.users.get(f.owner),
                    id = insertAcquisition(runtimeJdbc, UUID.fromString(f.caseId), actor);
            runtimeJdbc.update("INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
            if (fault.equals("FAILED")) {
                runtimeJdbc.update(
                        "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'FAILED')",
                        UUID.randomUUID(),
                        id,
                        UUID.fromString(f.caseId),
                        actor);
                runtimeJdbc.update(
                        "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?",
                        id);
            }
            var acquisition =
                    runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", id);
            var ingestion =
                    runtimeJdbc.queryForMap(
                            "SELECT * FROM vault.evidence_ingestion WHERE evidence_id=?", id);
            var readAudit =
                    runtimeJdbc.queryForList(
                            "SELECT * FROM vault.evidence_read_event WHERE evidence_id=?", f.id);
            byte[] ciphertext = java.nio.file.Files.readAllBytes(objectPath(f));
            try (var connection = context.getBean(DataSource.class).getConnection()) {
                connection.setAutoCommit(false);
                try (var insert =
                        connection.prepareStatement(
                                "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)")) {
                    insert.setObject(1, id);
                    insert.setObject(
                            2,
                            fault.equals("incorrect-user")
                                    ? f.users.get(name(f.users, "other"))
                                    : actor);
                    insert.executeUpdate();
                    try (var statement = connection.createStatement();
                            var rows =
                                    statement.executeQuery(
                                            "SELECT count(*) FROM vault.custody_event WHERE evidence_id='"
                                                    + id
                                                    + "'")) {
                        assertThat(rows.next()).isTrue();
                        assertThat(rows.getInt(1)).isEqualTo(1);
                    }
                    org.assertj.core.api.Assertions.assertThatThrownBy(
                                    () -> {
                                        if (fault.equals("immediate"))
                                            try (var statement = connection.createStatement()) {
                                                statement.execute("SET CONSTRAINTS ALL IMMEDIATE");
                                            }
                                        else connection.commit();
                                    })
                            .isInstanceOfSatisfying(
                                    java.sql.SQLException.class,
                                    exception ->
                                            assertThat(exception.getSQLState()).isEqualTo("23514"));
                } finally {
                    connection.rollback();
                }
            }
            for (String table :
                    java.util.List.of(
                            "initial_custody",
                            "custody_state",
                            "custody_transfer",
                            "custody_event",
                            "custody_audit"))
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault."
                                                + table
                                                + " WHERE evidence_id=?",
                                        Integer.class,
                                        id))
                        .isZero();
            assertThat(runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", id))
                    .isEqualTo(acquisition);
            assertThat(
                            runtimeJdbc.queryForMap(
                                    "SELECT * FROM vault.evidence_ingestion WHERE evidence_id=?",
                                    id))
                    .isEqualTo(ingestion);
            assertThat(
                            runtimeJdbc.queryForList(
                                    "SELECT * FROM vault.evidence_read_event WHERE evidence_id=?",
                                    f.id))
                    .isEqualTo(readAudit);
            assertThat(java.nio.file.Files.readAllBytes(objectPath(f))).isEqualTo(ciphertext);
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
        }
    }

    @Test
    void acceptanceRechecksWallClockAfterBlockedRequesterPolicyLock() throws Exception {
        try (var f = readable("deadline.bin");
                var workers = java.util.concurrent.Executors.newSingleThreadExecutor();
                var blocker = migrationJdbc().getDataSource().getConnection();
                var monitor =
                        java.sql.DriverManager.getConnection(
                                POSTGRES.getJdbcUrl(),
                                POSTGRES.getUsername(),
                                POSTGRES.getPassword())) {
            String analyst = recipient(f);
            UUID id = UUID.randomUUID();
            custody(f, f.owner, "REQUEST", id, f.users.get(analyst), 0, "Request");
            var acquisition =
                    runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id);
            byte[] ciphertext = java.nio.file.Files.readAllBytes(objectPath(f));
            blocker.setAutoCommit(false);
            try (var lock =
                    blocker.prepareStatement(
                            "SELECT id FROM vault.user_identity WHERE id=? FOR UPDATE")) {
                lock.setObject(1, f.users.get(f.owner));
                lock.executeQuery().close();
            }
            int pid;
            try (var statement = blocker.createStatement();
                    var rows = statement.executeQuery("SELECT pg_backend_pid()")) {
                rows.next();
                pid = rows.getInt(1);
            }
            try (var statement = monitor.createStatement()) {
                statement.execute("SET statement_timeout='7s'");
            }
            migrationJdbc()
                    .update(
                            "UPDATE vault.custody_transfer SET expires_at=clock_timestamp()+interval '5 seconds' WHERE id=?",
                            id);
            var acceptance =
                    workers.submit(() -> {
                        try {
                            custody(f, analyst, "ACCEPT", id, null, 1, "Accept");
                            return 200;
                        } catch (org.springframework.web.server.ResponseStatusException exception) {
                            return exception.getStatusCode().value();
                        }
                    });
            try {
                boolean waiting = false;
                long bound = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(4);
                while (System.nanoTime() < bound && !waiting) {
                    try (var query =
                            monitor.prepareStatement(
                                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE usename='runtime_test' AND state='active' AND query LIKE '%vault.custody_operation%' AND ?=ANY(pg_blocking_pids(pid)))")) {
                        query.setInt(1, pid);
                        try (var rows = query.executeQuery()) {
                            rows.next();
                            waiting = rows.getBoolean(1);
                        }
                    }
                    if (!waiting)
                        Thread.sleep(
                                10); // Poll observed lock state; never assume elapsed time means
                    // blocked.
                }
                assertThat(waiting)
                        .as("acceptance must be blocked on the requester policy lock")
                        .isTrue();
                try (var query =
                        monitor.prepareStatement(
                                "SELECT expires_at>clock_timestamp() FROM vault.custody_transfer WHERE id=?")) {
                    query.setObject(1, id);
                    try (var rows = query.executeQuery()) {
                        rows.next();
                        assertThat(rows.getBoolean(1)).isTrue();
                    }
                }
                // Database-controlled wait to this exact fixture deadline, with a bounded statement
                // timeout.
                try (var query =
                        monitor.prepareStatement(
                                "SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM expires_at-clock_timestamp()))+0.01) FROM vault.custody_transfer WHERE id=?")) {
                    query.setObject(1, id);
                    query.executeQuery().close();
                }
                try (var query =
                        monitor.prepareStatement(
                                "SELECT expires_at<=clock_timestamp() FROM vault.custody_transfer WHERE id=?")) {
                    query.setObject(1, id);
                    try (var rows = query.executeQuery()) {
                        rows.next();
                        assertThat(rows.getBoolean(1)).isTrue();
                    }
                }
                assertThat(acceptance.isDone()).isFalse();
            } finally {
                blocker.commit();
            }
            assertThat(acceptance.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(409);
            assertThat(custodian(f)).isEqualTo(f.users.get(f.owner));
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT version FROM vault.custody_state WHERE evidence_id=?",
                                    Long.class,
                                    f.id))
                    .isEqualTo(1);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT state FROM vault.custody_transfer WHERE id=?",
                                    String.class,
                                    id))
                    .isEqualTo("PENDING");
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_event WHERE evidence_id=?",
                                    Integer.class,
                                    f.id))
                    .isEqualTo(2);
            assertThat(
                            runtimeJdbc.queryForObject(
                                    "SELECT count(*) FROM vault.custody_audit WHERE transfer_id=? AND action='ACCEPT' AND status=409",
                                    Integer.class,
                                    id))
                    .isEqualTo(1);
            assertThat(runtimeJdbc.queryForMap("SELECT * FROM vault.evidence WHERE id=?", f.id))
                    .isEqualTo(acquisition);
            assertThat(java.nio.file.Files.readAllBytes(objectPath(f))).isEqualTo(ciphertext);
        }
    }
}
