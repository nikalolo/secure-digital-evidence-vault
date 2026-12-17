package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import javax.sql.DataSource;
import org.junit.jupiter.api.Test;

class MembershipConcurrencyIT extends IntegrationTestBase {
    private MembershipFixture membershipFixture() {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var created = new java.util.concurrent.atomic.AtomicReference<UUID>();
        asUser(
                owner,
                () ->
                        created.set(
                                context.getBean(
                                                io.github.secureevidence.vault.cases.CaseService
                                                        .class)
                                        .create("Membership race", "Synthetic policy fixture")
                                        .id()));
        return new MembershipFixture(
                created.get(), users.get(owner), users.get(name(users, "analyst")), owner);
    }

    private int grantMembership(MembershipFixture f) {
        var result = new java.util.concurrent.atomic.AtomicInteger(201);
        asUser(
                f.owner,
                () -> {
                    try {
                        context.getBean(io.github.secureevidence.vault.cases.CaseService.class)
                                .assign(
                                        f.caseId,
                                        f.target,
                                        io.github.secureevidence.vault.cases.CaseMembership
                                                .Responsibility.ANALYST);
                    } catch (org.springframework.web.server.ResponseStatusException exception) {
                        result.set(exception.getStatusCode().value());
                    }
                });
        return result.get();
    }

    private void assertMembershipOutcome(MembershipFixture f, int grants, int denials) {
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.case_membership WHERE case_id=? AND user_id=?",
                                Integer.class,
                                f.caseId,
                                f.target))
                .isEqualTo(grants);
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.security_event WHERE case_id=? AND actor_id=? AND target_user_id=? AND action='MEMBERSHIP_ASSIGNED'",
                                Integer.class,
                                f.caseId,
                                f.actor,
                                f.target))
                .isEqualTo(grants);
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.security_event WHERE case_id=? AND actor_id=? AND action='MEMBERSHIP_DENIED'",
                                Integer.class,
                                f.caseId,
                                f.actor))
                .isEqualTo(denials);
    }

    @Test
    void membershipGrantRejectsTargetInsertedAfterIdentityLockSnapshot() throws Exception {
        var existing = membershipFixture();
        var f =
                new MembershipFixture(
                        existing.caseId, existing.actor, UUID.randomUUID(), existing.owner);
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT count(*) FROM vault.user_identity WHERE id=?",
                                Integer.class,
                                f.target))
                .isZero();
        try (var workers = java.util.concurrent.Executors.newSingleThreadExecutor();
                var blocker = migrationJdbc().getDataSource().getConnection();
                var monitor =
                        java.sql.DriverManager.getConnection(
                                POSTGRES.getJdbcUrl(),
                                POSTGRES.getUsername(),
                                POSTGRES.getPassword())) {
            blocker.setAutoCommit(false);
            try {
                try (var lock =
                        blocker.prepareStatement(
                                "SELECT id FROM vault.user_identity WHERE id=? FOR UPDATE")) {
                    lock.setObject(1, f.actor);
                    lock.executeQuery().close();
                }
                var grant = workers.submit(() -> grantMembership(f));
                // The identity SELECT has started with the target absent, and is
                // actually waiting on the actor; no client timing assumption.
                awaitDatabaseBlock(monitor, backendPid(blocker), null);
                migrationJdbc()
                        .update(
                                "INSERT INTO vault.user_identity(id,username,password_hash,role) VALUES (?,?,?,'ANALYST')",
                                f.target,
                                "late-target-" + UUID.randomUUID(),
                                LOGIN_HASH);
                assertThat(grant.isDone()).isFalse();
                blocker.commit();
                assertThat(grant.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(400);
                assertMembershipOutcome(f, 0, 0);
            } finally {
                blocker.rollback();
            }
        }
        // A fresh attempt can lock the now-existing target and succeed.
        assertThat(grantMembership(f)).isEqualTo(201);
        assertMembershipOutcome(f, 1, 0);
    }

    @Test
    void membershipGrantRejectsManagerInsertedAfterMembershipLockQuery() throws Exception {
        var f = membershipFixture();
        var migration = migrationJdbc();
        assertThat(
                        migration.update(
                                "DELETE FROM vault.case_membership WHERE case_id=? AND user_id=?",
                                f.caseId,
                                f.actor))
                .isEqualTo(1);
        String definition =
                migration.queryForObject(
                        "SELECT pg_get_functiondef('vault.lock_membership_grant_authorization(uuid,uuid,uuid,text)'::regprocedure)",
                        String.class);
        int lockingEnd = definition.lastIndexOf("FOR SHARE;");
        assertThat(lockingEnd).isGreaterThan(0);
        lockingEnd += "FOR SHARE;".length();
        assertThat(definition.substring(0, lockingEnd)).contains("FROM vault.case_membership");
        int barrier = UUID.randomUUID().hashCode();
        // Test-only SQL instrumentation in this disposable database: pause after
        // the real membership locking query and before the real policy decision.
        // An IF expression does not change the enclosing PL/pgSQL FOUND value;
        // do not use PERFORM here or replace any authorization/locking SQL.
        String instrumented =
                definition.substring(0, lockingEnd)
                        + "\n IF pg_catalog.pg_advisory_xact_lock(1879001,"
                        + barrier
                        + ") IS NULL THEN NULL; END IF;\n"
                        + definition.substring(lockingEnd);
        migration.execute(instrumented);
        try {
            try (var workers = java.util.concurrent.Executors.newSingleThreadExecutor();
                    var blocker = migration.getDataSource().getConnection();
                    var monitor =
                            java.sql.DriverManager.getConnection(
                                    POSTGRES.getJdbcUrl(),
                                    POSTGRES.getUsername(),
                                    POSTGRES.getPassword())) {
                blocker.setAutoCommit(false);
                try {
                    try (var lock =
                            blocker.prepareStatement("SELECT pg_advisory_xact_lock(1879001,?)")) {
                        lock.setInt(1, barrier);
                        lock.executeQuery().close();
                    }
                    var grant = workers.submit(() -> grantMembership(f));
                    awaitDatabaseBlock(monitor, backendPid(blocker), null);
                    migration.update(
                            "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'MANAGER',?)",
                            f.caseId,
                            f.actor,
                            f.actor);
                    assertThat(grant.isDone()).isFalse();
                    blocker.commit();
                    assertThat(grant.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(403);
                    assertMembershipOutcome(f, 0, 1);
                } finally {
                    blocker.rollback();
                }
            }
        } finally {
            migration.execute(definition);
        }
        assertThat(
                        migration.queryForObject(
                                "SELECT pg_get_functiondef('vault.lock_membership_grant_authorization(uuid,uuid,uuid,text)'::regprocedure)",
                                String.class))
                .isEqualTo(definition);
        assertThat(grantMembership(f)).isEqualTo(201);
        assertMembershipOutcome(f, 1, 1);
    }

    @Test
    void membershipGrantWithExistingLockedPolicyRowsSucceedsAndAudits() {
        var f = membershipFixture();
        assertThat(grantMembership(f)).isEqualTo(201);
        assertMembershipOutcome(f, 1, 0);
    }

    @Test
    void membershipLockHelperRejectsMissingActorEvenWithEligibleTarget() {
        var f = membershipFixture();
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT vault.lock_membership_grant_authorization(?,?,?,?)",
                                Integer.class,
                                f.caseId,
                                UUID.randomUUID(),
                                f.target,
                                "ANALYST"))
                .isEqualTo(403);
        assertMembershipOutcome(f, 0, 0);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {
                "revocation",
                "actor-inactive",
                "actor-role",
                "target-inactive",
                "target-role",
                "manager-demotion"
            })
    void membershipPolicyMutationCommittingFirstDeniesBlockedGrant(String change) throws Exception {
        var f = membershipFixture();
        try (var workers = java.util.concurrent.Executors.newSingleThreadExecutor();
                var writer = migrationJdbc().getDataSource().getConnection();
                var monitor =
                        java.sql.DriverManager.getConnection(
                                POSTGRES.getJdbcUrl(),
                                POSTGRES.getUsername(),
                                POSTGRES.getPassword())) {
            writer.setAutoCommit(false);
            try {
                mutateMembershipPolicy(writer, f, change);
                var grant = workers.submit(() -> grantMembership(f));
                awaitDatabaseBlock(monitor, backendPid(writer), null);
                assertThat(grant.isDone()).isFalse();
                writer.commit();
                assertThat(grant.get(10, java.util.concurrent.TimeUnit.SECONDS))
                        .isEqualTo(change.startsWith("target") ? 400 : 403);
                assertMembershipOutcome(f, 0, change.startsWith("target") ? 0 : 1);
            } finally {
                writer.rollback();
            }
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(
            strings = {
                "revocation",
                "actor-inactive",
                "actor-role",
                "target-inactive",
                "target-role",
                "manager-demotion"
            })
    void membershipFinalPolicyLocksHoldUntilGrantAndAuditCommit(String change) throws Exception {
        var f = membershipFixture();
        var checked = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var grantPid = new java.util.concurrent.atomic.AtomicInteger();
        // Instrument only after the real database helper has evaluated and locked policy.
        // Neither authorization nor PostgreSQL's locking behavior is mocked.
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            Object result = invocation.callRealMethod();
                            assertThat(result).isEqualTo(200);
                            grantPid.set(
                                    runtimeJdbc.queryForObject(
                                            "SELECT pg_backend_pid()", Integer.class));
                            checked.countDown();
                            if (!release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                                throw new AssertionError("Grant release timed out");
                            return result;
                        })
                .when(runtimeJdbc)
                .queryForObject(
                        org.mockito.ArgumentMatchers.contains(
                                "vault.lock_membership_grant_authorization"),
                        org.mockito.ArgumentMatchers.eq(Integer.class),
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
                var grant = workers.submit(() -> grantMembership(f));
                assertThat(checked.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                int writerPid = backendPid(writer);
                var mutation =
                        workers.submit(() -> {
                            mutateMembershipPolicy(writer, f, change);
                            // The update can finish only after the grant transaction commits.
                            try (var query =
                                    writer.prepareStatement(
                                            "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='MEMBERSHIP_ASSIGNED'")) {
                                query.setObject(1, f.caseId);
                                try (var rows = query.executeQuery()) {
                                    rows.next();
                                    return rows.getInt(1);
                                }
                            }
                        });
                awaitDatabaseBlock(monitor, grantPid.get(), writerPid);
                assertThat(mutation.isDone()).isFalse();
                assertMembershipOutcome(f, 0, 0);
                release.countDown();
                assertThat(grant.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(201);
                assertThat(mutation.get(10, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo(1);
                assertMembershipOutcome(f, 1, 0);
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
    void membershipTransactionFailureRollsBackAlreadyInsertedAuditAndReleasesPolicyLocks()
            throws Exception {
        var f = membershipFixture();
        var migration = migrationJdbc();
        migration.execute(
                "CREATE FUNCTION vault.fail_membership_insert() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic membership failure'; END $$");
        migration.execute(
                "CREATE TRIGGER fail_membership_insert BEFORE INSERT ON vault.case_membership FOR EACH ROW EXECUTE FUNCTION vault.fail_membership_insert()");
        try {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> grantMembership(f))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
            assertMembershipOutcome(f, 0, 0);
        } finally {
            migration.execute("DROP TRIGGER fail_membership_insert ON vault.case_membership");
            migration.execute("DROP FUNCTION vault.fail_membership_insert()");
        }
        try (var connection = migration.getDataSource().getConnection();
                var statement = connection.createStatement()) {
            statement.execute("SET lock_timeout='500ms'");
            mutateMembershipPolicy(connection, f, "revocation");
        }
        assertThat(grantMembership(f)).isEqualTo(403);
        assertMembershipOutcome(f, 0, 1);
    }

    @Test
    void concurrentReciprocalMembershipGrantsAndQueuedDenialUseTwoConnectionsWithoutDeadlock()
            throws Exception {
        var users = seedIdentities();
        String first = name(users, "investigator"), second = name(users, "other");
        var service = context.getBean(io.github.secureevidence.vault.cases.CaseService.class);
        var cases = new java.util.ArrayList<UUID>();
        for (String owner : java.util.List.of(first, second))
            asUser(owner, () -> cases.add(service.create("Reciprocal", "Synthetic").id()));
        var pool =
                context.getBean(DataSource.class).unwrap(com.zaxxer.hikari.HikariDataSource.class);
        assertThat(pool.getMaximumPoolSize()).isEqualTo(2);
        var timeouts =
                context.getBean(io.micrometer.core.instrument.MeterRegistry.class)
                        .get("hikaricp.connections.timeout")
                        .counter();
        double before = timeouts.count();
        var checked = new java.util.concurrent.CountDownLatch(2);
        var release = new java.util.concurrent.CountDownLatch(1);
        org.mockito.Mockito.doAnswer(
                        invocation -> {
                            Object result = invocation.callRealMethod();
                            if (Integer.valueOf(200).equals(result)) {
                                checked.countDown();
                                if (!release.await(10, java.util.concurrent.TimeUnit.SECONDS))
                                    throw new AssertionError("Concurrent grant release timed out");
                            }
                            return result;
                        })
                .when(runtimeJdbc)
                .queryForObject(
                        org.mockito.ArgumentMatchers.contains(
                                "vault.lock_membership_grant_authorization"),
                        org.mockito.ArgumentMatchers.eq(Integer.class),
                        org.mockito.ArgumentMatchers.any(Object[].class));
        try (var workers = java.util.concurrent.Executors.newFixedThreadPool(3)) {
            try {
                var one =
                        workers.submit(() ->
                                asUser(
                                        first,
                                        () ->
                                                service.assign(
                                                        cases.get(0),
                                                        users.get(second),
                                                        io.github.secureevidence.vault.cases
                                                                .CaseMembership.Responsibility
                                                                .MANAGER)));
                var two =
                        workers.submit(() ->
                                asUser(
                                        second,
                                        () ->
                                                service.assign(
                                                        cases.get(1),
                                                        users.get(first),
                                                        io.github.secureevidence.vault.cases
                                                                .CaseMembership.Responsibility
                                                                .MANAGER)));
                assertThat(checked.await(10, java.util.concurrent.TimeUnit.SECONDS)).isTrue();
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isEqualTo(2);
                var denied =
                        workers.submit(() -> {
                            asUser(
                                    name(users, "analyst"),
                                    () ->
                                            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                                            service.assign(
                                                                    cases.get(0),
                                                                    users.get(second),
                                                                    io.github.secureevidence.vault
                                                                            .cases.CaseMembership
                                                                            .Responsibility
                                                                            .MANAGER))
                                                    .isInstanceOfSatisfying(
                                                            org.springframework.web.server
                                                                    .ResponseStatusException.class,
                                                            e ->
                                                                    assertThat(
                                                                                    e.getStatusCode()
                                                                                            .value())
                                                                            .isEqualTo(403)));
                        });
                org.awaitility.Awaitility.await()
                        .pollInterval(java.time.Duration.ofMillis(10))
                        .atMost(java.time.Duration.ofSeconds(2))
                        .until(() -> pool.getHikariPoolMXBean().getThreadsAwaitingConnection() > 0);
                release.countDown();
                one.get(10, java.util.concurrent.TimeUnit.SECONDS);
                two.get(10, java.util.concurrent.TimeUnit.SECONDS);
                denied.get(10, java.util.concurrent.TimeUnit.SECONDS);
                assertThat(timeouts.count()).isEqualTo(before);
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.security_event WHERE case_id IN (?,?) AND action='MEMBERSHIP_ASSIGNED'",
                                        Integer.class,
                                        cases.get(0),
                                        cases.get(1)))
                        .isEqualTo(2);
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='MEMBERSHIP_DENIED'",
                                        Integer.class,
                                        cases.get(0)))
                        .isEqualTo(1);
            } finally {
                release.countDown();
                org.mockito.Mockito.reset(runtimeJdbc);
            }
        }
    }

    @Test
    void membershipLockHelperDoesNotExpandRuntimePolicyMutationPrivileges() {
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT prosecdef AND proconfig @> ARRAY['search_path=pg_catalog, vault'] FROM pg_proc WHERE oid='vault.lock_membership_grant_authorization(uuid,uuid,uuid,text)'::regprocedure",
                                Boolean.class))
                .isTrue();
        assertThat(
                        migrationJdbc()
                                .queryForObject(
                                        "SELECT NOT EXISTS(SELECT 1 FROM pg_proc p CROSS JOIN LATERAL aclexplode(p.proacl) a WHERE p.oid='vault.lock_membership_grant_authorization(uuid,uuid,uuid,text)'::regprocedure AND a.grantee=0 AND a.privilege_type='EXECUTE')",
                                        Boolean.class))
                .isTrue();
        assertThat(
                        runtimeJdbc.queryForObject(
                                "SELECT has_function_privilege(current_user,'vault.lock_membership_grant_authorization(uuid,uuid,uuid,text)','EXECUTE')",
                                Boolean.class))
                .isTrue();
        for (String table : java.util.List.of("user_identity", "case_membership")) {
            for (String privilege : java.util.List.of("UPDATE", "DELETE", "TRUNCATE"))
                assertThat(
                                runtimeJdbc.queryForObject(
                                        "SELECT has_table_privilege(current_user,?,?)",
                                        Boolean.class,
                                        "vault." + table,
                                        privilege))
                        .isFalse();
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            runtimeJdbc.queryForList("SELECT * FROM vault." + table + " FOR SHARE"))
                    .isInstanceOf(org.springframework.dao.DataAccessException.class);
        }
    }
}
