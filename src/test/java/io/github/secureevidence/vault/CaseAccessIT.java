package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;

class CaseAccessIT extends IntegrationTestBase {
    @Test
    void creatorCanRetrieveAndListOnlyTheirCasesAndAdminHasNoBypass() throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            String owner = name(users, "investigator");
            String id = create(client, owner);
            var response = api(client, owner, "GET", "/api/cases/" + id, "", false);
            assertThat(response.statusCode()).isEqualTo(200);
            assertThat(json(response.body(), "createdBy")).isEqualTo(users.get(owner).toString());
            assertThat(json(response.body(), "responsibleInvestigator"))
                    .isEqualTo(users.get(owner).toString());
            assertThat(json(response.body(), "createdAt")).isNotBlank();
            assertThat(api(client, owner, "GET", "/api/cases", "", false).body()).contains(id);
            for (String prefix : new String[] {"other", "admin", "analyst", "auditor"}) {
                assertThat(
                                api(
                                                client,
                                                name(users, prefix),
                                                "GET",
                                                "/api/cases/" + id,
                                                "",
                                                false)
                                        .statusCode())
                        .isEqualTo(404);
                assertThat(api(client, name(users, prefix), "GET", "/api/cases", "", false).body())
                        .isEqualTo("[]");
            }
        }
    }

    @Test
    void membershipGrantsAreScopedAndDoNotAllowAnalystToManageMembers() throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            String owner = name(users, "investigator"),
                    analyst = name(users, "analyst"),
                    other = name(users, "other");
            String first = create(client, owner), second = create(client, other);
            var grant =
                    api(
                            client,
                            owner,
                            "POST",
                            "/api/cases/" + first + "/memberships",
                            assignment(users.get(analyst), "ANALYST"),
                            true);
            assertThat(grant.statusCode()).isEqualTo(201);
            assertThat(api(client, analyst, "GET", "/api/cases/" + first, "", false).statusCode())
                    .isEqualTo(200);
            assertThat(api(client, analyst, "GET", "/api/cases/" + second, "", false).statusCode())
                    .isEqualTo(404);
            assertThat(api(client, analyst, "GET", "/api/cases", "", false).body())
                    .contains(first)
                    .doesNotContain(second);
            assertThat(
                            api(
                                            client,
                                            analyst,
                                            "POST",
                                            "/api/cases/" + first + "/memberships",
                                            assignment(users.get(other), "MANAGER"),
                                            true)
                                    .statusCode())
                    .isEqualTo(403);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + second + "/memberships",
                                            assignment(users.get(analyst), "ANALYST"),
                                            true)
                                    .statusCode())
                    .isEqualTo(403);
            assertThat(
                            api(
                                            client,
                                            name(users, "admin"),
                                            "POST",
                                            "/api/cases/" + first + "/memberships",
                                            assignment(users.get(other), "MANAGER"),
                                            true)
                                    .statusCode())
                    .isEqualTo(403);
        }
    }

    @Test
    void rejectsPrivilegeEscalationDuplicateAssignmentsAndInvalidInput(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            String owner = name(users, "investigator"), id = create(client, owner);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + id + "/memberships",
                                            assignment(
                                                    users.get(name(users, "analyst")), "MANAGER"),
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + id + "/memberships",
                                            assignment(
                                                    users.get(name(users, "disabled")),
                                                    "INVESTIGATOR"),
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + id + "/memberships",
                                            assignment(users.get(owner), "MANAGER"),
                                            true)
                                    .statusCode())
                    .isEqualTo(409);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases",
                                            "{\"title\":\" \",\"description\":\"\"}",
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            String rejectedTitle = UUID.randomUUID().toString().repeat(6);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases",
                                            "{\"title\":\""
                                                    + rejectedTitle
                                                    + "\",\"description\":\"\"}",
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(output.toString()).doesNotContain(rejectedTitle);
            assertThat(
                            api(client, owner, "POST", "/api/cases/invalid/memberships", "{}", true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + id + "/memberships",
                                            "{}",
                                            true)
                                    .statusCode())
                    .isEqualTo(400);
            assertThat(
                            api(
                                            client,
                                            name(users, "admin"),
                                            "POST",
                                            "/api/cases",
                                            "{\"title\":\"case\",\"description\":\"\"}",
                                            true)
                                    .statusCode())
                    .isEqualTo(403);
        }
    }

    @Test
    void databaseConstraintsAndRuntimePrivilegesProtectIdentityAndHistory() throws Exception {
        var users = seedIdentities();
        var migration =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        var runtime =
                new org.springframework.jdbc.core.JdbcTemplate(context.getBean(DataSource.class));
        UUID user = users.get(name(users, "investigator"));
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        runtime.update(
                                "UPDATE vault.user_identity SET active=false WHERE id=?", user))
                .isInstanceOf(org.springframework.dao.DataAccessException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> runtime.update("DELETE FROM vault.security_event"))
                .isInstanceOf(org.springframework.dao.DataAccessException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "INSERT INTO vault.user_identity(id,username,password_hash,role) SELECT ?,username,password_hash,role FROM vault.user_identity WHERE id=?",
                                UUID.randomUUID(),
                                user))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'ANALYST',?)",
                                UUID.randomUUID(),
                                user,
                                user))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "UPDATE vault.user_identity SET password_hash='plaintext' WHERE id=?",
                                user))
                .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        try (var client = browser()) {
            String id = create(client, name(users, "investigator"));
            assertThat(
                            runtime.queryForObject(
                                    "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='CASE_CREATED'",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isEqualTo(1);
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            migration.update(
                                    "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'MANAGER',?)",
                                    UUID.fromString(id),
                                    user,
                                    user))
                    .isInstanceOf(org.springframework.dao.DataIntegrityViolationException.class);
        }
    }

    @Test
    void disabledAccountsAndRevokedMembershipsLoseAccessOnSubsequentRequests() throws Exception {
        var users = seedIdentities();
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        String owner = name(users, "investigator"), analyst = name(users, "analyst");
        try (var client = browser()) {
            String id = create(client, owner);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases/" + id + "/memberships",
                                            assignment(users.get(analyst), "ANALYST"),
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
            assertThat(api(client, analyst, "GET", "/api/cases/" + id, "", false).statusCode())
                    .isEqualTo(200);
            jdbc.update(
                    "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?",
                    UUID.fromString(id),
                    users.get(analyst));
            assertThat(api(client, analyst, "GET", "/api/cases/" + id, "", false).statusCode())
                    .isEqualTo(404);
            assertThat(api(client, analyst, "GET", "/api/cases", "", false).body()).isEqualTo("[]");
            jdbc.update("UPDATE vault.user_identity SET active=false WHERE id=?", users.get(owner));
            assertThat(api(client, owner, "GET", "/api/cases/" + id, "", false).statusCode())
                    .isEqualTo(401);
            assertThat(
                            jdbc.queryForObject(
                                    "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='CASE_ACCESS_DENIED'",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isEqualTo(1);
        }
    }

    @Test
    void auditFailureRollsBackCaseCreationAndMembershipGrant(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        var users = seedIdentities();
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        String owner = name(users, "investigator");
        try (var client = browser()) {
            String id = create(client, owner);
            long before =
                    jdbc.queryForObject(
                            "SELECT count(*) FROM vault.investigation_case", Long.class);
            jdbc.execute("REVOKE INSERT ON vault.security_event FROM runtime_test");
            try {
                assertThat(
                                api(
                                                client,
                                                owner,
                                                "POST",
                                                "/api/cases",
                                                "{\"title\":\"Rollback\",\"description\":\"\"}",
                                                true)
                                        .statusCode())
                        .isEqualTo(500);
                assertThat(
                                api(
                                                client,
                                                owner,
                                                "POST",
                                                "/api/cases/" + id + "/memberships",
                                                assignment(
                                                        users.get(name(users, "analyst")),
                                                        "ANALYST"),
                                                true)
                                        .statusCode())
                        .isEqualTo(500);
                assertThat(
                                jdbc.queryForObject(
                                        "SELECT count(*) FROM vault.investigation_case",
                                        Long.class))
                        .isEqualTo(before);
                assertThat(
                                jdbc.queryForObject(
                                        "SELECT count(*) FROM vault.case_membership WHERE case_id=?",
                                        Long.class,
                                        UUID.fromString(id)))
                        .isEqualTo(1);
                assertThat(
                                api(
                                                client,
                                                name(users, "other"),
                                                "GET",
                                                "/api/cases/" + id,
                                                "",
                                                false)
                                        .statusCode())
                        .isEqualTo(404);
                assertThat(output.toString()).doesNotContain(LOGIN_PASSWORD, LOGIN_HASH);
            } finally {
                jdbc.execute("GRANT INSERT ON vault.security_event TO runtime_test");
            }
        }
    }

    @Test
    void servicesRequireAnAuthenticatedVaultPrincipalOutsideHttp() {
        var service = context.getBean(io.github.secureevidence.vault.cases.CaseService.class);
        org.springframework.security.core.context.SecurityContextHolder.clearContext();
        org.assertj.core.api.Assertions.assertThatThrownBy(service::list)
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        org.assertj.core.api.Assertions.assertThatThrownBy(
                        () -> service.create("Case", "Description"))
                .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
    }

    @Test
    void concurrentDenialsReleaseBusinessConnectionsBeforeAuditing(
            org.springframework.boot.test.system.CapturedOutput output) throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator"), outsider = name(users, "other");
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        var pool =
                context.getBean(DataSource.class).unwrap(com.zaxxer.hikari.HikariDataSource.class);
        assertThat(pool.getMaximumPoolSize()).isEqualTo(2);
        var timeoutCounter =
                context.getBean(io.micrometer.core.instrument.MeterRegistry.class)
                        .get("hikaricp.connections.timeout")
                        .counter();
        double timeoutsBefore = timeoutCounter.count();
        var targets = java.util.Set.of(UUID.randomUUID(), UUID.randomUUID());
        var readsReached = new java.util.concurrent.CountDownLatch(2);
        var releaseReads = new java.util.concurrent.CountDownLatch(1);
        try (var client = browser();
                var workers = java.util.concurrent.Executors.newFixedThreadPool(3)) {
            String legitimateCase = create(client, owner);
            // Only pause the two denied lookups, after real SQL has acquired both pool connections.
            org.mockito.Mockito.doAnswer(
                            invocation -> {
                                Object result = invocation.callRealMethod();
                                Object[] parameters = (Object[]) invocation.getRawArguments()[2];
                                if (targets.contains(parameters[0])) {
                                    readsReached.countDown();
                                    if (!releaseReads.await(
                                            10, java.util.concurrent.TimeUnit.SECONDS))
                                        throw new AssertionError(
                                                "Timed out waiting to release denied business reads");
                                }
                                return result;
                            })
                    .when(runtimeJdbc)
                    .query(
                            org.mockito.ArgumentMatchers.startsWith(
                                    "SELECT c.* FROM vault.investigation_case"),
                            org.mockito.ArgumentMatchers
                                    .<org.springframework.jdbc.core.RowMapper<Object>>any(),
                            org.mockito.ArgumentMatchers.any(Object[].class));
            try {
                var denied =
                        new java.util.ArrayList<
                                java.util.concurrent.Future<HttpResponse<String>>>();
                for (UUID target : targets) {
                    denied.add(
                            workers.submit(() ->
                                    client.send(
                                            HttpRequest.newBuilder(uri("/api/cases/" + target))
                                                    .timeout(java.time.Duration.ofSeconds(15))
                                                    .header(
                                                            "Authorization",
                                                            auth(outsider, LOGIN_PASSWORD))
                                                    .GET()
                                                    .build(),
                                            HttpResponse.BodyHandlers.ofString())));
                }
                assertThat(readsReached.await(10, java.util.concurrent.TimeUnit.SECONDS))
                        .as("both real denied case reads must hold their business connections")
                        .isTrue();
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isEqualTo(2);
                var legitimate =
                        workers.submit(() ->
                                client.send(
                                        HttpRequest.newBuilder(uri("/api/cases/" + legitimateCase))
                                                .timeout(java.time.Duration.ofSeconds(15))
                                                .header(
                                                        "Authorization",
                                                        auth(owner, LOGIN_PASSWORD))
                                                .GET()
                                                .build(),
                                        HttpResponse.BodyHandlers.ofString()));
                // Prove a legitimate request is queued while both business connections are
                // occupied.
                org.awaitility.Awaitility.await()
                        .pollInterval(java.time.Duration.ofMillis(10))
                        .atMost(java.time.Duration.ofSeconds(2))
                        .until(() ->
                                pool.getHikariPoolMXBean().getThreadsAwaitingConnection() >= 1);
                releaseReads.countDown();
                for (var response : denied)
                    assertThat(response.get(15, java.util.concurrent.TimeUnit.SECONDS).statusCode())
                            .isEqualTo(404);
                assertThat(legitimate.get(15, java.util.concurrent.TimeUnit.SECONDS).statusCode())
                        .isEqualTo(200);
                assertThat(timeoutCounter.count()).isEqualTo(timeoutsBefore);
                for (UUID target : targets) {
                    assertThat(
                                    jdbc.queryForObject(
                                            "SELECT count(*) FROM vault.security_event WHERE actor_id=? AND case_id=? AND action='CASE_ACCESS_DENIED' AND target_user_id=?",
                                            Integer.class,
                                            users.get(outsider),
                                            target,
                                            users.get(outsider)))
                            .isEqualTo(1);
                }
                assertThat(output.toString())
                        .doesNotContain(
                                "Case denial audit persistence failed",
                                "Connection is not available",
                                LOGIN_PASSWORD,
                                LOGIN_HASH);
            } finally {
                releaseReads.countDown();
                org.mockito.Mockito.reset(runtimeJdbc);
            }
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"title", "description"})
    void apiRejectsNulWithoutPersistingOrLoggingInput(
            String field, org.springframework.boot.test.system.CapturedOutput output)
            throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String marker = UUID.randomUUID().toString();
        String invalid = marker + (char) 0;
        var request =
                new io.github.secureevidence.vault.cases.CaseController.CreateCase(
                        field.equals("title") ? invalid : "Case",
                        field.equals("description") ? invalid : "Description");
        assertThat(context.getBean(jakarta.validation.Validator.class).validate(request))
                .extracting(violation -> violation.getPropertyPath().toString())
                .containsExactly(field);
        String body =
                context.getBean(tools.jackson.databind.ObjectMapper.class)
                        .writeValueAsString(
                                java.util.Map.of(
                                        "title",
                                        field.equals("title") ? invalid : "Case",
                                        "description",
                                        field.equals("description") ? invalid : "Description"));
        try (var client = browser()) {
            var response = api(client, owner, "POST", "/api/cases", body, true);
            assertThat(response.statusCode()).isEqualTo(400);
            assertThat(response.body()).doesNotContain(marker, "password", "Exception", "INSERT");
            assertNoCaseOrSuccessfulCreationAudit(users.get(owner));
            assertThat(output.toString()).doesNotContain(marker, LOGIN_PASSWORD, LOGIN_HASH);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"title", "description"})
    void serviceRejectsNulWithoutPersistingOrLoggingInput(
            String field, org.springframework.boot.test.system.CapturedOutput output) {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String marker = UUID.randomUUID().toString();
        String invalid = marker + (char) 0;
        var identities =
                context.getBean(io.github.secureevidence.vault.identity.IdentityService.class);
        var principal = identities.loadUserByUsername(owner);
        var security =
                org.springframework.security.core.context.SecurityContextHolder
                        .createEmptyContext();
        security.setAuthentication(
                org.springframework.security.authentication.UsernamePasswordAuthenticationToken
                        .authenticated(principal, null, principal.getAuthorities()));
        org.springframework.security.core.context.SecurityContextHolder.setContext(security);
        try {
            org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                            context.getBean(io.github.secureevidence.vault.cases.CaseService.class)
                                    .create(
                                            field.equals("title") ? invalid : "Case",
                                            field.equals("description") ? invalid : "Description"))
                    .isInstanceOfSatisfying(
                            org.springframework.web.server.ResponseStatusException.class,
                            exception -> {
                                assertThat(exception.getStatusCode().value()).isEqualTo(400);
                                assertThat(exception.getMessage()).doesNotContain(marker);
                            });
            assertNoCaseOrSuccessfulCreationAudit(users.get(owner));
            assertThat(output.toString()).doesNotContain(marker, LOGIN_PASSWORD, LOGIN_HASH);
        } finally {
            org.springframework.security.core.context.SecurityContextHolder.clearContext();
        }
    }

    @Test
    void caseServiceRejectsAmbientTransactionsBeforeAcquiringNestedConnections() {
        var transaction =
                new org.springframework.transaction.support.TransactionTemplate(
                        context.getBean(
                                org.springframework.transaction.PlatformTransactionManager.class));
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                        transaction.execute(status ->
                                context.getBean(
                                                io.github.secureevidence.vault.cases.CaseService
                                                        .class)
                                        .list()))
                .isInstanceOf(
                        org.springframework.transaction.IllegalTransactionStateException.class);
    }
}
