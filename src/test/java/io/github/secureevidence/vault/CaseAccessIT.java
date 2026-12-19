package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import com.zaxxer.hikari.HikariDataSource;
import io.github.secureevidence.vault.cases.CaseController;
import io.github.secureevidence.vault.cases.CaseService;
import io.github.secureevidence.vault.identity.IdentityService;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.validation.Validator;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import javax.sql.DataSource;
import org.assertj.core.api.Assertions;
import org.awaitility.Awaitility;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.mockito.Mockito;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.ObjectMapper;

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
    void rejectsPrivilegeEscalationDuplicateAssignmentsAndInvalidInput(CapturedOutput output)
            throws Exception {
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
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
        var runtime = new JdbcTemplate(context.getBean(DataSource.class));
        UUID user = users.get(name(users, "investigator"));
        Assertions.assertThatThrownBy(() ->
                        runtime.update(
                                "UPDATE vault.user_identity SET active=false WHERE id=?", user))
                .isInstanceOf(DataAccessException.class);
        Assertions.assertThatThrownBy(() -> runtime.update("DELETE FROM vault.security_event"))
                .isInstanceOf(DataAccessException.class);
        Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "INSERT INTO vault.user_identity(id,username,password_hash,role) SELECT ?,username,password_hash,role FROM vault.user_identity WHERE id=?",
                                UUID.randomUUID(),
                                user))
                .isInstanceOf(DataIntegrityViolationException.class);
        Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'ANALYST',?)",
                                UUID.randomUUID(),
                                user,
                                user))
                .isInstanceOf(DataIntegrityViolationException.class);
        Assertions.assertThatThrownBy(() ->
                        migration.update(
                                "UPDATE vault.user_identity SET password_hash='plaintext' WHERE id=?",
                                user))
                .isInstanceOf(DataIntegrityViolationException.class);
        try (var client = browser()) {
            String id = create(client, name(users, "investigator"));
            assertThat(
                            runtime.queryForObject(
                                    "SELECT count(*) FROM vault.security_event WHERE case_id=? AND action='CASE_CREATED'",
                                    Integer.class,
                                    UUID.fromString(id)))
                    .isEqualTo(1);
            Assertions.assertThatThrownBy(() ->
                            migration.update(
                                    "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'MANAGER',?)",
                                    UUID.fromString(id),
                                    user,
                                    user))
                    .isInstanceOf(DataIntegrityViolationException.class);
        }
    }

    @Test
    void disabledAccountsAndRevokedMembershipsLoseAccessOnSubsequentRequests() throws Exception {
        var users = seedIdentities();
        var jdbc =
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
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
    void auditFailureRollsBackCaseCreationAndMembershipGrant(CapturedOutput output)
            throws Exception {
        var users = seedIdentities();
        var jdbc =
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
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
        var service = context.getBean(CaseService.class);
        SecurityContextHolder.clearContext();
        Assertions.assertThatThrownBy(service::list).isInstanceOf(AccessDeniedException.class);
        Assertions.assertThatThrownBy(() -> service.create("Case", "Description"))
                .isInstanceOf(AccessDeniedException.class);
    }

    @Test
    void concurrentDenialsReleaseBusinessConnectionsBeforeAuditing(CapturedOutput output)
            throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator"), outsider = name(users, "other");
        var jdbc =
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
        var pool = context.getBean(DataSource.class).unwrap(HikariDataSource.class);
        assertThat(pool.getMaximumPoolSize()).isEqualTo(2);
        var timeoutCounter =
                context.getBean(MeterRegistry.class).get("hikaricp.connections.timeout").counter();
        double timeoutsBefore = timeoutCounter.count();
        var targets = Set.of(UUID.randomUUID(), UUID.randomUUID());
        var readsReached = new CountDownLatch(2);
        var releaseReads = new CountDownLatch(1);
        try (var client = browser();
                var workers = Executors.newFixedThreadPool(3)) {
            String legitimateCase = create(client, owner);
            // Only pause the two denied lookups, after real SQL has acquired both pool connections.
            Mockito.doAnswer(
                            invocation -> {
                                Object result = invocation.callRealMethod();
                                Object[] parameters = (Object[]) invocation.getRawArguments()[2];
                                if (targets.contains(parameters[0])) {
                                    readsReached.countDown();
                                    if (!releaseReads.await(10, TimeUnit.SECONDS))
                                        throw new AssertionError(
                                                "Timed out waiting to release denied business reads");
                                }
                                return result;
                            })
                    .when(runtimeJdbc)
                    .query(
                            ArgumentMatchers.startsWith("SELECT c.* FROM vault.investigation_case"),
                            ArgumentMatchers.<RowMapper<Object>>any(),
                            ArgumentMatchers.any(Object[].class));
            try {
                var denied = new ArrayList<Future<HttpResponse<String>>>();
                for (UUID target : targets) {
                    denied.add(
                            workers.submit(() ->
                                    client.send(
                                            HttpRequest.newBuilder(uri("/api/cases/" + target))
                                                    .timeout(Duration.ofSeconds(15))
                                                    .header(
                                                            "Authorization",
                                                            auth(outsider, LOGIN_PASSWORD))
                                                    .GET()
                                                    .build(),
                                            HttpResponse.BodyHandlers.ofString())));
                }
                assertThat(readsReached.await(10, TimeUnit.SECONDS))
                        .as("both real denied case reads must hold their business connections")
                        .isTrue();
                assertThat(pool.getHikariPoolMXBean().getActiveConnections()).isEqualTo(2);
                var legitimate =
                        workers.submit(() ->
                                client.send(
                                        HttpRequest.newBuilder(uri("/api/cases/" + legitimateCase))
                                                .timeout(Duration.ofSeconds(15))
                                                .header(
                                                        "Authorization",
                                                        auth(owner, LOGIN_PASSWORD))
                                                .GET()
                                                .build(),
                                        HttpResponse.BodyHandlers.ofString()));
                // Prove a legitimate request is queued while both business connections are
                // occupied.
                Awaitility.await()
                        .pollInterval(Duration.ofMillis(10))
                        .atMost(Duration.ofSeconds(2))
                        .until(() ->
                                pool.getHikariPoolMXBean().getThreadsAwaitingConnection() >= 1);
                releaseReads.countDown();
                for (var response : denied)
                    assertThat(response.get(15, TimeUnit.SECONDS).statusCode()).isEqualTo(404);
                assertThat(legitimate.get(15, TimeUnit.SECONDS).statusCode()).isEqualTo(200);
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
                Mockito.reset(runtimeJdbc);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"title", "description"})
    void apiRejectsNulWithoutPersistingOrLoggingInput(String field, CapturedOutput output)
            throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String marker = UUID.randomUUID().toString();
        String invalid = marker + (char) 0;
        var request =
                new CaseController.CreateCase(
                        field.equals("title") ? invalid : "Case",
                        field.equals("description") ? invalid : "Description");
        assertThat(context.getBean(Validator.class).validate(request))
                .extracting(violation -> violation.getPropertyPath().toString())
                .containsExactly(field);
        String body =
                context.getBean(ObjectMapper.class)
                        .writeValueAsString(
                                Map.of(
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

    @ParameterizedTest
    @ValueSource(strings = {"title", "description"})
    void serviceRejectsNulWithoutPersistingOrLoggingInput(String field, CapturedOutput output) {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String marker = UUID.randomUUID().toString();
        String invalid = marker + (char) 0;
        var identities = context.getBean(IdentityService.class);
        var principal = identities.loadUserByUsername(owner);
        var security = SecurityContextHolder.createEmptyContext();
        security.setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(
                        principal, null, principal.getAuthorities()));
        SecurityContextHolder.setContext(security);
        try {
            Assertions.assertThatThrownBy(() ->
                            context.getBean(CaseService.class)
                                    .create(
                                            field.equals("title") ? invalid : "Case",
                                            field.equals("description") ? invalid : "Description"))
                    .isInstanceOfSatisfying(
                            ResponseStatusException.class,
                            exception -> {
                                assertThat(exception.getStatusCode().value()).isEqualTo(400);
                                assertThat(exception.getMessage()).doesNotContain(marker);
                            });
            assertNoCaseOrSuccessfulCreationAudit(users.get(owner));
            assertThat(output.toString()).doesNotContain(marker, LOGIN_PASSWORD, LOGIN_HASH);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @Test
    void caseServiceRejectsAmbientTransactionsBeforeAcquiringNestedConnections() {
        var transaction =
                new TransactionTemplate(context.getBean(PlatformTransactionManager.class));
        Assertions.assertThatThrownBy(() ->
                        transaction.execute(status -> context.getBean(CaseService.class).list()))
                .isInstanceOf(IllegalTransactionStateException.class);
    }
}
