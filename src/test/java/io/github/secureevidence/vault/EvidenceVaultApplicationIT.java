package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
@org.junit.jupiter.api.extension.ExtendWith(
        org.springframework.boot.test.system.OutputCaptureExtension.class)
class EvidenceVaultApplicationIT {

    private static final String RUNTIME_PASSWORD = UUID.randomUUID().toString();
    private static final String MIGRATION_PASSWORD = UUID.randomUUID().toString();
    private static final java.nio.file.Path EVIDENCE_STORAGE = PrivateTestDirectory.create();
    private static final String EVIDENCE_KEY = generatedEvidenceKey();

    private static String generatedEvidenceKey() {
        byte[] bytes = new byte[32];
        new java.security.SecureRandom().nextBytes(bytes);
        return java.util.Base64.getEncoder().encodeToString(bytes);
    }

    @Container
    private static final PostgreSQLContainer POSTGRES =
            new PostgreSQLContainer("postgres:17.11-alpine")
                    .withDatabaseName("vault_test")
                    .withUsername("bootstrap_test")
                    .withPassword(UUID.randomUUID().toString())
                    .withEnv("DB_USERNAME", "runtime_test")
                    .withEnv("DB_PASSWORD", RUNTIME_PASSWORD)
                    .withEnv("DB_MIGRATION_USERNAME", "migration_test")
                    .withEnv("DB_MIGRATION_PASSWORD", MIGRATION_PASSWORD)
                    .withCopyFileToContainer(
                            MountableFile.forHostPath("docker/postgres/init.sql"),
                            "/docker-entrypoint-initdb.d/10-vault.sql");

    @Autowired private ConfigurableApplicationContext context;

    @LocalServerPort private int port;

    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private org.springframework.jdbc.core.JdbcTemplate runtimeJdbc;

    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private io.github.secureevidence.vault.evidence.PrivateEvidenceStorage evidenceStorage;

    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private io.github.secureevidence.vault.evidence.EvidenceCrypto evidenceCrypto;

    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private org.springframework.transaction.PlatformTransactionManager transactionManager;

    @org.springframework.test.context.bean.override.mockito.MockitoSpyBean
    private io.github.secureevidence.vault.identity.IdentityService identities;

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("vault.evidence.storage", EVIDENCE_STORAGE::toString);
        registry.add("vault.evidence.key-id", () -> "ephemeral-test");
        registry.add("vault.evidence.key-base64", () -> EVIDENCE_KEY);
        registry.add("vault.evidence.max-bytes", () -> "1024");
        registry.add("DB_URL", POSTGRES::getJdbcUrl);
        registry.add("SESSION_COOKIE_SECURE", () -> "false");
        registry.add("spring.datasource.hikari.maximum-pool-size", () -> "2");
        registry.add("spring.datasource.hikari.minimum-idle", () -> "2");
        registry.add("spring.datasource.hikari.connection-timeout", () -> "3000");
        registry.add("DB_USERNAME", () -> "runtime_test");
        registry.add("DB_PASSWORD", () -> RUNTIME_PASSWORD);
        registry.add("DB_MIGRATION_USERNAME", () -> "migration_test");
        registry.add("DB_MIGRATION_PASSWORD", () -> MIGRATION_PASSWORD);
    }

    @Test
    void contextLoadsAndMigrationIsApplied() {
        assertThat(context.isActive()).isTrue();
        var flyway = context.getBean(Flyway.class);
        assertThat(flyway.info().current().getVersion().getVersion()).isEqualTo("8");
        assertThat(flyway.info().pending()).isEmpty();
        flyway.validate();
    }

    @Test
    void runtimeConnectionCannotCreateObjectsOrRewriteMigrationHistory() throws Exception {
        try (var connection = context.getBean(DataSource.class).getConnection();
                var statement = connection.createStatement();
                var result =
                        statement.executeQuery(
                                """
                                SELECT current_user,
                                       has_schema_privilege(current_user, 'vault', 'CREATE'),
                                       has_table_privilege(current_user, 'vault.flyway_schema_history', 'UPDATE')
                                """)) {
            assertThat(result.next()).isTrue();
            assertThat(result.getString(1)).isEqualTo("runtime_test");
            assertThat(result.getBoolean(2)).isFalse();
            assertThat(result.getBoolean(3)).isFalse();
        }
    }

    @Test
    void healthIsPublicWithoutDetails() throws Exception {
        var response = get("/actuator/health");
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).isEqualTo("{\"status\":\"UP\"}");
        assertThat(response.headers().firstValue("X-Content-Type-Options")).contains("nosniff");
    }

    @Test
    void otherRoutesAreDenied() throws Exception {
        for (String path :
                new String[] {"/", "/actuator/env", "/actuator/health/db", "/evidence"}) {
            assertThat(get(path).statusCode()).as(path).isEqualTo(403);
        }
    }

    @Test
    void healthDoesNotAllowUnsafeMethods() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            var response =
                    client.send(
                            HttpRequest.newBuilder(uri("/actuator/health"))
                                    .POST(HttpRequest.BodyPublishers.noBody())
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(403);
        }
    }

    private static final String LOGIN_PASSWORD = UUID.randomUUID() + "!";
    private static final String LOGIN_HASH =
            new org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder(12)
                    .encode(LOGIN_PASSWORD);

    private java.util.Map<String, UUID> seedIdentities() {
        var users = new java.util.HashMap<String, UUID>();
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        for (String role :
                new String[] {"INVESTIGATOR", "ANALYST", "AUDITOR", "ADMIN", "DISABLED", "OTHER"}) {
            var id = UUID.randomUUID();
            String name = role.toLowerCase() + suffix;
            jdbc.update(
                    "INSERT INTO vault.user_identity(id,username,password_hash,active,role) VALUES (?,?,?,?,?)",
                    id,
                    name,
                    LOGIN_HASH,
                    !role.equals("DISABLED"),
                    role.equals("DISABLED") || role.equals("OTHER") ? "INVESTIGATOR" : role);
            users.put(name, id);
        }
        return users;
    }

    private String name(java.util.Map<String, UUID> users, String prefix) {
        return users.keySet().stream().filter(k -> k.startsWith(prefix)).findFirst().orElseThrow();
    }

    private String auth(String username, String password) {
        return "Basic "
                + java.util.Base64.getEncoder()
                        .encodeToString(
                                (username + ":" + password)
                                        .getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private HttpClient browser() {
        return HttpClient.newBuilder()
                .cookieHandler(new java.net.CookieManager(null, java.net.CookiePolicy.ACCEPT_ALL))
                .build();
    }

    private HttpResponse<String> api(
            HttpClient client,
            String username,
            String method,
            String path,
            String body,
            boolean csrf)
            throws Exception {
        var request =
                HttpRequest.newBuilder(uri(path))
                        .header("Authorization", auth(username, LOGIN_PASSWORD));
        if (csrf) {
            var token =
                    client.send(
                            HttpRequest.newBuilder(uri("/api/auth/csrf"))
                                    .header("Authorization", auth(username, LOGIN_PASSWORD))
                                    .GET()
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
            assertThat(token.statusCode()).isEqualTo(200);
            request.header("X-CSRF-TOKEN", json(token.body(), "token"));
        }
        if (method.equals("POST"))
            request.header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body));
        else request.GET();
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String json(String body, String field) {
        return context.getBean(tools.jackson.databind.ObjectMapper.class)
                .readTree(body)
                .get(field)
                .asString();
    }

    private String create(HttpClient client, String username) throws Exception {
        var response =
                api(
                        client,
                        username,
                        "POST",
                        "/api/cases",
                        "{\"title\":\"Investigation\",\"description\":\"Restricted case\"}",
                        true);
        assertThat(response.statusCode()).isEqualTo(201);
        assertThat(response.headers().firstValue("Location"))
                .contains("/api/cases/" + json(response.body(), "id"));
        return json(response.body(), "id");
    }

    private String assignment(UUID user, String responsibility) {
        return "{\"userId\":\"" + user + "\",\"responsibility\":\"" + responsibility + "\"}";
    }

    @Test
    void authenticatesPersistedUserAndRejectsInvalidDisabledAndMissingCredentials()
            throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            var me = api(client, name(users, "investigator"), "GET", "/api/auth/me", "", false);
            assertThat(me.statusCode()).isEqualTo(200);
            assertThat(json(me.body(), "id"))
                    .isEqualTo(users.get(name(users, "investigator")).toString());
            assertThat(me.body()).doesNotContain(LOGIN_HASH, LOGIN_PASSWORD);
            var invalid =
                    client.send(
                            HttpRequest.newBuilder(uri("/api/auth/me"))
                                    .header(
                                            "Authorization",
                                            auth(
                                                    name(users, "investigator"),
                                                    UUID.randomUUID().toString()))
                                    .GET()
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
            assertThat(invalid.statusCode()).isEqualTo(401);
            assertThat(
                            api(client, name(users, "disabled"), "GET", "/api/auth/me", "", false)
                                    .statusCode())
                    .isEqualTo(401);
            assertThat(get("/api/auth/me").statusCode()).isEqualTo(401);
        }
    }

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
    void basicCredentialsDoNotBypassCsrfAndAuthenticationIsNotStoredInSession() throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            String owner = name(users, "investigator");
            api(client, owner, "GET", "/api/auth/me", "", false);
            assertThat(
                            api(
                                            client,
                                            owner,
                                            "POST",
                                            "/api/cases",
                                            "{\"title\":\"case\",\"description\":\"\"}",
                                            false)
                                    .statusCode())
                    .isEqualTo(403);
            var response =
                    client.send(
                            HttpRequest.newBuilder(uri("/api/auth/me")).GET().build(),
                            HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(401);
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
    void offlineProvisioningHashesAndAuditsIdentitiesWithoutOverwritingExistingAccounts() {
        var flyway = context.getBean(Flyway.class);
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        flyway.getConfiguration().getDataSource());
        // This isolated test database is disposable; other tests seed their own identities.
        jdbc.execute(
                "TRUNCATE vault.evidence_metadata_event, vault.custody_audit, vault.custody_event, vault.custody_transfer, vault.custody_state, vault.evidence_read_event, vault.evidence_event, vault.initial_custody, vault.evidence_ingestion, vault.evidence_content, vault.evidence, vault.security_event, vault.case_membership, vault.investigation_case, vault.user_identity");
        var offline = org.mockito.Mockito.mock(ConfigurableApplicationContext.class);
        String username = "admin" + UUID.randomUUID().toString().substring(0, 8);
        String password = UUID.randomUUID().toString();
        var env =
                new org.springframework.mock.env.MockEnvironment()
                        .withProperty("spring.main.web-application-type", "none")
                        .withProperty("VAULT_PROVISION_USERNAME", username)
                        .withProperty("VAULT_PROVISION_PASSWORD", password)
                        .withProperty("VAULT_PROVISION_ROLE", "ANALYST");
        var encoder =
                context.getBean(org.springframework.security.crypto.password.PasswordEncoder.class);
        var runner =
                new io.github.secureevidence.vault.identity.IdentityProvisioning(
                        env, flyway, encoder, offline);
        var args = new org.springframework.boot.DefaultApplicationArguments(new String[0]);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> runner.run(args))
                .isInstanceOf(IllegalStateException.class);
        env.withProperty("VAULT_PROVISION_ROLE", "ADMIN");
        runner.run(args);
        org.mockito.Mockito.verify(offline).close();
        var principal =
                (io.github.secureevidence.vault.identity.VaultPrincipal)
                        context.getBean(
                                        io.github.secureevidence.vault.identity.IdentityService
                                                .class)
                                .loadUserByUsername(username);
        assertThat(encoder.matches(password, principal.getPassword())).isTrue();
        assertThat(principal.getPassword()).doesNotContain(password);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT count(*) FROM vault.security_event WHERE action='IDENTITY_PROVISIONED'",
                                Integer.class))
                .isEqualTo(1);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> runner.run(args))
                .isInstanceOf(IllegalStateException.class);
        env.withProperty(
                        "VAULT_PROVISION_USERNAME",
                        "second" + UUID.randomUUID().toString().substring(0, 8))
                .withProperty("VAULT_PROVISION_PASSWORD", UUID.randomUUID().toString())
                .withProperty("VAULT_PROVISION_ROLE", "INVESTIGATOR");
        runner.run(args);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM vault.user_identity", Integer.class))
                .isEqualTo(2);
        env.withProperty("spring.main.web-application-type", "servlet");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> runner.run(args))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void actualOfflineApplicationProvisionsThenExitsWithoutStartingHttp(
            org.springframework.boot.test.system.CapturedOutput output) {
        String username = "operator" + UUID.randomUUID().toString().substring(0, 8);
        String password = UUID.randomUUID().toString();
        java.util.Map<String, Object> properties = new java.util.HashMap<>();
        properties.put("DB_URL", POSTGRES.getJdbcUrl());
        properties.put("DB_USERNAME", "runtime_test");
        properties.put("DB_PASSWORD", RUNTIME_PASSWORD);
        properties.put("DB_MIGRATION_USERNAME", "migration_test");
        properties.put("DB_MIGRATION_PASSWORD", MIGRATION_PASSWORD);
        properties.put("spring.main.web-application-type", "none");
        properties.put("vault.provision.enabled", "true");
        properties.put("VAULT_PROVISION_USERNAME", username);
        properties.put("VAULT_PROVISION_PASSWORD", password);
        properties.put("VAULT_PROVISION_ROLE", "ADMIN");
        try (var offline =
                new org.springframework.boot.builder.SpringApplicationBuilder(
                                EvidenceVaultApplication.class)
                        .web(org.springframework.boot.WebApplicationType.NONE)
                        .properties(properties)
                        .run()) {
            assertThat(offline.isActive()).isFalse();
            assertThat(offline)
                    .isNotInstanceOf(org.springframework.web.context.WebApplicationContext.class);
        }
        var principal =
                (io.github.secureevidence.vault.identity.VaultPrincipal)
                        context.getBean(
                                        io.github.secureevidence.vault.identity.IdentityService
                                                .class)
                                .loadUserByUsername(username);
        assertThat(
                        context.getBean(
                                        org.springframework.security.crypto.password.PasswordEncoder
                                                .class)
                                .matches(password, principal.getPassword()))
                .isTrue();
        assertThat(output.toString())
                .doesNotContain(
                        password, principal.getPassword(), RUNTIME_PASSWORD, MIGRATION_PASSWORD);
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

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void oversizedJsonIsRejectedWithoutPersisting(boolean paddingFirst) throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        String valid = "{\"title\":\"Case\",\"description\":\"Description\"}";
        // just over the limit: the server reads the whole body before refusing, which avoids a
        // connection reset
        String padding = " ".repeat(65_600 - valid.length());
        try (var client = browser()) {
            var response =
                    api(
                            client,
                            owner,
                            "POST",
                            "/api/cases",
                            paddingFirst ? padding + valid : valid + padding,
                            true);
            assertThat(response.statusCode()).isEqualTo(400);
            assertNoCaseOrSuccessfulCreationAudit(users.get(owner));
        }
    }

    @Test
    void largestValidEscapedCaseIsAccepted() throws Exception {
        var users = seedIdentities();
        String body =
                "{\"title\":\""
                        + "\\u10d0".repeat(200)
                        + "\",\"description\":\""
                        + "\\u10d0".repeat(4000)
                        + "\"}";
        try (var client = browser()) {
            var response =
                    api(client, name(users, "investigator"), "POST", "/api/cases", body, true);
            assertThat(response.statusCode()).isEqualTo(201);
            assertThat(json(response.body(), "description")).hasSize(4000);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"PUT,403", "PATCH,403", "DELETE,403", "POST,413"})
    void anonymousFormBodyIsRefusedWithoutWaitingForIt(String method, int expected)
            throws Exception {
        try (var socket = new java.net.Socket("localhost", port)) {
            socket.setSoTimeout(5_000);
            // stays under tomcat's 2 MiB default, which would already refuse a larger POST
            socket.getOutputStream()
                    .write(
                            (method
                                            + " /api/cases HTTP/1.1\r\nHost: localhost\r\n"
                                            + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 2000000\r\n\r\na=1")
                                    .getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            var reader =
                    new java.io.BufferedReader(
                            new java.io.InputStreamReader(
                                    socket.getInputStream(),
                                    java.nio.charset.StandardCharsets.US_ASCII));
            assertThat(reader.readLine()).startsWith("HTTP/1.1 " + expected);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.CsvSource({"GET,/x", "POST,/x", "POST,/api/cases"})
    void anonymousRequestsDoNotCreateSessions(String method, String path) throws Exception {
        try (var client = browser()) {
            var response =
                    client.send(
                            HttpRequest.newBuilder(uri(path))
                                    .header("Content-Type", "application/json")
                                    .method(
                                            method,
                                            method.equals("GET")
                                                    ? HttpRequest.BodyPublishers.noBody()
                                                    : HttpRequest.BodyPublishers.ofString("{}"))
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
        }
    }

    @Test
    void validCredentialsWithoutCsrfTokenAreRejectedWithoutSession() throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        // fresh client: an existing session cookie would hide a newly created session
        try (var client = browser()) {
            var response =
                    api(
                            client,
                            owner,
                            "POST",
                            "/api/cases",
                            "{\"title\":\"Case\",\"description\":\"Description\"}",
                            false);
            assertThat(response.statusCode()).isEqualTo(403);
            assertThat(response.headers().firstValue("Set-Cookie")).isEmpty();
            assertNoCaseOrSuccessfulCreationAudit(users.get(owner));
        }
    }

    @Test
    void csrfTokenIsAcceptedOnlyOnce() throws Exception {
        String owner = name(seedIdentities(), "investigator");
        try (var client = browser()) {
            String token =
                    json(api(client, owner, "GET", "/api/auth/csrf", "", false).body(), "token");
            var request =
                    HttpRequest.newBuilder(uri("/api/cases"))
                            .header("Authorization", auth(owner, LOGIN_PASSWORD))
                            .header("X-CSRF-TOKEN", token)
                            .header("Content-Type", "application/json")
                            .POST(
                                    HttpRequest.BodyPublishers.ofString(
                                            "{\"title\":\"Case\",\"description\":\"Description\"}"))
                            .build();
            assertThat(client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode())
                    .isEqualTo(201);
            assertThat(client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode())
                    .isEqualTo(403);
        }
    }

    private void assertNoCaseOrSuccessfulCreationAudit(UUID actor) {
        var jdbc =
                new org.springframework.jdbc.core.JdbcTemplate(
                        context.getBean(Flyway.class).getConfiguration().getDataSource());
        assertThat(
                        jdbc.queryForObject(
                                "SELECT count(*) FROM vault.investigation_case WHERE created_by=?",
                                Integer.class,
                                actor))
                .isZero();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT count(*) FROM vault.case_membership WHERE assigned_by=?",
                                Integer.class,
                                actor))
                .isZero();
        assertThat(
                        jdbc.queryForObject(
                                "SELECT count(*) FROM vault.security_event WHERE actor_id=? AND action='CASE_CREATED'",
                                Integer.class,
                                actor))
                .isZero();
    }

    private org.springframework.jdbc.core.JdbcTemplate migrationJdbc() {
        return new org.springframework.jdbc.core.JdbcTemplate(
                context.getBean(Flyway.class).getConfiguration().getDataSource());
    }

    private HttpResponse<String> upload(
            HttpClient client,
            String user,
            String caseId,
            String filename,
            UUID retry,
            byte[] bytes,
            boolean csrf)
            throws Exception {
        var request =
                HttpRequest.newBuilder(uri("/api/cases/" + caseId + "/evidence"))
                        .header("Content-Type", "application/octet-stream")
                        .header("X-Evidence-Filename", filename)
                        .header("Idempotency-Key", retry.toString());
        if (user != null) request.header("Authorization", auth(user, LOGIN_PASSWORD));
        if (csrf) {
            var token = api(client, user, "GET", "/api/auth/csrf", "", false);
            request.header("X-CSRF-TOKEN", json(token.body(), "token"));
        }
        return client.send(
                request.POST(HttpRequest.BodyPublishers.ofByteArray(bytes)).build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private void asUser(String user, Runnable work) {
        var principal =
                context.getBean(io.github.secureevidence.vault.identity.IdentityService.class)
                        .loadUserByUsername(user);
        var authentication =
                org.springframework.security.authentication.UsernamePasswordAuthenticationToken
                        .authenticated(principal, null, principal.getAuthorities());
        org.springframework.security.core.context.SecurityContextHolder.getContext()
                .setAuthentication(authentication);
        try {
            work.run();
        } finally {
            org.springframework.security.core.context.SecurityContextHolder.clearContext();
        }
    }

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

    private UUID insertAcquisition(
            org.springframework.jdbc.core.JdbcTemplate jdbc, UUID caseId, UUID actor) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) VALUES (?,?,?,'invariant.bin',1,?,?)",
                id,
                caseId,
                actor,
                io.github.secureevidence.vault.evidence.EvidenceCrypto.sha256(new byte[] {1}),
                UUID.randomUUID());
        return id;
    }

    @Test
    void v4UpgradePreservesExistingV3AcquisitionCustodyAndAudit() throws Exception {
        String database = "upgrade_" + UUID.randomUUID().toString().replace("-", "");
        String url =
                "jdbc:postgresql://"
                        + POSTGRES.getHost()
                        + ":"
                        + POSTGRES.getMappedPort(5432)
                        + "/"
                        + database;
        try (var admin =
                        java.sql.DriverManager.getConnection(
                                POSTGRES.getJdbcUrl(),
                                POSTGRES.getUsername(),
                                POSTGRES.getPassword());
                var command = admin.createStatement()) {
            command.execute("CREATE DATABASE " + database);
            try {
                try (var connection =
                                java.sql.DriverManager.getConnection(
                                        url, POSTGRES.getUsername(), POSTGRES.getPassword());
                        var setup = connection.createStatement()) {
                    setup.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC");
                    setup.execute("CREATE SCHEMA vault AUTHORIZATION migration_test");
                    setup.execute("GRANT USAGE ON SCHEMA vault TO runtime_test");
                }
                var v3 =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .target("3")
                                .load();
                assertThat(v3.migrate().migrationsExecuted).isEqualTo(3);
                var migration =
                        new org.springframework.jdbc.core.JdbcTemplate(
                                v3.getConfiguration().getDataSource());
                var runtime =
                        new org.springframework.jdbc.core.JdbcTemplate(
                                new org.springframework.jdbc.datasource.DriverManagerDataSource(
                                        url, "runtime_test", RUNTIME_PASSWORD));
                assertThat(runtime.queryForObject("SELECT current_user", String.class))
                        .isEqualTo("runtime_test");
                UUID actor = UUID.randomUUID(), caseId = UUID.randomUUID();
                migration.update(
                        "INSERT INTO vault.user_identity(id,username,password_hash,role) VALUES (?,'upgrade-investigator',?,'INVESTIGATOR')",
                        actor,
                        LOGIN_HASH);
                runtime.update(
                        "INSERT INTO vault.investigation_case(id,title,description,responsible_investigator,created_by) VALUES (?,'Upgrade','',?,?)",
                        caseId,
                        actor,
                        actor);
                UUID ready = insertAcquisition(runtime, caseId, actor),
                        staged = insertAcquisition(runtime, caseId, actor);
                for (UUID id : java.util.List.of(ready, staged)) {
                    runtime.update(
                            "INSERT INTO vault.evidence_ingestion(evidence_id) VALUES (?)", id);
                    runtime.update(
                            "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'STAGING')",
                            UUID.randomUUID(),
                            id,
                            caseId,
                            actor);
                }
                runtime.update(
                        "UPDATE vault.evidence_ingestion SET object_created=true WHERE evidence_id=?",
                        ready);
                runtime.update(
                        "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)",
                        ready,
                        actor);
                runtime.update(
                        "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'READY')",
                        UUID.randomUUID(),
                        ready,
                        caseId,
                        actor);
                runtime.update(
                        "UPDATE vault.evidence_ingestion SET state='READY' WHERE evidence_id=?",
                        ready);
                var acquisitionBefore =
                        runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready);
                var custodyBefore =
                        runtime.queryForList(
                                "SELECT * FROM vault.initial_custody ORDER BY evidence_id");
                var eventsBefore =
                        runtime.queryForList("SELECT * FROM vault.evidence_event ORDER BY id");
                var checksumsBefore =
                        migration.queryForList(
                                "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank");
                var upgraded =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .target("4")
                                .load();
                assertThat(upgraded.migrate().migrationsExecuted).isEqualTo(1);
                upgraded.validate();
                assertThat(upgraded.info().current().getVersion().getVersion()).isEqualTo("4");
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success AND version IN ('1','2','3') ORDER BY installed_rank"))
                        .isEqualTo(checksumsBefore);
                assertThat(runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready))
                        .isEqualTo(acquisitionBefore);
                assertThat(
                                runtime.queryForList(
                                        "SELECT * FROM vault.initial_custody ORDER BY evidence_id"))
                        .isEqualTo(custodyBefore);
                assertThat(runtime.queryForList("SELECT * FROM vault.evidence_event ORDER BY id"))
                        .isEqualTo(eventsBefore);
                assertThat(
                                runtime.queryForObject(
                                        "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                        String.class,
                                        ready))
                        .isEqualTo("READY");
                UUID invalid = insertAcquisition(runtime, caseId, actor);
                org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                runtime.update(
                                        "INSERT INTO vault.evidence_ingestion(evidence_id,state) VALUES (?,'READY')",
                                        invalid))
                        .isInstanceOf(
                                org.springframework.dao.DataIntegrityViolationException.class);
                // A pre-upgrade STAGING record still requires its failure event and may transition
                // normally.
                org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                                runtime.update(
                                        "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?",
                                        staged))
                        .isInstanceOf(org.springframework.dao.DataAccessException.class);
                runtime.update(
                        "INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES (?,?,?,?,'FAILED')",
                        UUID.randomUUID(),
                        staged,
                        caseId,
                        actor);
                runtime.update(
                        "UPDATE vault.evidence_ingestion SET state='FAILED' WHERE evidence_id=?",
                        staged);
                assertThat(
                                runtime.queryForObject(
                                        "SELECT state FROM vault.evidence_ingestion WHERE evidence_id=?",
                                        String.class,
                                        staged))
                        .isEqualTo("FAILED");
                // Populate a real EV01 representation while V4 is still current.
                runtime.update(
                        "INSERT INTO vault.case_membership(case_id,user_id,responsibility,assigned_by) VALUES (?,?,'MANAGER',?)",
                        caseId,
                        actor,
                        actor);
                var c = evidenceCrypto.newContent();
                var e =
                        new io.github.secureevidence.vault.evidence.Evidence(
                                ready,
                                caseId,
                                actor,
                                "invariant.bin",
                                ((java.sql.Timestamp) acquisitionBefore.get("received_at"))
                                        .toInstant(),
                                1,
                                (String) acquisitionBefore.get("sha256"));
                runtime.update(
                        "INSERT INTO vault.evidence_content(evidence_id,storage_id,format_version,key_id,nonce) VALUES (?,?,1,?,?)",
                        ready,
                        c.storageId(),
                        c.keyId(),
                        c.nonce());
                byte[] encrypted = evidenceCrypto.encrypt(e, c, new byte[] {1});
                evidenceStorage.write(c.storageId(), encrypted);
                var v5 =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .target("5")
                                .load();
                var v4Checksums =
                        migration.queryForList(
                                "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank");
                assertThat(v5.migrate().migrationsExecuted).isEqualTo(1);
                v5.validate();
                assertThat(v5.info().current().getVersion().getVersion()).isEqualTo("5");
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success AND version IN ('1','2','3','4') ORDER BY installed_rank"))
                        .isEqualTo(v4Checksums);
                var manager =
                        new org.springframework.jdbc.datasource.DataSourceTransactionManager(
                                runtime.getDataSource());
                var identities =
                        new io.github.secureevidence.vault.identity.IdentityService(runtime);
                var audit =
                        new io.github.secureevidence.vault.evidence.EvidenceReadAudit(
                                runtime, manager);
                var reads =
                        new io.github.secureevidence.vault.evidence.EvidenceReadService(
                                runtime,
                                identities,
                                evidenceCrypto,
                                evidenceStorage,
                                audit,
                                manager,
                                2);
                var principal = identities.loadUserByUsername("upgrade-investigator");
                org.springframework.security.core.context.SecurityContextHolder.getContext()
                        .setAuthentication(
                                org.springframework.security.authentication
                                        .UsernamePasswordAuthenticationToken.authenticated(
                                        principal, null, principal.getAuthorities()));
                try {
                    reads.download(
                            caseId,
                            ready,
                            (filename, bytes) -> assertThat(bytes).isEqualTo(new byte[] {1}));
                    assertThat(reads.verify(caseId, ready).outcome()).isEqualTo("VERIFIED");
                } finally {
                    org.springframework.security.core.context.SecurityContextHolder.clearContext();
                }
                assertThat(runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready))
                        .isEqualTo(acquisitionBefore);
                assertThat(
                                runtime.queryForList(
                                        "SELECT * FROM vault.initial_custody ORDER BY evidence_id"))
                        .isEqualTo(custodyBefore);
                assertThat(evidenceStorage.read(c.storageId(), 33)).isEqualTo(encrypted);
                var v6 =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .target("6")
                                .load();
                var oldChecksums =
                        migration.queryForList(
                                "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank");
                // V5 permits these inconsistent sources under owner credentials. V6
                // must fail transactionally rather than silently turning them into history.
                UUID incorrect = UUID.randomUUID();
                migration.update(
                        "INSERT INTO vault.user_identity(id,username,password_hash,role) VALUES (?,'incorrect-custodian',?,'INVESTIGATOR')",
                        incorrect,
                        LOGIN_HASH);
                migration.update(
                        "UPDATE vault.initial_custody SET custodian_id=? WHERE evidence_id=?",
                        incorrect,
                        ready);
                org.assertj.core.api.Assertions.assertThatThrownBy(() -> v6.migrate())
                        .isInstanceOf(org.flywaydb.core.api.FlywayException.class);
                assertThat(
                                migration.queryForObject(
                                        "SELECT to_regclass('vault.custody_state') IS NULL",
                                        Boolean.class))
                        .isTrue();
                assertThat(
                                runtime.queryForObject(
                                        "SELECT custodian_id FROM vault.initial_custody WHERE evidence_id=?",
                                        UUID.class,
                                        ready))
                        .isEqualTo(incorrect);
                migration.update(
                        "UPDATE vault.initial_custody SET custodian_id=? WHERE evidence_id=?",
                        actor,
                        ready);
                migration.update(
                        "INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES (?,?)",
                        staged,
                        actor);
                org.assertj.core.api.Assertions.assertThatThrownBy(() -> v6.migrate())
                        .isInstanceOf(org.flywaydb.core.api.FlywayException.class);
                assertThat(
                                migration.queryForObject(
                                        "SELECT to_regclass('vault.custody_state') IS NULL",
                                        Boolean.class))
                        .isTrue();
                migration.update("DELETE FROM vault.initial_custody WHERE evidence_id=?", staged);
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank"))
                        .isEqualTo(oldChecksums);
                assertThat(v6.migrate().migrationsExecuted).isEqualTo(1);
                v6.validate();
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success AND version<>'6' ORDER BY installed_rank"))
                        .isEqualTo(oldChecksums);
                assertThat(
                                runtime.queryForObject(
                                        "SELECT custodian_id FROM vault.custody_state WHERE evidence_id=?",
                                        UUID.class,
                                        ready))
                        .isEqualTo(actor);
                assertThat(
                                runtime.queryForObject(
                                        "SELECT count(*) FROM vault.custody_event WHERE evidence_id=? AND sequence=0",
                                        Integer.class,
                                        ready))
                        .isEqualTo(1);
                assertThat(runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready))
                        .isEqualTo(acquisitionBefore);
                assertThat(
                                runtime.queryForList(
                                        "SELECT * FROM vault.initial_custody ORDER BY evidence_id"))
                        .isEqualTo(custodyBefore);
                assertThat(evidenceStorage.read(c.storageId(), 33)).isEqualTo(encrypted);
                var v6Checksums =
                        migration.queryForList(
                                "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank");
                var v7 =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .target("7")
                                .load();
                assertThat(v7.migrate().migrationsExecuted).isEqualTo(1);
                v7.validate();
                assertThat(v7.info().current().getVersion().getVersion()).isEqualTo("7");
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success AND version<>'7' ORDER BY installed_rank"))
                        .isEqualTo(v6Checksums);
                var cases =
                        new io.github.secureevidence.vault.cases.CaseService(
                                runtime,
                                identities,
                                new io.github.secureevidence.vault.cases.DenialRecorder(runtime),
                                manager);
                org.springframework.security.core.context.SecurityContextHolder.getContext()
                        .setAuthentication(
                                org.springframework.security.authentication
                                        .UsernamePasswordAuthenticationToken.authenticated(
                                        principal, null, principal.getAuthorities()));
                try {
                    assertThat(
                                    cases.assign(
                                                    caseId,
                                                    incorrect,
                                                    io.github.secureevidence.vault.cases
                                                            .CaseMembership.Responsibility
                                                            .INVESTIGATOR)
                                            .active())
                            .isTrue();
                } finally {
                    org.springframework.security.core.context.SecurityContextHolder.clearContext();
                }
                assertThat(runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready))
                        .isEqualTo(acquisitionBefore);
                assertThat(
                                runtime.queryForList(
                                        "SELECT * FROM vault.initial_custody ORDER BY evidence_id"))
                        .isEqualTo(custodyBefore);
                assertThat(evidenceStorage.read(c.storageId(), 33)).isEqualTo(encrypted);
                var v7Checksums =
                        migration.queryForList(
                                "SELECT version,checksum FROM vault.flyway_schema_history WHERE success ORDER BY installed_rank");
                var v8 =
                        Flyway.configure()
                                .dataSource(url, "migration_test", MIGRATION_PASSWORD)
                                .defaultSchema("vault")
                                .createSchemas(false)
                                .load();
                assertThat(v8.migrate().migrationsExecuted).isEqualTo(1);
                v8.validate();
                assertThat(v8.info().current().getVersion().getVersion()).isEqualTo("8");
                assertThat(
                                migration.queryForList(
                                        "SELECT version,checksum FROM vault.flyway_schema_history WHERE success AND version<>'8' ORDER BY installed_rank"))
                        .isEqualTo(v7Checksums);
                var discovery =
                        new io.github.secureevidence.vault.evidence.EvidenceMetadataService(
                                runtime, identities, manager);
                org.springframework.security.core.context.SecurityContextHolder.getContext()
                        .setAuthentication(
                                org.springframework.security.authentication
                                        .UsernamePasswordAuthenticationToken.authenticated(
                                        principal, null, principal.getAuthorities()));
                try {
                    assertThat(discovery.detail(caseId, ready).id()).isEqualTo(ready);
                    assertThat(discovery.list(caseId, 100, null).items())
                            .extracting(
                                    io.github.secureevidence.vault.evidence.EvidenceMetadataService
                                                    .Metadata
                                            ::id)
                            .containsExactly(ready);
                } finally {
                    org.springframework.security.core.context.SecurityContextHolder.clearContext();
                }
                assertThat(runtime.queryForMap("SELECT * FROM vault.evidence WHERE id=?", ready))
                        .isEqualTo(acquisitionBefore);
                assertThat(
                                runtime.queryForList(
                                        "SELECT * FROM vault.initial_custody ORDER BY evidence_id"))
                        .isEqualTo(custodyBefore);
                assertThat(evidenceStorage.read(c.storageId(), 33)).isEqualTo(encrypted);
                org.springframework.security.core.context.SecurityContextHolder.getContext()
                        .setAuthentication(
                                org.springframework.security.authentication
                                        .UsernamePasswordAuthenticationToken.authenticated(
                                        principal, null, principal.getAuthorities()));
                try {
                    assertThat(reads.verify(caseId, ready).outcome()).isEqualTo("VERIFIED");
                } finally {
                    org.springframework.security.core.context.SecurityContextHolder.clearContext();
                }
            } finally {
                command.execute("DROP DATABASE " + database);
            }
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

    private record ReadFixture(
            HttpClient client,
            String owner,
            java.util.Map<String, UUID> users,
            String caseId,
            UUID id,
            byte[] bytes)
            implements AutoCloseable {
        String path(String operation) {
            return "/api/cases/" + caseId + "/evidence/" + id + "/" + operation;
        }

        @Override
        public void close() {
            client.close();
        }
    }

    private ReadFixture readable(String filename) throws Exception {
        var users = seedIdentities();
        String owner = name(users, "investigator");
        var client = browser();
        try {
            String caseId = create(client, owner);
            byte[] bytes = new byte[] {0, 1, 2, 3, 127, (byte) 255};
            var acquired = upload(client, owner, caseId, filename, UUID.randomUUID(), bytes, true);
            assertThat(acquired.statusCode()).isEqualTo(201);
            return new ReadFixture(
                    client,
                    owner,
                    users,
                    caseId,
                    UUID.fromString(json(acquired.body(), "id")),
                    bytes);
        } catch (Exception exception) {
            client.close();
            throw exception;
        }
    }

    private HttpResponse<byte[]> download(ReadFixture f, String user) throws Exception {
        var request = HttpRequest.newBuilder(uri(f.path("download"))).GET();
        if (user != null) request.header("Authorization", auth(user, LOGIN_PASSWORD));
        return f.client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private java.nio.file.Path objectPath(ReadFixture f) {
        return EVIDENCE_STORAGE.resolve(
                runtimeJdbc.queryForObject(
                                "SELECT storage_id FROM vault.evidence_content WHERE evidence_id=?",
                                UUID.class,
                                f.id)
                        + ".ev1");
    }

    private HttpResponse<String> verify(ReadFixture f, boolean csrf) throws Exception {
        return api(f.client, f.owner, "POST", f.path("verify"), "", csrf);
    }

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

    private String custody(
            ReadFixture f,
            String user,
            String action,
            UUID request,
            UUID recipient,
            long version,
            String reason) {
        var result = new java.util.concurrent.atomic.AtomicReference<String>();
        asUser(
                user,
                () ->
                        result.set(
                                context.getBean(
                                                io.github.secureevidence.vault.evidence
                                                        .CustodyService.class)
                                        .execute(
                                                UUID.fromString(f.caseId),
                                                f.id,
                                                action,
                                                new io.github.secureevidence.vault.evidence
                                                        .CustodyService.Command(
                                                        request, recipient, version, reason),
                                                -1)));
        return result.get();
    }

    private String recipient(ReadFixture f) throws Exception {
        String user = name(f.users, "analyst");
        assertThat(
                        api(
                                        f.client,
                                        f.owner,
                                        "POST",
                                        "/api/cases/" + f.caseId + "/memberships",
                                        assignment(f.users.get(user), "ANALYST"),
                                        true)
                                .statusCode())
                .isEqualTo(201);
        return user;
    }

    private UUID custodian(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT custodian_id FROM vault.custody_state WHERE evidence_id=?",
                UUID.class,
                f.id);
    }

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

    private record MembershipFixture(UUID caseId, UUID actor, UUID target, String owner) {}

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

    private String membershipPolicyMutation(String change) {
        return switch (change) {
            case "revocation" ->
                    "UPDATE vault.case_membership SET active=false WHERE case_id=? AND user_id=?";
            case "manager-demotion" ->
                    "UPDATE vault.case_membership SET responsibility='INVESTIGATOR' WHERE case_id=? AND user_id=?";
            case "actor-role", "target-role" ->
                    "UPDATE vault.user_identity SET role='ADMIN' WHERE id=?";
            case "actor-inactive", "target-inactive" ->
                    "UPDATE vault.user_identity SET active=false WHERE id=?";
            default -> throw new IllegalArgumentException("Unknown synthetic mutation");
        };
    }

    private void mutateMembershipPolicy(
            java.sql.Connection connection, MembershipFixture f, String change) throws Exception {
        try (var statement = connection.prepareStatement(membershipPolicyMutation(change))) {
            if (change.equals("revocation") || change.equals("manager-demotion")) {
                statement.setObject(1, f.caseId);
                statement.setObject(2, f.actor);
            } else statement.setObject(1, change.startsWith("target") ? f.target : f.actor);
            assertThat(statement.executeUpdate()).isEqualTo(1);
        }
    }

    private int backendPid(java.sql.Connection connection) throws Exception {
        try (var statement = connection.createStatement();
                var result = statement.executeQuery("SELECT pg_backend_pid()")) {
            assertThat(result.next()).isTrue();
            return result.getInt(1);
        }
    }

    private void awaitDatabaseBlock(java.sql.Connection monitor, int blocker, Integer waiter) {
        org.awaitility.Awaitility.await()
                .pollInterval(java.time.Duration.ofMillis(10))
                .atMost(java.time.Duration.ofSeconds(3))
                .until(() -> {
                    try (var statement =
                            monitor.prepareStatement(
                                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE "
                                            + "?=ANY(pg_blocking_pids(pid)) AND "
                                            + (waiter == null
                                                    ? "usename='runtime_test' AND query LIKE '%lock_membership_grant_authorization%'"
                                                    : "pid=?")
                                            + ")")) {
                        statement.setInt(1, blocker);
                        if (waiter != null) statement.setInt(2, waiter);
                        try (var result = statement.executeQuery()) {
                            result.next();
                            return result.getBoolean(1);
                        }
                    }
                });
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

    private HttpResponse<String> get(String path) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            return client.send(
                    HttpRequest.newBuilder(uri(path)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
