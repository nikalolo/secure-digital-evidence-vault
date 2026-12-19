package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.secureevidence.vault.evidence.CustodyService;
import io.github.secureevidence.vault.evidence.EvidenceCrypto;
import io.github.secureevidence.vault.evidence.PrivateEvidenceStorage;
import io.github.secureevidence.vault.identity.IdentityService;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.sql.Connection;
import java.time.Duration;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.awaitility.Awaitility;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.transaction.PlatformTransactionManager;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.ObjectMapper;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ExtendWith(OutputCaptureExtension.class)
abstract class IntegrationTestBase {
    static final String RUNTIME_PASSWORD = UUID.randomUUID().toString();

    static final String MIGRATION_PASSWORD = UUID.randomUUID().toString();

    static final Path EVIDENCE_STORAGE = PrivateTestDirectory.create();

    static final String EVIDENCE_KEY = generatedEvidenceKey();

    static String generatedEvidenceKey() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getEncoder().encodeToString(bytes);
    }

    static final PostgreSQLContainer POSTGRES =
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

    // shared by all classes: @Container would stop it while the cached Spring context still uses it
    static {
        POSTGRES.start();
    }

    @Autowired ConfigurableApplicationContext context;

    @LocalServerPort int port;

    @MockitoSpyBean JdbcTemplate runtimeJdbc;

    @MockitoSpyBean PrivateEvidenceStorage evidenceStorage;

    @MockitoSpyBean EvidenceCrypto evidenceCrypto;

    @MockitoSpyBean PlatformTransactionManager transactionManager;

    @MockitoSpyBean IdentityService identities;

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

    static final String LOGIN_PASSWORD = UUID.randomUUID() + "!";

    static final String LOGIN_HASH = new BCryptPasswordEncoder(12).encode(LOGIN_PASSWORD);

    Map<String, UUID> seedIdentities() {
        var users = new HashMap<String, UUID>();
        var jdbc =
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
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

    String name(Map<String, UUID> users, String prefix) {
        return users.keySet().stream().filter(k -> k.startsWith(prefix)).findFirst().orElseThrow();
    }

    String auth(String username, String password) {
        return "Basic "
                + Base64.getEncoder()
                        .encodeToString(
                                (username + ":" + password).getBytes(StandardCharsets.UTF_8));
    }

    HttpClient browser() {
        return HttpClient.newBuilder()
                .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                .build();
    }

    HttpResponse<String> api(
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

    String json(String body, String field) {
        return context.getBean(ObjectMapper.class).readTree(body).get(field).asString();
    }

    String create(HttpClient client, String username) throws Exception {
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

    String assignment(UUID user, String responsibility) {
        return "{\"userId\":\"" + user + "\",\"responsibility\":\"" + responsibility + "\"}";
    }

    void assertNoCaseOrSuccessfulCreationAudit(UUID actor) {
        var jdbc =
                new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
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

    JdbcTemplate migrationJdbc() {
        return new JdbcTemplate(context.getBean(Flyway.class).getConfiguration().getDataSource());
    }

    HttpResponse<String> upload(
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

    void asUser(String user, Runnable work) {
        var principal = context.getBean(IdentityService.class).loadUserByUsername(user);
        var authentication =
                UsernamePasswordAuthenticationToken.authenticated(
                        principal, null, principal.getAuthorities());
        SecurityContextHolder.getContext().setAuthentication(authentication);
        try {
            work.run();
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    UUID insertAcquisition(JdbcTemplate jdbc, UUID caseId, UUID actor) {
        UUID id = UUID.randomUUID();
        jdbc.update(
                "INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,byte_count,sha256,request_id) VALUES (?,?,?,'invariant.bin',1,?,?)",
                id,
                caseId,
                actor,
                EvidenceCrypto.sha256(new byte[] {1}),
                UUID.randomUUID());
        return id;
    }

    // not a record: its fields are read directly by several test classes
    static final class ReadFixture implements AutoCloseable {
        final HttpClient client;
        final String owner;
        final Map<String, UUID> users;
        final String caseId;
        final UUID id;
        final byte[] bytes;

        ReadFixture(
                HttpClient client,
                String owner,
                Map<String, UUID> users,
                String caseId,
                UUID id,
                byte[] bytes) {
            this.client = client;
            this.owner = owner;
            this.users = users;
            this.caseId = caseId;
            this.id = id;
            this.bytes = bytes;
        }

        String path(String operation) {
            return "/api/cases/" + caseId + "/evidence/" + id + "/" + operation;
        }

        @Override
        public void close() {
            client.close();
        }
    }

    ReadFixture readable(String filename) throws Exception {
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

    HttpResponse<byte[]> download(ReadFixture f, String user) throws Exception {
        var request = HttpRequest.newBuilder(uri(f.path("download"))).GET();
        if (user != null) request.header("Authorization", auth(user, LOGIN_PASSWORD));
        return f.client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    Path objectPath(ReadFixture f) {
        return EVIDENCE_STORAGE.resolve(
                runtimeJdbc.queryForObject(
                                "SELECT storage_id FROM vault.evidence_content WHERE evidence_id=?",
                                UUID.class,
                                f.id)
                        + ".ev1");
    }

    HttpResponse<String> verify(ReadFixture f, boolean csrf) throws Exception {
        return api(f.client, f.owner, "POST", f.path("verify"), "", csrf);
    }

    String custody(
            ReadFixture f,
            String user,
            String action,
            UUID request,
            UUID recipient,
            long version,
            String reason) {
        var result = new AtomicReference<String>();
        asUser(
                user,
                () ->
                        result.set(
                                context.getBean(CustodyService.class)
                                        .execute(
                                                UUID.fromString(f.caseId),
                                                f.id,
                                                action,
                                                new CustodyService.Command(
                                                        request, recipient, version, reason),
                                                -1)));
        return result.get();
    }

    String recipient(ReadFixture f) throws Exception {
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

    UUID custodian(ReadFixture f) {
        return runtimeJdbc.queryForObject(
                "SELECT custodian_id FROM vault.custody_state WHERE evidence_id=?",
                UUID.class,
                f.id);
    }

    // not a record: its fields are read directly by several test classes
    static final class MembershipFixture {
        final UUID caseId;
        final UUID actor;
        final UUID target;
        final String owner;

        MembershipFixture(UUID caseId, UUID actor, UUID target, String owner) {
            this.caseId = caseId;
            this.actor = actor;
            this.target = target;
            this.owner = owner;
        }
    }

    String membershipPolicyMutation(String change) {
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

    void mutateMembershipPolicy(Connection connection, MembershipFixture f, String change)
            throws Exception {
        try (var statement = connection.prepareStatement(membershipPolicyMutation(change))) {
            if (change.equals("revocation") || change.equals("manager-demotion")) {
                statement.setObject(1, f.caseId);
                statement.setObject(2, f.actor);
            } else statement.setObject(1, change.startsWith("target") ? f.target : f.actor);
            assertThat(statement.executeUpdate()).isEqualTo(1);
        }
    }

    int backendPid(Connection connection) throws Exception {
        try (var statement = connection.createStatement();
                var result = statement.executeQuery("SELECT pg_backend_pid()")) {
            assertThat(result.next()).isTrue();
            return result.getInt(1);
        }
    }

    void awaitDatabaseBlock(Connection monitor, int blocker, Integer waiter) {
        Awaitility.await()
                .pollInterval(Duration.ofMillis(10))
                .atMost(Duration.ofSeconds(3))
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

    HttpResponse<String> get(String path) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            return client.send(
                    HttpRequest.newBuilder(uri(path)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
