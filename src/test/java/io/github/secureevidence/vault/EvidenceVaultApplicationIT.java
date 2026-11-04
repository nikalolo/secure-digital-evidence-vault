package io.github.secureevidence.vault;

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

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@Testcontainers
class EvidenceVaultApplicationIT {

    private static final String RUNTIME_PASSWORD = UUID.randomUUID().toString();
    private static final String MIGRATION_PASSWORD = UUID.randomUUID().toString();
    @Container
    private static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17.11-alpine")
            .withDatabaseName("vault_test")
            .withUsername("bootstrap_test")
            .withPassword(UUID.randomUUID().toString())
            .withEnv("DB_USERNAME", "runtime_test")
            .withEnv("DB_PASSWORD", RUNTIME_PASSWORD)
            .withEnv("DB_MIGRATION_USERNAME", "migration_test")
            .withEnv("DB_MIGRATION_PASSWORD", MIGRATION_PASSWORD)
            .withCopyFileToContainer(MountableFile.forHostPath("docker/postgres/init.sql"),
                    "/docker-entrypoint-initdb.d/10-vault.sql");

    @Autowired
    private ConfigurableApplicationContext context;

    @LocalServerPort
    private int port;

    @DynamicPropertySource
    static void databaseProperties(DynamicPropertyRegistry registry) {
        registry.add("DB_URL", POSTGRES::getJdbcUrl);
        registry.add("DB_USERNAME", () -> "runtime_test");
        registry.add("DB_PASSWORD", () -> RUNTIME_PASSWORD);
        registry.add("DB_MIGRATION_USERNAME", () -> "migration_test");
        registry.add("DB_MIGRATION_PASSWORD", () -> MIGRATION_PASSWORD);
    }

    @Test
    void contextLoadsAndMigrationIsApplied() {
        assertThat(context.isActive()).isTrue();
        var flyway = context.getBean(Flyway.class);
        assertThat(flyway.info().current().getVersion().getVersion()).isEqualTo("1");
        assertThat(flyway.info().pending()).isEmpty();
        flyway.validate();
    }

    @Test
    void runtimeConnectionCannotCreateObjectsOrRewriteMigrationHistory() throws Exception {
        try (var connection = context.getBean(DataSource.class).getConnection();
             var statement = connection.createStatement();
             var result = statement.executeQuery("""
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
        for (String path : new String[]{"/", "/actuator/env", "/actuator/health/db", "/evidence"}) {
            assertThat(get(path).statusCode()).as(path).isEqualTo(403);
        }
    }

    @Test
    void healthDoesNotAllowUnsafeMethods() throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            var response = client.send(HttpRequest.newBuilder(uri("/actuator/health"))
                    .POST(HttpRequest.BodyPublishers.noBody()).build(),
                    HttpResponse.BodyHandlers.ofString());
            assertThat(response.statusCode()).isEqualTo(403);
        }
    }

    private HttpResponse<String> get(String path) throws Exception {
        try (var client = HttpClient.newHttpClient()) {
            return client.send(HttpRequest.newBuilder(uri(path)).GET().build(),
                    HttpResponse.BodyHandlers.ofString());
        }
    }

    private URI uri(String path) {
        return URI.create("http://localhost:" + port + path);
    }
}
