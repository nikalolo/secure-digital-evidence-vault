package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.UUID;
import javax.sql.DataSource;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;

class EvidenceVaultApplicationIT extends IntegrationTestBase {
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

    // the shared context starts in whichever class runs first, so check a separate start
    @Test
    void startupLogContainsNoSecrets(org.springframework.boot.test.system.CapturedOutput output) {
        java.util.Map<String, Object> properties = new java.util.HashMap<>();
        properties.put("DB_URL", POSTGRES.getJdbcUrl());
        properties.put("DB_USERNAME", "runtime_test");
        properties.put("DB_PASSWORD", RUNTIME_PASSWORD);
        properties.put("DB_MIGRATION_USERNAME", "migration_test");
        properties.put("DB_MIGRATION_PASSWORD", MIGRATION_PASSWORD);
        properties.put("VAULT_EVIDENCE_STORAGE", PrivateTestDirectory.create().toString());
        properties.put("VAULT_EVIDENCE_KEY_ID", "ephemeral-test");
        properties.put("VAULT_EVIDENCE_KEY_BASE64", EVIDENCE_KEY);
        properties.put("server.port", "0");
        try (var application =
                new org.springframework.boot.builder.SpringApplicationBuilder(
                                EvidenceVaultApplication.class)
                        .properties(properties)
                        .run()) {
            assertThat(application.isActive()).isTrue();
        }
        assertThat(output.toString())
                .contains("Tomcat started on port", "HikariPool")
                .doesNotContain(
                        RUNTIME_PASSWORD, MIGRATION_PASSWORD, POSTGRES.getPassword(), EVIDENCE_KEY);
    }
}
