package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.secureevidence.vault.identity.IdentityProvisioning;
import io.github.secureevidence.vault.identity.IdentityService;
import io.github.secureevidence.vault.identity.VaultPrincipal;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.assertj.core.api.Assertions;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.context.WebApplicationContext;

class IdentityProvisioningIT extends IntegrationTestBase {
    @Test
    void offlineProvisioningHashesAndAuditsIdentitiesWithoutOverwritingExistingAccounts() {
        var flyway = context.getBean(Flyway.class);
        var jdbc = new JdbcTemplate(flyway.getConfiguration().getDataSource());
        // This isolated test database is disposable; other tests seed their own identities.
        jdbc.execute(
                "TRUNCATE vault.evidence_metadata_event, vault.custody_audit, vault.custody_event, vault.custody_transfer, vault.custody_state, vault.evidence_read_event, vault.evidence_event, vault.initial_custody, vault.evidence_ingestion, vault.evidence_content, vault.evidence, vault.security_event, vault.case_membership, vault.investigation_case, vault.user_identity");
        var offline = Mockito.mock(ConfigurableApplicationContext.class);
        String username = "admin" + UUID.randomUUID().toString().substring(0, 8);
        String password = UUID.randomUUID().toString();
        var env =
                new MockEnvironment()
                        .withProperty("spring.main.web-application-type", "none")
                        .withProperty("VAULT_PROVISION_USERNAME", username)
                        .withProperty("VAULT_PROVISION_PASSWORD", password)
                        .withProperty("VAULT_PROVISION_ROLE", "ANALYST");
        var encoder = context.getBean(PasswordEncoder.class);
        var runner = new IdentityProvisioning(env, flyway, encoder, offline);
        var args = new DefaultApplicationArguments(new String[0]);
        Assertions.assertThatThrownBy(() -> runner.run(args))
                .isInstanceOf(IllegalStateException.class);
        env.withProperty("VAULT_PROVISION_ROLE", "ADMIN");
        runner.run(args);
        Mockito.verify(offline).close();
        var principal =
                (VaultPrincipal)
                        context.getBean(IdentityService.class).loadUserByUsername(username);
        assertThat(encoder.matches(password, principal.getPassword())).isTrue();
        assertThat(principal.getPassword()).doesNotContain(password);
        assertThat(
                        jdbc.queryForObject(
                                "SELECT count(*) FROM vault.security_event WHERE action='IDENTITY_PROVISIONED'",
                                Integer.class))
                .isEqualTo(1);
        Assertions.assertThatThrownBy(() -> runner.run(args))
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
        Assertions.assertThatThrownBy(() -> runner.run(args))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void actualOfflineApplicationProvisionsThenExitsWithoutStartingHttp(CapturedOutput output) {
        String username = "operator" + UUID.randomUUID().toString().substring(0, 8);
        String password = UUID.randomUUID().toString();
        Map<String, Object> properties = new HashMap<>();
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
                new SpringApplicationBuilder(EvidenceVaultApplication.class)
                        .web(WebApplicationType.NONE)
                        .properties(properties)
                        .run()) {
            assertThat(offline.isActive()).isFalse();
            assertThat(offline).isNotInstanceOf(WebApplicationContext.class);
        }
        var principal =
                (VaultPrincipal)
                        context.getBean(IdentityService.class).loadUserByUsername(username);
        assertThat(
                        context.getBean(PasswordEncoder.class)
                                .matches(password, principal.getPassword()))
                .isTrue();
        assertThat(output.toString())
                .doesNotContain(
                        password, principal.getPassword(), RUNTIME_PASSWORD, MIGRATION_PASSWORD);
    }
}
