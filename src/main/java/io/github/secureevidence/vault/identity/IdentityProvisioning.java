package io.github.secureevidence.vault.identity;

import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.flywaydb.core.Flyway;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

/** Offline operator command; never creates identities on a normal server start. */
@Component
@ConditionalOnProperty(name = "vault.provision.enabled", havingValue = "true")
public class IdentityProvisioning implements ApplicationRunner {
    private static final String LOCK_IDENTITIES =
            "LOCK TABLE vault.user_identity IN EXCLUSIVE MODE";
    private static final String COUNT_IDENTITIES = "SELECT count(*) FROM vault.user_identity";
    private static final String USERNAME_EXISTS =
            "SELECT EXISTS(SELECT 1 FROM vault.user_identity WHERE username=?)";
    private static final String INSERT_IDENTITY =
            "INSERT INTO vault.user_identity(id,username,password_hash,role) VALUES (?,?,?,?)";
    private static final String INSERT_PROVISIONED_EVENT =
            """
            INSERT INTO vault.security_event(id,actor_id,action,target_user_id) \
            VALUES (?,?,'IDENTITY_PROVISIONED',?)\
            """;

    private final Environment environment;
    private final Flyway flyway;
    private final PasswordEncoder encoder;
    private final ConfigurableApplicationContext context;

    public IdentityProvisioning(
            Environment environment,
            Flyway flyway,
            PasswordEncoder encoder,
            ConfigurableApplicationContext context) {
        this.environment = environment;
        this.flyway = flyway;
        this.encoder = encoder;
        this.context = context;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (!"none".equals(environment.getProperty("spring.main.web-application-type")))
            throw new IllegalStateException(
                    "Provisioning requires offline web-application-type=none");
        String username = environment.getRequiredProperty("VAULT_PROVISION_USERNAME");
        String password = environment.getRequiredProperty("VAULT_PROVISION_PASSWORD");
        Role role = Role.valueOf(environment.getRequiredProperty("VAULT_PROVISION_ROLE"));
        if (!username.matches("[a-z0-9][a-z0-9._-]{2,99}")
                || password.length() < 16
                || password.getBytes(StandardCharsets.UTF_8).length > 72
                || password.isBlank())
            throw new IllegalArgumentException(
                    "Invalid provisioning input: username or password policy");
        var datasource = flyway.getConfiguration().getDataSource();
        var jdbc = new JdbcTemplate(datasource);
        String hash = encoder.encode(password);
        new TransactionTemplate(new DataSourceTransactionManager(datasource))
                .executeWithoutResult(status -> {
                    jdbc.execute(LOCK_IDENTITIES);
                    if (jdbc.queryForObject(COUNT_IDENTITIES, Long.class) == 0
                            && role != Role.ADMIN)
                        throw new IllegalStateException("First provisioned identity must be ADMIN");
                    if (Boolean.TRUE.equals(
                            jdbc.queryForObject(USERNAME_EXISTS, Boolean.class, username)))
                        throw new IllegalStateException("Identity already exists; no changes made");
                    UUID id = UUID.randomUUID();
                    jdbc.update(INSERT_IDENTITY, id, username, hash, role.name());
                    jdbc.update(INSERT_PROVISIONED_EVENT, UUID.randomUUID(), id, id);
                });
        context.close();
    }
}
