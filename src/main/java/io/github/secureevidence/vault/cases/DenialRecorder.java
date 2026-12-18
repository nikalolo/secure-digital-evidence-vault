package io.github.secureevidence.vault.cases;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@Service
public class DenialRecorder {
    private static final String INSERT_SECURITY_EVENT =
            """
            INSERT INTO vault.security_event(id,actor_id,case_id,action,target_user_id) \
            VALUES (?,?,?,?,?)\
            """;

    private final JdbcTemplate jdbc;

    public DenialRecorder(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    // Called only after the case business transaction has completed and released its connection.
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(UUID actor, UUID caseId, String action) {
        jdbc.update(INSERT_SECURITY_EVENT, UUID.randomUUID(), actor, caseId, action, actor);
    }
}
