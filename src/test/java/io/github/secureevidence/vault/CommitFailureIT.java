package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.web.server.ResponseStatusException;

/** PostgreSQL accepts the statements and rejects the COMMIT of the targeted transaction. */
class CommitFailureIT extends IntegrationTestBase {
    private static final String CASE_BODY = "{\"title\":\"Commit\",\"description\":\"\"}";

    private interface Work {
        void run() throws Exception;
    }

    private void withFailingCommit(String table, String condition, Work work) throws Exception {
        var migration = migrationJdbc();
        migration.execute(
                "CREATE FUNCTION vault.fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic commit failure'; END $$");
        try {
            migration.execute(
                    "CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON vault."
                            + table
                            + " DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
                            + condition
                            + " EXECUTE FUNCTION vault.fail_commit()");
            work.run();
        } finally {
            migration.execute("DROP FUNCTION vault.fail_commit() CASCADE");
        }
    }

    private long rows(String table) {
        return migrationJdbc().queryForObject("SELECT count(*) FROM vault." + table, Long.class);
    }

    @Test
    void caseCreationIsRolledBack() throws Exception {
        String owner = name(seedIdentities(), "investigator");
        try (var client = browser()) {
            long cases = rows("investigation_case");
            long memberships = rows("case_membership");
            withFailingCommit(
                    "security_event",
                    "",
                    () ->
                            assertThat(
                                            api(
                                                            client,
                                                            owner,
                                                            "POST",
                                                            "/api/cases",
                                                            CASE_BODY,
                                                            true)
                                                    .statusCode())
                                    .isEqualTo(500));
            assertThat(rows("investigation_case")).isEqualTo(cases);
            assertThat(rows("case_membership")).isEqualTo(memberships);
            assertThat(api(client, owner, "POST", "/api/cases", CASE_BODY, true).statusCode())
                    .isEqualTo(201);
        }
    }

    @Test
    void denialIsKeptWhenItsAuditCannotCommit(CapturedOutput output) throws Exception {
        var users = seedIdentities();
        try (var client = browser()) {
            String path = "/api/cases/" + create(client, name(users, "investigator"));
            long events = rows("security_event");
            withFailingCommit(
                    "security_event",
                    "",
                    () ->
                            assertThat(
                                            api(
                                                            client,
                                                            name(users, "other"),
                                                            "GET",
                                                            path,
                                                            "",
                                                            false)
                                                    .statusCode())
                                    .isEqualTo(404));
            assertThat(rows("security_event")).isEqualTo(events);
            assertThat(output.toString()).contains("Case denial audit persistence failed");
        }
    }

    @Test
    void uploadIsMarkedFailedAndItsObjectDeleted() throws Exception {
        String owner = name(seedIdentities(), "investigator");
        try (var client = browser()) {
            String caseId = create(client, owner);
            byte[] bytes = {1, 2, 3};
            withFailingCommit(
                    "evidence_event",
                    "WHEN (NEW.outcome='READY')",
                    () ->
                            assertThat(
                                            upload(
                                                            client,
                                                            owner,
                                                            caseId,
                                                            "commit.bin",
                                                            UUID.randomUUID(),
                                                            bytes,
                                                            true)
                                                    .statusCode())
                                    .isEqualTo(503));
            var row =
                    runtimeJdbc.queryForMap(
                            "SELECT i.state,i.object_created,c.storage_id,(SELECT string_agg(outcome,',') FROM vault.evidence_event v WHERE v.evidence_id=e.id) outcomes,(SELECT count(*) FROM vault.initial_custody k WHERE k.evidence_id=e.id) custody FROM vault.evidence e JOIN vault.evidence_ingestion i ON i.evidence_id=e.id JOIN vault.evidence_content c ON c.evidence_id=e.id WHERE e.case_id=?",
                            UUID.fromString(caseId));
            assertThat(row.get("state")).isEqualTo("FAILED");
            assertThat(row.get("object_created")).isEqualTo(true);
            assertThat((String) row.get("outcomes")).contains("FAILED").doesNotContain("READY");
            assertThat(row.get("custody")).isEqualTo(0L);
            assertThat(Files.exists(EVIDENCE_STORAGE.resolve(row.get("storage_id") + ".ev1")))
                    .isFalse();
            assertThat(
                            upload(
                                            client,
                                            owner,
                                            caseId,
                                            "after.bin",
                                            UUID.randomUUID(),
                                            bytes,
                                            true)
                                    .statusCode())
                    .isEqualTo(201);
        }
    }

    // the first commit authorizes the read, the second one the release after decryption
    @ParameterizedTest
    @CsvSource({"AUTHORIZED,0", "VERIFIED,2"})
    void readsReleaseNothing(String failingOutcome, int committedEvents) throws Exception {
        try (var f = readable("commit.bin")) {
            long events = rows("evidence_read_event");
            withFailingCommit(
                    "evidence_read_event",
                    "WHEN (NEW.outcome='" + failingOutcome + "')",
                    () -> {
                        var download = download(f, f.owner);
                        assertThat(download.statusCode()).isEqualTo(503);
                        assertThat(download.body()).isNotEqualTo(f.bytes);
                        var verification = verify(f, true);
                        assertThat(verification.statusCode()).isEqualTo(503);
                        assertThat(verification.body()).doesNotContain("VERIFIED");
                    });
            assertThat(rows("evidence_read_event")).isEqualTo(events + committedEvents);
            assertThat(download(f, f.owner).body()).isEqualTo(f.bytes);
            assertThat(verify(f, true).statusCode()).isEqualTo(200);
        }
    }

    @Test
    void custodyTransferIsRolledBack() throws Exception {
        try (var f = readable("commit.bin")) {
            UUID recipient = f.users.get(recipient(f));
            UUID request = UUID.randomUUID();
            long transfers = rows("custody_transfer");
            long audits = rows("custody_audit");
            withFailingCommit(
                    "custody_audit",
                    "",
                    () ->
                            assertThatThrownBy(() ->
                                            custody(
                                                    f, f.owner, "REQUEST", request, recipient, 0,
                                                    "Commit"))
                                    .isInstanceOfSatisfying(
                                            ResponseStatusException.class,
                                            exception ->
                                                    assertThat(exception.getStatusCode().value())
                                                            .isEqualTo(503)));
            assertThat(rows("custody_transfer")).isEqualTo(transfers);
            assertThat(rows("custody_audit")).isEqualTo(audits);
            custody(f, f.owner, "REQUEST", request, recipient, 0, "Commit");
            assertThat(rows("custody_transfer")).isEqualTo(transfers + 1);
        }
    }

    @Test
    void metadataIsNotReturned() throws Exception {
        try (var f = readable("commit.bin")) {
            String path = "/api/cases/" + f.caseId + "/evidence";
            long events = rows("evidence_metadata_event");
            withFailingCommit(
                    "evidence_metadata_event",
                    "",
                    () -> {
                        var page = api(f.client, f.owner, "GET", path, "", false);
                        assertThat(page.statusCode()).isEqualTo(503);
                        assertThat(page.body()).doesNotContain(f.id.toString(), "commit.bin");
                    });
            assertThat(rows("evidence_metadata_event")).isEqualTo(events);
            assertThat(api(f.client, f.owner, "GET", path, "", false).statusCode()).isEqualTo(200);
        }
    }
}
