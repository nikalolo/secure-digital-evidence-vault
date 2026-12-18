package io.github.secureevidence.vault;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.Socket;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class AuthenticationIT extends IntegrationTestBase {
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

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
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

    @ParameterizedTest
    @CsvSource({"PUT,403", "PATCH,403", "DELETE,403", "POST,413"})
    void anonymousFormBodyIsRefusedWithoutWaitingForIt(String method, int expected)
            throws Exception {
        try (var socket = new Socket("localhost", port)) {
            socket.setSoTimeout(5_000);
            // stays under tomcat's 2 MiB default, which would already refuse a larger POST
            socket.getOutputStream()
                    .write(
                            (method
                                            + " /api/cases HTTP/1.1\r\nHost: localhost\r\n"
                                            + "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 2000000\r\n\r\na=1")
                                    .getBytes(StandardCharsets.US_ASCII));
            var reader =
                    new BufferedReader(
                            new InputStreamReader(
                                    socket.getInputStream(), StandardCharsets.US_ASCII));
            assertThat(reader.readLine()).startsWith("HTTP/1.1 " + expected);
        }
    }

    @ParameterizedTest
    @CsvSource({"GET,/x", "POST,/x", "POST,/api/cases"})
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
}
