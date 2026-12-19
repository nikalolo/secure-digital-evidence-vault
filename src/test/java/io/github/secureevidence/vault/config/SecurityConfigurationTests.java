package io.github.secureevidence.vault.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@WebMvcTest(SecurityConfigurationTests.HealthStub.class)
@Import({
    SecurityConfiguration.class,
    SecurityConfigurationTests.HealthStub.class,
    SecurityConfigurationTests.EmptyUsers.class
})
class SecurityConfigurationTests {

    @Autowired private MockMvc mvc;

    @Autowired private UserDetailsService users;

    @Test
    void aggregateHealthGetIsPublicAndHasSecurityHeaders() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));
    }

    @Test
    void otherRoutesAreDeniedEvenForAnAdministrator() throws Exception {
        for (String path :
                new String[] {"/", "/evidence", "/actuator/env", "/actuator/health/db"}) {
            mvc.perform(get(path)).andExpect(status().isForbidden());
            mvc.perform(get(path).with(user("administrator").roles("ADMIN")))
                    .andExpect(status().isForbidden());
        }
    }

    @Test
    void unsafeHealthRequestIsDeniedEvenWithCsrfTokenAndAuthenticatedUser() throws Exception {
        mvc.perform(post("/actuator/health")).andExpect(status().isForbidden());
        mvc.perform(
                        post("/actuator/health")
                                .with(csrf())
                                .with(user("administrator").roles("ADMIN")))
                .andExpect(status().isForbidden());
    }

    @Test
    void noDefaultUserIsProvisioned() {
        assertThatThrownBy(() -> users.loadUserByUsername("user"))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    private static final Authentication USER =
            UsernamePasswordAuthenticationToken.authenticated(
                    "user", null, AuthorityUtils.NO_AUTHORITIES);

    @Test
    void csrfTokenIsStoredOnlyForAuthenticatedRequests() {
        var anonymous =
                new AnonymousAuthenticationToken(
                        "key",
                        "anonymousUser",
                        AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        assertThat(anonymous.isAuthenticated()).isTrue();
        for (var authentication :
                new Authentication[] {
                    null,
                    UsernamePasswordAuthenticationToken.unauthenticated("user", "password"),
                    anonymous
                }) {
            var request = new MockHttpServletRequest();
            saveGeneratedToken(request, authentication);
            assertThat(request.getSession(false)).isNull();
        }
        var request = new MockHttpServletRequest();
        saveGeneratedToken(request, USER);
        assertThat(new AuthenticatedCsrfTokenRepository().loadToken(request)).isNotNull();
    }

    @Test
    void clearingCsrfTokenReachesSessionWithoutAuthentication() {
        var tokens = new AuthenticatedCsrfTokenRepository();
        var request = new MockHttpServletRequest();
        saveGeneratedToken(request, USER);
        assertThat(tokens.loadToken(request)).isNotNull();
        tokens.saveToken(null, request, new MockHttpServletResponse());
        assertThat(tokens.loadToken(request)).isNull();

        var withoutSession = new MockHttpServletRequest();
        tokens.saveToken(null, withoutSession, new MockHttpServletResponse());
        assertThat(withoutSession.getSession(false)).isNull();
    }

    private static void saveGeneratedToken(
            MockHttpServletRequest request, Authentication authentication) {
        var tokens = new AuthenticatedCsrfTokenRepository();
        SecurityContextHolder.getContext().setAuthentication(authentication);
        try {
            tokens.saveToken(tokens.generateToken(request), request, new MockHttpServletResponse());
        } finally {
            SecurityContextHolder.clearContext();
        }
    }

    @TestConfiguration
    static class EmptyUsers {
        @Bean
        UserDetailsService users() {
            return username -> {
                throw new UsernameNotFoundException("Invalid credentials");
            };
        }
    }

    // Exercises the real security filter chain without requiring a database.
    // Actual Actuator response and database health are covered by the integration test.
    @RestController
    static class HealthStub {
        @GetMapping("/actuator/health")
        String health() {
            return "healthy";
        }
    }
}
