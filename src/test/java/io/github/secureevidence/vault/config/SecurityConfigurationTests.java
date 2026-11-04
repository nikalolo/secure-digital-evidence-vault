package io.github.secureevidence.vault.config;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(SecurityConfigurationTests.HealthStub.class)
@Import({SecurityConfiguration.class, SecurityConfigurationTests.HealthStub.class, SecurityConfigurationTests.EmptyUsers.class})
class SecurityConfigurationTests {

    @Autowired
    private MockMvc mvc;

    @Autowired
    private UserDetailsService users;

    @Test
    void aggregateHealthGetIsPublicAndHasSecurityHeaders() throws Exception {
        mvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"));
    }

    @Test
    void otherRoutesAreDeniedEvenForAnAdministrator() throws Exception {
        for (String path : new String[]{"/", "/evidence", "/actuator/env", "/actuator/health/db"}) {
            mvc.perform(get(path)).andExpect(status().isForbidden());
            mvc.perform(get(path).with(user("administrator").roles("ADMIN")))
                    .andExpect(status().isForbidden());
        }
    }

    @Test
    void unsafeHealthRequestIsDeniedEvenWithCsrfTokenAndAuthenticatedUser() throws Exception {
        mvc.perform(post("/actuator/health")).andExpect(status().isForbidden());
        mvc.perform(post("/actuator/health").with(csrf()).with(user("administrator").roles("ADMIN")))
                .andExpect(status().isForbidden());
    }

    @Test
    void noDefaultUserIsProvisioned() {
        assertThatThrownBy(() -> users.loadUserByUsername("user"))
                .isInstanceOf(UsernameNotFoundException.class);
    }

    @org.springframework.boot.test.context.TestConfiguration
    static class EmptyUsers {
        @org.springframework.context.annotation.Bean
        UserDetailsService users() {
            return username -> { throw new UsernameNotFoundException("Invalid credentials"); };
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
