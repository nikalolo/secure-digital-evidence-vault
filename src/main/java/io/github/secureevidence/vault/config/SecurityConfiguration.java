package io.github.secureevidence.vault.config;

import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration(proxyBeanMethods = false)
public class SecurityConfiguration {
    @Bean
    PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    @Bean
    @ConditionalOnWebApplication
    @Order(1)
    SecurityFilterChain apiSecurity(
            HttpSecurity http,
            org.springframework.beans.factory.ObjectProvider<
                            io.github.secureevidence.vault.evidence.EvidenceReadAudit>
                    audits)
            throws Exception {
        http.securityMatcher("/api/**")
                .authorizeHttpRequests(a ->
                        a.requestMatchers(
                                        HttpMethod.GET,
                                        "/api/auth/me",
                                        "/api/auth/csrf",
                                        "/api/cases",
                                        "/api/cases/*")
                                .authenticated()
                                .requestMatchers(
                                        HttpMethod.POST,
                                        "/api/cases",
                                        "/api/cases/*/memberships",
                                        "/api/cases/*/evidence")
                                .authenticated()
                                .requestMatchers(HttpMethod.GET, "/api/cases/*/evidence/*/download")
                                .authenticated()
                                .requestMatchers(
                                        HttpMethod.GET,
                                        "/api/cases/*/evidence",
                                        "/api/cases/*/evidence/*")
                                .authenticated()
                                .requestMatchers(HttpMethod.POST, "/api/cases/*/evidence/*/verify")
                                .authenticated()
                                .requestMatchers(HttpMethod.GET, "/api/cases/*/evidence/*/custody")
                                .authenticated()
                                .requestMatchers(
                                        HttpMethod.POST,
                                        "/api/cases/*/evidence/*/custody/requests",
                                        "/api/cases/*/evidence/*/custody/requests/*/*")
                                .authenticated()
                                .anyRequest()
                                .denyAll())
                .httpBasic(b ->
                        b.authenticationEntryPoint((request, response, exception) -> {
                            audits.ifAvailable(a -> a.rejected(request));
                            response.setHeader("WWW-Authenticate", "Basic realm=\"Realm\"");
                            response.sendError(401);
                        }))
                .exceptionHandling(e ->
                        e.authenticationEntryPoint(
                                        (request, response, exception) -> {
                                            audits.ifAvailable(a -> a.rejected(request));
                                            response.setHeader(
                                                    "WWW-Authenticate", "Basic realm=\"Realm\"");
                                            response.sendError(401);
                                        })
                                .accessDeniedHandler((request, response, exception) -> {
                                    audits.ifAvailable(a -> a.rejected(request));
                                    response.sendError(403);
                                }))
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(c -> c.disable())
                .csrf(c -> c.csrfTokenRepository(new AuthenticatedCsrfTokenRepository()));
        // CSRF remains enabled: browsers can automatically resend Basic credentials.
        return http.build();
    }

    @Bean
    @ConditionalOnWebApplication
    @Order(2)
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(a ->
                        a.dispatcherTypeMatchers(jakarta.servlet.DispatcherType.ERROR)
                                .permitAll()
                                .requestMatchers(HttpMethod.GET, "/actuator/health")
                                .permitAll()
                                .anyRequest()
                                .denyAll())
                .requestCache(c -> c.disable())
                .csrf(c -> c.csrfTokenRepository(new AuthenticatedCsrfTokenRepository()));
        return http.build();
    }
}
