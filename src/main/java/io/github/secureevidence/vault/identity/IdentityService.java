package io.github.secureevidence.vault.identity;

import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;

@Service
public class IdentityService implements UserDetailsService {
    private static final String FIND_BY_USERNAME =
            "SELECT * FROM vault.user_identity WHERE username = ?";

    private final JdbcTemplate jdbc;

    public IdentityService(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public UserDetails loadUserByUsername(String username) {
        return jdbc
                .query(
                        FIND_BY_USERNAME,
                        (rs, n) ->
                                new VaultPrincipal(
                                        rs.getObject("id", UUID.class),
                                        rs.getString("username"),
                                        rs.getString("password_hash"),
                                        rs.getBoolean("active"),
                                        rs.getString("role")),
                        username)
                .stream()
                .findFirst()
                .orElseThrow(() -> new UsernameNotFoundException("Invalid credentials"));
    }

    // Reload policy on every service invocation, including calls outside HTTP.
    public VaultPrincipal current() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null
                || !auth.isAuthenticated()
                || !(auth.getPrincipal() instanceof VaultPrincipal principal))
            throw new AccessDeniedException("Access denied");
        var current = (VaultPrincipal) loadUserByUsername(principal.getUsername());
        if (!current.isEnabled() || !current.id().equals(principal.id()))
            throw new AccessDeniedException("Access denied");
        return current;
    }

    public boolean hasRole(VaultPrincipal user, Role role) {
        return user.getAuthorities().stream()
                .anyMatch(a -> a.getAuthority().equals("ROLE_" + role));
    }
}
