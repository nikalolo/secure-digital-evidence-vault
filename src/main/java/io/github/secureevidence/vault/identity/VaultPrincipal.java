package io.github.secureevidence.vault.identity;

import java.util.List;
import java.util.UUID;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;

public final class VaultPrincipal extends User {
    private final UUID id;

    public VaultPrincipal(UUID id, String username, String hash, boolean active, String role) {
        super(
                username,
                hash,
                active,
                true,
                true,
                true,
                List.of(new SimpleGrantedAuthority("ROLE_" + role)));
        this.id = id;
    }

    public UUID id() {
        return id;
    }
}
