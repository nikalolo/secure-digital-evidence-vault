package io.github.secureevidence.vault.identity;

import java.util.UUID;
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
                java.util.List.of(
                        new org.springframework.security.core.authority.SimpleGrantedAuthority(
                                "ROLE_" + role)));
        this.id = id;
    }

    public UUID id() {
        return id;
    }
}
