package io.github.secureevidence.vault.identity;

import java.util.Map;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthenticationController {
    private final IdentityService identities;

    public AuthenticationController(IdentityService identities) {
        this.identities = identities;
    }

    @GetMapping("/me")
    public Map<String, Object> me() {
        var user = identities.current();
        return Map.of(
                "id", user.id(), "username", user.getUsername(), "roles", user.getAuthorities());
    }

    @GetMapping("/csrf")
    public Map<String, String> csrf(CsrfToken token) {
        return Map.of("headerName", token.getHeaderName(), "token", token.getToken());
    }
}
