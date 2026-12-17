package io.github.secureevidence.vault.cases;

import jakarta.validation.Valid;
import jakarta.validation.constraints.*;
import java.net.URI;
import java.util.*;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/cases")
public class CaseController {
    private final CaseService cases;

    public CaseController(CaseService cases) {
        this.cases = cases;
    }

    public record CreateCase(
            @NotBlank @Size(max = 200) @Pattern(regexp = "[^\\x00]*") String title,
            @NotNull @Size(max = 4000) @Pattern(regexp = "[^\\x00]*") String description) {}

    public record AssignMember(
            @NotNull UUID userId, @NotNull CaseMembership.Responsibility responsibility) {}

    @PostMapping
    public ResponseEntity<InvestigationCase> create(@Valid @RequestBody CreateCase request) {
        var result = cases.create(request.title(), request.description());
        return ResponseEntity.created(URI.create("/api/cases/" + result.id())).body(result);
    }

    @GetMapping("/{id}")
    public InvestigationCase get(@PathVariable UUID id) {
        return cases.get(id);
    }

    @GetMapping
    public List<InvestigationCase> list() {
        return cases.list();
    }

    @PostMapping("/{id}/memberships")
    public ResponseEntity<CaseMembership> assign(
            @PathVariable UUID id, @Valid @RequestBody AssignMember request) {
        return ResponseEntity.status(201)
                .body(cases.assign(id, request.userId(), request.responsibility()));
    }
}
