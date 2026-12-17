package io.github.secureevidence.vault.evidence;

import java.util.UUID;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/cases/{caseId}/evidence/{evidenceId}/custody")
public class CustodyController {
    private final CustodyService service;

    public CustodyController(CustodyService service) {
        this.service = service;
    }

    @GetMapping
    public ResponseEntity<String> history(
            @PathVariable UUID caseId,
            @PathVariable UUID evidenceId,
            @RequestParam(defaultValue = "-1") long after) {
        return response(service.execute(caseId, evidenceId, "HISTORY", null, after));
    }

    @PostMapping("/requests")
    public ResponseEntity<String> request(
            @PathVariable UUID caseId,
            @PathVariable UUID evidenceId,
            @RequestBody CustodyService.Command command) {
        return response(service.execute(caseId, evidenceId, "REQUEST", command, -1));
    }

    @PostMapping("/requests/{requestId}/{action}")
    public ResponseEntity<String> resolve(
            @PathVariable UUID caseId,
            @PathVariable UUID evidenceId,
            @PathVariable UUID requestId,
            @PathVariable String action,
            @RequestBody CustodyService.Command command) {
        String operation =
                switch (action) {
                    case "accept" -> "ACCEPT";
                    case "reject" -> "REJECT";
                    case "cancel" -> "CANCEL";
                    case "expire" -> "EXPIRE";
                    default ->
                            throw new org.springframework.web.server.ResponseStatusException(
                                    HttpStatus.NOT_FOUND);
                };
        return response(
                service.execute(
                        caseId,
                        evidenceId,
                        operation,
                        new CustodyService.Command(
                                requestId, null, command.expectedVersion(), command.reason()),
                        -1));
    }

    private ResponseEntity<String> response(String body) {
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .cacheControl(CacheControl.noStore())
                .body(body);
    }
}
