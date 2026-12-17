package io.github.secureevidence.vault.evidence;

import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
public class EvidenceMetadataController {
    private final EvidenceMetadataService metadata;

    public EvidenceMetadataController(EvidenceMetadataService metadata) {
        this.metadata = metadata;
    }

    @GetMapping("/api/cases/{caseId}/evidence")
    public ResponseEntity<EvidenceMetadataService.Page> list(
            @PathVariable UUID caseId,
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam(required = false) String cursor) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(metadata.list(caseId, limit, cursor));
    }

    @GetMapping("/api/cases/{caseId}/evidence/{evidenceId}")
    public ResponseEntity<EvidenceMetadataService.Metadata> detail(
            @PathVariable UUID caseId, @PathVariable UUID evidenceId) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(metadata.detail(caseId, evidenceId));
    }
}
