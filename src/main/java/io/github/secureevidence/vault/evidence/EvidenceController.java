package io.github.secureevidence.vault.evidence;

import java.io.IOException;
import java.util.UUID;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
@ConditionalOnProperty(name="vault.provision.enabled", havingValue="false", matchIfMissing=true)
public class EvidenceController {
    private final EvidenceIngestionService service;
    public EvidenceController(EvidenceIngestionService service) { this.service=service; }
    @PostMapping(value="/api/cases/{caseId}/evidence",consumes=MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<Evidence> ingest(@PathVariable UUID caseId,
            @RequestHeader("X-Evidence-Filename") String filename,
            @RequestHeader("Idempotency-Key") UUID requestId,HttpServletRequest request) throws IOException {
        return ResponseEntity.status(HttpStatus.CREATED).body(service.ingest(caseId,requestId,filename,request.getInputStream()));
    }
}
