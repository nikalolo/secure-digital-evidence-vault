package io.github.secureevidence.vault.evidence;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.UUID;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;

@RestController
@ConditionalOnProperty(
        name = "vault.provision.enabled",
        havingValue = "false",
        matchIfMissing = true)
public class EvidenceController {
    private final EvidenceIngestionService service;
    private final EvidenceReadService reads;

    public EvidenceController(EvidenceIngestionService service, EvidenceReadService reads) {
        this.service = service;
        this.reads = reads;
    }

    @GetMapping("/api/cases/{caseId}/evidence/{evidenceId}/download")
    public void download(
            @PathVariable UUID caseId,
            @PathVariable UUID evidenceId,
            HttpServletResponse response) {
        reads.download(
                caseId,
                evidenceId,
                (filename, bytes) -> {
                    response.setContentType(MediaType.APPLICATION_OCTET_STREAM_VALUE);
                    response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
                    response.setHeader("X-Content-Type-Options", "nosniff");
                    // Original name is display metadata; only a conservative ASCII subset
                    // is echoed, with quotes, separators, controls and bidi characters removed.
                    String safe = filename.replaceAll("[^A-Za-z0-9._ -]", "_");
                    if (safe.isBlank() || safe.equals(".") || safe.equals(".."))
                        safe = "evidence.bin";
                    response.setHeader(
                            HttpHeaders.CONTENT_DISPOSITION,
                            ContentDisposition.attachment().filename(safe).build().toString());
                    response.setContentLength(bytes.length);
                    response.getOutputStream().write(bytes);
                    response.flushBuffer();
                });
    }

    @PostMapping("/api/cases/{caseId}/evidence/{evidenceId}/verify")
    public ResponseEntity<EvidenceReadService.Verification> verify(
            @PathVariable UUID caseId, @PathVariable UUID evidenceId) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(reads.verify(caseId, evidenceId));
    }

    @PostMapping(
            value = "/api/cases/{caseId}/evidence",
            consumes = MediaType.APPLICATION_OCTET_STREAM_VALUE)
    public ResponseEntity<Evidence> ingest(
            @PathVariable UUID caseId,
            @RequestHeader("X-Evidence-Filename") String filename,
            @RequestHeader("Idempotency-Key") UUID requestId,
            HttpServletRequest request)
            throws IOException {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(service.ingest(caseId, requestId, filename, request.getInputStream()));
    }
}
