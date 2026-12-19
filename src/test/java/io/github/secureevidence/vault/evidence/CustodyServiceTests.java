package io.github.secureevidence.vault.evidence;

import static org.assertj.core.api.Assertions.*;

import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.web.server.ResponseStatusException;

class CustodyServiceTests {
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "bad\u0000reason", "bad\nreason"})
    void rejectsUnsafeOrMissingReason(String reason) {
        assertThatThrownBy(() -> new CustodyService.Command(UUID.randomUUID(), null, 0L, reason))
                .isInstanceOfSatisfying(
                        ResponseStatusException.class,
                        e -> assertThat(e.getStatusCode().value()).isEqualTo(400));
    }

    @Test
    void validatesVersionAndReasonBoundsWithoutChangingAttribution() {
        assertThatThrownBy(() -> new CustodyService.Command(null, null, null, "Reason"))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> new CustodyService.Command(null, null, -1L, "Reason"))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> new CustodyService.Command(null, null, 0L, null))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> new CustodyService.Command(null, null, 0L, "x".repeat(1001)))
                .isInstanceOf(ResponseStatusException.class);
        var id = UUID.randomUUID();
        var command = new CustodyService.Command(id, id, 0L, "x".repeat(1000));
        assertThat(command.reason()).hasSize(1000);
        assertThat(command.requestId()).isEqualTo(id);
    }
}
