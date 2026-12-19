package io.github.secureevidence.vault.cases;

import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingRequestHeaderException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;

/**
 * Return bounded errors (including NUL validation failures) without logging rejected values or
 * parser details.
 */
@RestControllerAdvice(
        basePackages = {
            "io.github.secureevidence.vault.cases",
            "io.github.secureevidence.vault.evidence"
        })
public class ApiExceptionHandler {
    @ExceptionHandler({
        MethodArgumentNotValidException.class,
        HttpMessageNotReadableException.class,
        MethodArgumentTypeMismatchException.class,
        MissingRequestHeaderException.class
    })
    public ResponseEntity<Void> invalidInput() {
        return ResponseEntity.badRequest().build();
    }
}
