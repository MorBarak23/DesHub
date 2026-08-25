package com.desHub.desHub.project;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/*
 * Thrown by MediaStorageService / MediaService when an upload fails one of
 * the server-side validation checks (empty file, disallowed MIME type, per-
 * project cap exceeded, etc.).
 *
 * Annotated with @ResponseStatus(BAD_REQUEST) so that any controller path
 * that does not handle the exception explicitly still degrades into a clean
 * HTTP 400 rather than a stack trace.
 */
@ResponseStatus(HttpStatus.BAD_REQUEST)
public class MediaValidationException extends RuntimeException {

    // Builds a MediaValidationException with the supplied human-readable message.
    public MediaValidationException(String message) {
        super(message);
    }
}
