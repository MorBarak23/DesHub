package com.desHub.desHub.project;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/*
 * Inbound DTO for the "Import media from URL" form on the project view.
 *
 * The DTO carries only what the controller needs from the request body — a
 * single URL string. The owner UUID is taken from the authenticated
 * principal and CANNOT be supplied via the form, mirroring the
 * mass-assignment defence already in place for ProjectFormRequest.
 *
 * Validation:
 *   - @NotBlank rejects null / empty / whitespace-only input at the binder
 *     layer, before any service code runs.
 *   - @Size caps the URL length so the parser and any downstream UI never
 *     see absurd inputs; the SsrfGuard also enforces a cap of its own as
 *     defence in depth.
 *
 * The actual URL-security validation lives in SsrfGuard and
 * TrustedMediaFetcher; this DTO only handles the binder envelope.
 */
public class MediaUrlRequest {

    @NotBlank(message = "Please provide a URL.")
    @Size(max = 2048, message = "The URL is too long.")
    private String url;

    // Default constructor required by Spring's form-binding machinery.
    public MediaUrlRequest() {
    }

    // Returns the URL string supplied by the user.
    public String getUrl() {
        return url;
    }

    // Stores the URL string supplied by the user.
    public void setUrl(String url) {
        this.url = url;
    }
}
