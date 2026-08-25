package com.desHub.desHub.security;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/*
 * Thrown by SsrfGuard or TrustedMediaFetcher when an outbound URL request
 * is rejected by one of the six SSRF defence layers (non-https scheme,
 * userinfo present, host not on the allowlist, resolved to a private IP,
 * redirect attempt, oversized response, ...).
 *
 * Annotated with @ResponseStatus(UNPROCESSABLE_CONTENT) so that any
 * controller path that does not handle the exception explicitly still
 * degrades into a clean HTTP 422. Spring 7 renamed the constant to align
 * with RFC 9110 ("Unprocessable Content"); the status code 422 itself
 * is unchanged.
 *
 * The choice of 422 (vs 400) follows the SSRF walkthrough's reasoning:
 * the URL syntax is valid, the server simply refuses to call it because
 * of a business / security rule. 422 ("Unprocessable Entity") cleanly
 * separates that case from genuine syntactic malformation.
 */
@ResponseStatus(HttpStatus.UNPROCESSABLE_CONTENT)
public class BlockedUrlException extends RuntimeException {

    // Builds a BlockedUrlException carrying the human-readable rejection reason.
    public BlockedUrlException(String message) {
        super(message);
    }
}
