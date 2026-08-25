package com.desHub.desHub.auth.verification;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

/*
 * Thrown by EmailVerificationService.verify(...) when a presented token is
 * missing, malformed, unknown, or expired. Deliberately carries a single
 * generic message per instance so that verifiers cannot use the response
 * body to distinguish "token unknown" from "token expired" — the same
 * defence-in-depth reasoning that motivates the generic "Bad credentials"
 * message on login failure. The controller catches this and redirects
 * to /login?verifyFailed so the user sees a normal login page with a
 * clear "please request a new verification link" banner rather than a
 * Whitelabel error page.
 *
 * @ResponseStatus is 400 rather than 422 because the failure is at the
 * request-syntax level (a bad or expired credential parameter), not a
 * business-rule rejection of an otherwise-well-formed payload.
 */
@ResponseStatus(HttpStatus.BAD_REQUEST)
public class EmailVerificationException extends RuntimeException {

    // Constructs the exception with a message that will be logged but not exposed to end users verbatim.
    public EmailVerificationException(String message) {
        super(message);
    }
}
