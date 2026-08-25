package com.desHub.desHub.auth.verification;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

/*
 * Handles the "click the link in your email" redemption step.
 *
 * The endpoint is intentionally a GET so browsers, email clients, and users
 * clicking the URL in a terminal all trigger the same simple flow. CSRF is
 * not required because the token itself IS the credential — an attacker
 * cannot craft this GET without already knowing the token, and CSRF only
 * protects against actions performed by an already-authenticated victim.
 *
 * The endpoint always redirects (PRG) to /login with a status parameter so
 * the browser cannot re-trigger the verification by refreshing the page.
 *   - ?verified      : success (User.emailVerified was flipped to true).
 *   - ?verifyFailed  : the token was missing, unknown, or expired. The
 *                      login template shows an amber banner directing
 *                      the user to request a new link (future feature)
 *                      or contact support.
 */
@Controller
public class EmailVerificationController {

    private static final Logger log = LoggerFactory.getLogger(EmailVerificationController.class);

    private final EmailVerificationService emailVerificationService;

    // Constructor-injects the service that owns the token crypto and the user-mutation side of verification.
    public EmailVerificationController(EmailVerificationService emailVerificationService) {
        this.emailVerificationService = emailVerificationService;
    }

    /*
     * Redeems the token supplied on the query string.
     *
     * We catch EmailVerificationException here rather than letting the
     * framework's @ResponseStatus render a bare 400 page: the user
     * experience is far better when a stale link lands on the login
     * page with a clear amber banner than when they see the Whitelabel
     * error screen. The service already logs the raw failure reason;
     * the outward-facing response stays generic to avoid leaking whether
     * "the token is unknown" vs "the token is expired".
     */
    @GetMapping("/verify-email")
    public String verify(@RequestParam(value = "token", required = false) String token) {
        try {
            emailVerificationService.verify(token);
            return "redirect:/login?verified";
        } catch (EmailVerificationException ex) {
            // The user-facing outcome is a single generic status; the specific reason is only for the operator log.
            log.info("Email verification failed: {}", ex.getMessage());
            return "redirect:/login?verifyFailed";
        }
    }
}
