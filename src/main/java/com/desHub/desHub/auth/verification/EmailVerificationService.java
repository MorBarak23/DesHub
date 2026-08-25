package com.desHub.desHub.auth.verification;

import com.desHub.desHub.user.User;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

/*
 * Owns the crypto + persistence for "verify your email" links.
 *
 * Responsibilities:
 *   1. issueTokenFor(user): generate a 32-byte random token, hash it with
 *      SHA-256, persist the HASH (never the raw token), and log the fully-
 *      qualified verification URL to the server console. In a real
 *      deployment this method would hand the raw token to an EmailSender;
 *      the walkthrough asks us to simulate that step by logging the URL.
 *   2. verify(rawToken): re-hash the presented token, look up the row by
 *      that hash, reject it if missing or expired, mark the owning user
 *      as email-verified, and delete every outstanding token for that
 *      user (so a leaked copy of any earlier link cannot be reused).
 *
 * Security posture:
 *   - The raw token is 32 bytes of SecureRandom output, base64url-encoded
 *     (~43 chars, unpadded). Entropy comfortably exceeds the OWASP 128-bit
 *     minimum for one-shot tokens; brute-force enumeration is infeasible.
 *   - We NEVER store the raw token, only its SHA-256 hex hash.
 *   - Expired tokens are rejected before the user row is touched.
 *   - Redemption is one-shot: the row is deleted after use.
 */
@Service
public class EmailVerificationService {

    private static final Logger log = LoggerFactory.getLogger(EmailVerificationService.class);

    private final EmailVerificationTokenRepository tokenRepository;
    private final String appBaseUrl;
    private final Duration tokenTtl;
    private final SecureRandom secureRandom = new SecureRandom();

    // Constructor-injects the token repository plus the deployment-specific base URL and token lifetime.
    public EmailVerificationService(EmailVerificationTokenRepository tokenRepository,
                                    @Value("${deshub.app.base-url}") String appBaseUrl,
                                    @Value("${deshub.email.verification-token-ttl-minutes}") long tokenTtlMinutes) {
        this.tokenRepository = tokenRepository;
        this.appBaseUrl = appBaseUrl;
        this.tokenTtl = Duration.ofMinutes(tokenTtlMinutes);
    }

    /*
     * Issues a fresh verification link for the supplied user.
     *
     * Any previously outstanding tokens for that user are deleted first so
     * a stale row can never overlap with a freshly-issued one — the user
     * always has exactly one live link at a time.
     *
     * The raw token is returned to the caller for use in tests and future
     * email transport code; the production side-effect visible today is a
     * single log line at INFO carrying the ready-to-click verification URL.
     */
    @Transactional
    public String issueTokenFor(User user) {
        // Invalidate every previous outstanding link for this user; a re-issue must not leave stale rows behind.
        tokenRepository.deleteByUser(user);

        // Generate 32 bytes of cryptographically-secure entropy and base64url-encode without padding for a URL-safe token.
        byte[] raw = new byte[32];
        secureRandom.nextBytes(raw);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(raw);

        // Compute the SHA-256 hex hash of the token and persist ONLY the hash — never the raw value.
        String hash = sha256Hex(rawToken);
        Instant expiresAt = Instant.now().plus(tokenTtl);
        tokenRepository.save(new EmailVerificationToken(user, hash, expiresAt));

        // Simulate the email side-effect by logging a clickable, ready-to-use verification URL to the server console.
        // The URL-encoded token defends against any special characters that might appear in a future base64 variant.
        String verifyUrl = appBaseUrl + "/verify-email?token=" + URLEncoder.encode(rawToken, StandardCharsets.UTF_8);
        log.info("Email verification link for {} <{}> (valid for {} minutes): {}",
                user.getUsername(), user.getEmail(), tokenTtl.toMinutes(), verifyUrl);

        return rawToken;
    }

    /*
     * Redeems a raw token presented by the user at /verify-email.
     *
     * Failure paths (all throw EmailVerificationException with a generic
     * message so the response cannot be used as an oracle):
     *   - token is null / blank
     *   - no row exists with the corresponding SHA-256 hash
     *   - the row's expiresAt is at or before Instant.now()
     *
     * On success:
     *   - the owning User has its emailVerified flag set to true (via the
     *     User.markEmailVerified() method, the only authorized mutation path)
     *   - every outstanding token for that user is deleted (one-shot)
     */
    @Transactional
    public User verify(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new EmailVerificationException("Verification token is missing");
        }

        // Re-derive the hash the caller would have to know to reach this row; a mismatch is treated exactly like "unknown row".
        String hash = sha256Hex(rawToken);
        EmailVerificationToken token = tokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> new EmailVerificationException("Verification token is invalid"));

        // Reject expired tokens BEFORE mutating the user row so a stale click cannot promote a stale account.
        if (!Instant.now().isBefore(token.getExpiresAt())) {
            // Housekeep the expired row so it does not accumulate; the raw token remains useless because the caller cannot re-derive an unexpired one.
            tokenRepository.delete(token);
            throw new EmailVerificationException("Verification token has expired");
        }

        User user = token.getUser();
        user.markEmailVerified();

        // Wipe every outstanding token for this user so any previously-issued link (perhaps sitting in an inbox) cannot be reused.
        tokenRepository.deleteByUser(user);
        return user;
    }

    // Computes the SHA-256 hex digest of the input string, mirroring the format persisted in EmailVerificationToken.tokenHash.
    private String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hashed = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hashed);
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandated by the Java platform; a missing algorithm here would be a bug in the JVM.
            throw new IllegalStateException("SHA-256 algorithm not available", e);
        }
    }
}
