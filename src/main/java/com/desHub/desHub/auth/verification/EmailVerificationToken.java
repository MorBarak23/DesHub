package com.desHub.desHub.auth.verification;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import com.desHub.desHub.user.User;

import java.time.Instant;
import java.util.UUID;

/*
 * Persisted record of a "verify your email" link issued at registration.
 *
 * Design notes (aligned with OWASP guidance on account-verification tokens):
 *
 *   - We NEVER store the raw token, only its SHA-256 hex hash. If the row
 *     leaks (via a database dump, a stray SELECT * in logs, etc.) an attacker
 *     still cannot reconstruct the original link — hashing here is the same
 *     defence-in-depth pattern we already apply to passwords, adapted for a
 *     time-bounded credential.
 *
 *   - Each token has an explicit expiresAt; the verify path enforces
 *     Instant.now().isBefore(expiresAt) BEFORE flipping User.emailVerified.
 *
 *   - The token is written once at row creation and never mutated afterward.
 *     There is deliberately no setter for token_hash, expires_at, or user;
 *     mass assignment cannot repoint a token to a different user or extend
 *     its validity even if a caller ever hand-crafts a payload.
 *
 *   - The row is DELETED on successful redemption (see
 *     EmailVerificationService.verify) so a leaked link cannot be reused
 *     even inside its TTL window. This is the "one-shot" property of
 *     verification tokens per RFC 6749-style guidance.
 *
 *   - The token_hash column is unique so a hash collision (or duplicate
 *     issuance) is a database-level error rather than a silent success.
 */
@Entity
@Table(
        name = "email_verification_tokens",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_evt_token_hash", columnNames = "token_hash")
        },
        indexes = {
                @Index(name = "idx_evt_user_id", columnList = "user_id"),
                @Index(name = "idx_evt_expires_at", columnList = "expires_at")
        }
)
public class EmailVerificationToken {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    // Owning user; join column is updatable=false so mass assignment cannot repoint an issued token.
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false, updatable = false)
    private User user;

    // SHA-256 hex hash of the raw token that was emailed. 64 chars for hex-encoded SHA-256.
    @Column(name = "token_hash", nullable = false, updatable = false, length = 64)
    private String tokenHash;

    // Absolute expiry moment; enforced by EmailVerificationService.verify() BEFORE marking the user verified.
    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;

    // Creation timestamp; useful for audit and for future "please wait N minutes before requesting another" rate limits.
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    // JPA-required protected no-args constructor; not intended for application code.
    protected EmailVerificationToken() {
    }

    // Creates a new token record bound to the supplied user with the given hashed value and absolute expiry.
    public EmailVerificationToken(User user, String tokenHash, Instant expiresAt) {
        this.user = user;
        this.tokenHash = tokenHash;
        this.expiresAt = expiresAt;
    }

    // Sets the created_at timestamp automatically just before the entity is first persisted.
    @PrePersist
    void onCreate() {
        this.createdAt = Instant.now();
    }

    // Returns the token record's UUID primary key.
    public UUID getId() {
        return id;
    }

    // Returns the user this token was issued for.
    public User getUser() {
        return user;
    }

    // Returns the SHA-256 hex hash of the emailed token (never the raw token itself).
    public String getTokenHash() {
        return tokenHash;
    }

    // Returns the absolute expiry moment; the token is invalid once Instant.now() is at or past this instant.
    public Instant getExpiresAt() {
        return expiresAt;
    }

    // Returns the creation timestamp, populated by the PrePersist callback.
    public Instant getCreatedAt() {
        return createdAt;
    }
}
