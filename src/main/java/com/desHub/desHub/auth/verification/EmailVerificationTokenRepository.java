package com.desHub.desHub.auth.verification;

import com.desHub.desHub.user.User;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

// Spring Data JPA repository exposing lookup + housekeeping operations for email verification tokens.
@Repository
public interface EmailVerificationTokenRepository extends JpaRepository<EmailVerificationToken, UUID> {

    // Looks up a token record by its SHA-256 hex hash; used at /verify-email to validate an incoming raw token.
    Optional<EmailVerificationToken> findByTokenHash(String tokenHash);

    /*
     * Deletes every outstanding verification token for the supplied user.
     *
     * Called from two places:
     *   1. EmailVerificationService.issueTokenFor(...) BEFORE issuing a fresh
     *      token, so a user with a previous unredeemed link can request a new
     *      one without accumulating stale rows.
     *   2. EmailVerificationService.verify(...) AFTER flipping the user's
     *      emailVerified flag, so a successful redemption also invalidates
     *      any other pending links (defence against link reuse via a
     *      previously-sent copy).
     *
     * @Modifying + custom @Query so Spring Data emits a single bulk DELETE
     * rather than a load-then-delete-per-row cycle.
     */
    @Modifying
    @Query("delete from EmailVerificationToken t where t.user = :user")
    void deleteByUser(User user);
}
