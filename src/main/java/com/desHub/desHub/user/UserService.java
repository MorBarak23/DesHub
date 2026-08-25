package com.desHub.desHub.user;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.auth.PasswordChangeException;
import com.desHub.desHub.auth.PasswordChangeRequest;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/*
 * Read-oriented service exposing profile lookups and platform-wide user
 * search.
 *
 * Distinct from AuthService, which is concerned exclusively with the
 * registration write path. Splitting them lets the registration code stay
 * focused on its security-critical responsibilities while everyday
 * read traffic flows through this class.
 */
@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    // Constructor-injects the repository and the Argon2 password encoder used for verifying + hashing passwords.
    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    /*
     * Looks up the user with the supplied username and returns a safe
     * UserResponse projection, or Optional.empty() when no such user exists.
     * Used by the public artist profile page (/profile/{username}).
     */
    @Transactional(readOnly = true)
    public Optional<UserResponse> findByUsername(String username) {
        return userRepository.findByUsername(username).map(UserResponse::from);
    }

    /*
     * Performs a case-insensitive substring search across usernames and email
     * addresses, returning at most 20 matches in alphabetical order.
     *
     * Note on privacy: search results expose username + email + role and are
     * derived from a public endpoint. The lecturer's spec explicitly asks for
     * "search by username or email" so we honour it; future iterations may
     * gate the email side behind an admin role.
     */
    @Transactional(readOnly = true)
    public List<UserResponse> search(String query) {
        // Empty or whitespace-only queries return an empty list rather than a full dump of every account.
        if (query == null || query.isBlank()) {
            return List.of();
        }
        String trimmed = query.trim();
        return userRepository
                .findTop20ByUsernameContainingIgnoreCaseOrEmailContainingIgnoreCaseOrderByUsernameAsc(trimmed, trimmed)
                .stream()
                .map(UserResponse::from)
                .toList();
    }

    // Returns every user holding the ARTIST role; used by the homepage's "featured artists" section.
    @Transactional(readOnly = true)
    public List<UserResponse> listArtists() {
        return userRepository.findByRole(Role.ARTIST).stream()
                .map(UserResponse::from)
                .toList();
    }

    // Returns every user record (any role), in insertion order; used by the admin panel.
    @Transactional(readOnly = true)
    public List<UserResponse> listAll() {
        return userRepository.findAll().stream()
                .map(UserResponse::from)
                .toList();
    }

    /*
     * Updates the CURRENTLY-AUTHENTICATED user's biography.
     *
     * @PreAuthorize only requires authentication because the target user id is
     * read from the SecurityContextHolder inside the method — no caller can
     * name a different user, so no ownership comparison is needed. Same
     * design as ProjectService.create(): "owner == caller" is enforced by
     * construction rather than by SpEL, and the DTO carries no user id at
     * all.
     *
     * A null or blank bio is treated as "clear it" (persisted as null) so
     * the user can wipe the field from the UI without a special endpoint.
     */
    @PreAuthorize("isAuthenticated()")
    @Transactional
    public UserResponse updateBio(BioUpdateRequest request) {
        UUID userId = currentPrincipalId();

        // Load the user; a miss here means the authenticated principal's UUID has no matching users row —
        // same failure mode as ProjectService.create() (stale session, wrong datasource).
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AccessDeniedException("Authenticated user not found"));

        // Normalise blank / whitespace-only to null so the column does not store meaningless empty strings.
        String trimmed = request.getBio() == null ? null : request.getBio().trim();
        user.setBio(trimmed == null || trimmed.isEmpty() ? null : trimmed);
        return UserResponse.from(user);
    }

    /*
     * Changes the currently-authenticated user's password.
     *
     * Same principal-derivation pattern as updateBio: the target user is
     * always the caller, so the DTO carries no user id and cannot be used to
     * mutate anyone else's credential.
     *
     * Semantics enforced INSIDE this method (Bean Validation has already
     * verified length, character composition, and newPassword ==
     * confirmNewPassword via the class-level @PasswordsMatch):
     *   1. currentPassword MUST match the stored Argon2 hash — verified
     *      with PasswordEncoder.matches so the timing profile stays
     *      identical to a normal login attempt. On failure a
     *      PasswordChangeException("currentPassword", ...) is thrown so
     *      the template can render the error inline under the wrong field.
     *   2. newPassword MUST differ from currentPassword — a no-op change
     *      is treated as a soft-error rather than silently succeeding.
     *   3. On success the new hash is written via
     *      User.updatePasswordHash (the ONLY authorized mutation path for
     *      passwordHash).
     */
    @PreAuthorize("isAuthenticated()")
    @Transactional
    public void changePassword(PasswordChangeRequest request) {
        UUID userId = currentPrincipalId();

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AccessDeniedException("Authenticated user not found"));

        // Federated (OAuth2 / Google) accounts have no local password: passwordHash is null on the row.
        // Refuse cleanly BEFORE calling PasswordEncoder.matches, whose behaviour on a null hash is
        // implementation-defined. The error is surfaced under the currentPassword field so the change-
        // password template renders a clear message; the settings template also hides the whole form
        // for OAuth2 users so the endpoint should not normally be reached in the browser.
        if (user.getPasswordHash() == null || user.getPasswordHash().isBlank()) {
            throw new PasswordChangeException("currentPassword",
                    "This account signs in with " + user.getAuthProvider().name()
                            + " and has no local password to change");
        }

        // Verify the current password against the stored Argon2 hash. Deliberately generic error message so
        // an attacker who has stolen the session cookie cannot learn anything about the target's actual password.
        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPasswordHash())) {
            throw new PasswordChangeException("currentPassword", "Current password is incorrect");
        }

        // Refuse a no-op change so the user gets an explicit signal rather than a silent success on an unchanged password.
        if (passwordEncoder.matches(request.getNewPassword(), user.getPasswordHash())) {
            throw new PasswordChangeException("newPassword", "New password must be different from the current password");
        }

        user.updatePasswordHash(passwordEncoder.encode(request.getNewPassword()));
    }

    // Extracts the current authenticated principal's UUID from Spring Security's context.
    private UUID currentPrincipalId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof AppUserPrincipal principal)) {
            throw new AccessDeniedException("No authenticated AppUserPrincipal in the security context");
        }
        return principal.getId();
    }
}
