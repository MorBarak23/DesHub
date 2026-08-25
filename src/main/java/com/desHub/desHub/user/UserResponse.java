package com.desHub.desHub.user;

import java.time.Instant;
import java.util.UUID;

/*
 * Read-only projection of a User used in responses and view models.
 * It intentionally OMITS the passwordHash field so that no API path
 * or template can ever leak the credential material to the client.
 *
 * avatarStoredFilename is the UUID.ext value on the user's row; templates use
 * it in TWO ways: (a) as a nullness gate for whether to render the real
 * /avatar/{id} image versus the initial-letter placeholder circle, and
 * (b) as a cache-buster query-string value so browsers refetch the image
 * immediately after an upload replaces the file.
 *
 * emailVerified and authProvider are exposed so views can render provider-
 * aware UI (e.g. hide the change-password button for OAuth2 accounts, or
 * flag an unverified account in future admin views).
 */
public record UserResponse(
        UUID id,
        String username,
        String email,
        Role role,
        String bio,
        String avatarStoredFilename,
        Instant createdAt,
        boolean emailVerified,
        AuthProvider authProvider
) {

    // Builds a safe response view from a persisted User entity, copying every field EXCEPT the password hash.
    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole(),
                user.getBio(),
                user.getAvatarStoredFilename(),
                user.getCreatedAt(),
                user.isEmailVerified(),
                user.getAuthProvider()
        );
    }
}
