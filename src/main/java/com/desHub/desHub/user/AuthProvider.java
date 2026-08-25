package com.desHub.desHub.user;

/*
 * Identifies HOW the user's account was created and, by extension, what
 * credential store proves their identity at login time.
 *
 *   LOCAL  - Native registration through /register. The user has an Argon2
 *            password hash on their row; email verification is required
 *            before login is allowed.
 *   GOOGLE - Federated login via Google OAuth2 / OpenID Connect. The user has
 *            NO local password hash (the column is null on the row); Google
 *            is the identity source and Google's verified-email flag is what
 *            marks them email-verified on our side.
 *
 * The provider is written once at row creation and never mutated afterward.
 * It exists so the change-password endpoint can refuse cleanly for federated
 * accounts, and so future auditing knows which credential store is authoritative.
 */
public enum AuthProvider {
    LOCAL,
    GOOGLE
}
