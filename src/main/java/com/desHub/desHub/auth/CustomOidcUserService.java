package com.desHub.desHub.auth;

import com.desHub.desHub.user.AuthProvider;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;

/*
 * OpenID Connect user-loading pipeline for Google sign-in.
 *
 * Spring Security calls this class after it has exchanged the authorization
 * code for an id_token and an access token. Our job is to:
 *
 *   1. Load the standard OidcUser via the framework's DefaultOidcUserService
 *      so Google's claims arrive shaped as an OidcUser (id token, userinfo).
 *   2. Reject any login whose email address is not marked as verified by
 *      Google itself — a defence-in-depth check on top of Google's own
 *      account policies.
 *   3. Look up the user in our database by email; if found, use them
 *      (transparently linking a pre-existing local account to the Google
 *      login for the same address).
 *   4. Otherwise provision a new row with AuthProvider.GOOGLE, no local
 *      passwordHash, emailVerified=true, and Role.ARTIST (or Role.ADMIN
 *      if the users table is still empty — first-registrant-becomes-admin
 *      is preserved for federated first users too).
 *   5. Return an AppOAuth2UserPrincipal carrying our application UUID so
 *      the rest of the authorization stack (@PreAuthorize principal.id,
 *      controllers that inject @AuthenticationPrincipal AppUserPrincipal)
 *      keeps working identically for both LOCAL and GOOGLE users.
 *
 * SECURITY NOTE — username collision:
 *   The Google email's local-part is our base username candidate. If it
 *   collides with an existing username OR does not satisfy our username
 *   pattern (letters/digits/. _ -, 3..50 chars), we append short random
 *   suffixes until we find a free value. We do NOT expose this collision
 *   to the user; the account is simply given a unique name they can
 *   change later (future feature).
 */
@Service
public class CustomOidcUserService extends OidcUserService {

    private final UserRepository userRepository;
    private final SecureRandom secureRandom = new SecureRandom();

    // Constructor-injects the user repository so we can look up / provision the account backing this OIDC session.
    public CustomOidcUserService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /*
     * Loads the OidcUser for the incoming Google login request, provisioning
     * (or linking) the backing User row as needed and returning an
     * AppOAuth2UserPrincipal for the security context.
     *
     * @Transactional so the "look up by email + insert if missing" pair
     * runs atomically per request; two simultaneous first-time logins by
     * the same email cannot each create a row (the users.email unique
     * constraint would reject the loser at commit time either way).
     */
    @Override
    @Transactional
    public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        // Delegate to the framework to fetch + parse Google's id_token and userinfo response.
        OidcUser delegate = super.loadUser(userRequest);

        // Google MUST have marked the email address as verified; otherwise reject the login. If email_verified is
        // missing (older Google flows) we treat it as false and refuse — the walkthrough is explicit that we may not
        // trust an unverified federated email.
        Boolean emailVerified = delegate.getEmail() == null ? null : delegate.getEmailVerified();
        if (delegate.getEmail() == null || emailVerified == null || !emailVerified) {
            throw new OAuth2AuthenticationException(new OAuth2Error("email_not_verified"),
                    "Google account email is missing or not verified");
        }

        String email = delegate.getEmail().trim().toLowerCase();

        // Look up an existing row by email. If present, transparently link the Google login to that account —
        // the same person owns the mailbox either way, and we do not want the "you already have an account"
        // banner to force the user to sign in with a password they may not remember.
        User user = userRepository.findByEmail(email).orElseGet(() -> provisionNewGoogleUser(email, delegate));

        // If the row existed but was a LOCAL account that had not yet verified their email, treat the Google
        // login as proof of ownership and mark them verified. This lets a user who registered locally but
        // never clicked the link recover by using Google — Google's verification is a stricter signal than ours.
        if (!user.isEmailVerified()) {
            user.markEmailVerified();
        }

        // Build the Spring-Security-friendly principal carrying our UUID plus the OIDC claims.
        SimpleGrantedAuthority authority = new SimpleGrantedAuthority("ROLE_" + user.getRole().name());
        return new AppOAuth2UserPrincipal(
                user.getId(),
                user.getUsername(),
                java.util.List.of(authority),
                delegate.getAttributes(),
                delegate.getIdToken(),
                delegate.getUserInfo()
        );
    }

    /*
     * Creates a brand-new GOOGLE-provider user row for a first-time Google
     * login. Applies the first-registrant-becomes-ADMIN rule so an initial
     * bootstrap admin can be established via OAuth2 too. Derives a unique
     * username from the email local-part.
     */
    private User provisionNewGoogleUser(String email, OidcUser delegate) {
        Role role = userRepository.count() == 0L ? Role.ADMIN : Role.ARTIST;
        String username = deriveUniqueUsername(email);
        // passwordHash is deliberately null: this account has no local credential. UserService.changePassword
        // refuses cleanly for null-hash rows so the account cannot be tricked into setting one via that path.
        User created = new User(username, email, null, role, AuthProvider.GOOGLE, true);
        return userRepository.save(created);
    }

    /*
     * Turns a Google email address into a username that satisfies our username
     * rules (3..50 chars, letters/digits/. _ -) and does not collide with any
     * existing row. Base = local-part of the email, sanitised to the allowed
     * character set. If the base is taken (or too short after sanitisation),
     * we append a 4-hex-char random suffix and retry up to a small ceiling
     * so we never spin forever on pathological inputs.
     */
    private String deriveUniqueUsername(String email) {
        int at = email.indexOf('@');
        String rawLocal = at > 0 ? email.substring(0, at) : email;
        // Keep only the characters our username @Pattern allows; anything else becomes '_' so we do not lose position.
        String sanitised = rawLocal.replaceAll("[^a-zA-Z0-9._-]", "_");
        // Ensure a workable minimum length (3 chars) before we start collision checks.
        if (sanitised.length() < 3) {
            sanitised = sanitised + "usr";
        }
        // Cap at 45 chars to leave room for a suffix without breaking the 50-char maximum.
        if (sanitised.length() > 45) {
            sanitised = sanitised.substring(0, 45);
        }

        // First try the sanitised base as-is; if free, keep it — most users get their expected handle this way.
        if (!userRepository.existsByUsername(sanitised)) {
            return sanitised;
        }

        // Otherwise append 4 random hex chars and retry a handful of times. The collision probability at this scale
        // is negligible; the guard limit exists so a bug never turns into an infinite loop.
        for (int attempt = 0; attempt < 8; attempt++) {
            String suffix = String.format("%04x", secureRandom.nextInt(0x10000));
            String candidate = sanitised + "-" + suffix;
            if (!userRepository.existsByUsername(candidate)) {
                return candidate;
            }
        }
        // Fallback: full UUID-derived tail. Practically guaranteed unique; still respects the 50-char max.
        String uuidTail = java.util.UUID.randomUUID().toString().replace("-", "").substring(0, 8);
        return sanitised.substring(0, Math.min(sanitised.length(), 40)) + "-" + uuidTail;
    }
}
