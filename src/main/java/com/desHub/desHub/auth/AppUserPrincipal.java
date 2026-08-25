package com.desHub.desHub.auth;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

import java.util.Collection;
import java.util.UUID;

/*
 * Application-specific UserDetails implementation.
 *
 * Extends Spring Security's built-in User class (which already covers
 * username / hashed credential / authorities / status flags) and adds the
 * application's UUID primary key as a first-class principal property.
 *
 * Why this exists:
 *   Ownership checks compare the authenticated principal against the owning
 *   user of a domain object (e.g. a Project). Comparing by username is
 *   brittle — if a future feature ever lets users rename themselves, every
 *   ownership check in the codebase would silently start letting the wrong
 *   account in. Comparing by UUID makes ownership identity-stable for the
 *   lifetime of the row, which matches the security guarantee we actually
 *   want.
 *
 * Usage:
 *   - CustomUserDetailsService constructs this type at login time.
 *   - Controllers inject it via @AuthenticationPrincipal AppUserPrincipal.
 *   - @PreAuthorize expressions reach the UUID via principal.id (SpEL).
 */
public class AppUserPrincipal extends User {

    private final UUID id;

    /*
     * Builds the principal with the stored UUID plus the credentials and
     * authorities Spring Security needs. The status flags (enabled,
     * accountNonExpired, credentialsNonExpired, accountNonLocked) are kept
     * explicit so the call site documents what it is asserting.
     */
    public AppUserPrincipal(UUID id,
                            String username,
                            String passwordHash,
                            boolean enabled,
                            boolean accountNonExpired,
                            boolean credentialsNonExpired,
                            boolean accountNonLocked,
                            Collection<? extends GrantedAuthority> authorities) {
        super(username, passwordHash, enabled, accountNonExpired,
                credentialsNonExpired, accountNonLocked, authorities);
        this.id = id;
    }

    // Returns the authenticated user's UUID, used by @PreAuthorize ownership expressions and by controllers.
    public UUID getId() {
        return id;
    }
}
