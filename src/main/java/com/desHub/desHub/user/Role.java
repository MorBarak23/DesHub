package com.desHub.desHub.user;

/*
 * Defines the application's authorization roles.
 *
 *   VISITOR — guest or recruiter; read-only access to artist portfolios.
 *   ARTIST  — designer with their own portfolio; can create / edit / delete
 *             their own projects.
 *   ADMIN   — system administrator with global access. The very first
 *             registered user is automatically granted this role (see
 *             AuthService); every subsequent registrant defaults to ARTIST.
 *
 * Spring Security receives these mapped to GrantedAuthority instances with
 * the conventional "ROLE_" prefix (e.g. ROLE_ARTIST), produced by
 * CustomUserDetailsService.
 */
public enum Role {
    VISITOR,
    ARTIST,
    ADMIN
}
