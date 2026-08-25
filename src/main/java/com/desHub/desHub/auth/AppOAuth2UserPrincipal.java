package com.desHub.desHub.auth;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;

import java.util.Collection;
import java.util.Map;
import java.util.UUID;

/*
 * Principal returned by the OAuth2 login pipeline.
 *
 * Why this exists:
 *   Spring Security's OAuth2LoginAuthenticationFilter installs an
 *   Authentication whose principal implements OAuth2User (or, in OpenID
 *   Connect mode, OidcUser). Our existing controllers and @PreAuthorize
 *   expressions expect an AppUserPrincipal so they can reach the
 *   application UUID via principal.id / getId(). By extending
 *   AppUserPrincipal AND implementing OidcUser, this class satisfies both
 *   consumers with a single object — the same principal drives the
 *   ownership checks in ProjectService.update / delete AND powers the
 *   OidcUserService pipeline that Spring Security uses internally.
 *
 * Password hash:
 *   OAuth2 accounts do not carry a local password. Spring Security's User
 *   constructor forbids a null credential, so we pass a fixed placeholder
 *   string that is never checked (form login is refused for OAuth2 users
 *   by CustomUserDetailsService, which throws UsernameNotFoundException
 *   when the DB row's passwordHash is null).
 */
public class AppOAuth2UserPrincipal extends AppUserPrincipal implements OidcUser {

    // Sentinel placeholder passed to the superclass constructor because Spring Security's User rejects a null credential.
    private static final String OAUTH2_NO_PASSWORD_PLACEHOLDER = "N/A";

    // OpenID Connect claims / id-token from Google, kept so the standard OidcUser API works transparently.
    private final Map<String, Object> attributes;
    private final OidcIdToken idToken;
    private final OidcUserInfo userInfo;

    /*
     * Builds the principal from the DB row's identity fields, the OIDC id-token,
     * and the raw claims map. Roles are supplied by CustomOAuth2UserService
     * exactly as they would be for a form-login user.
     */
    public AppOAuth2UserPrincipal(UUID id,
                                  String username,
                                  Collection<? extends GrantedAuthority> authorities,
                                  Map<String, Object> attributes,
                                  OidcIdToken idToken,
                                  OidcUserInfo userInfo) {
        super(id, username, OAUTH2_NO_PASSWORD_PLACEHOLDER,
                true,   // enabled — OAuth2 users are always email-verified at provisioning time
                true, true, true,
                authorities);
        this.attributes = attributes;
        this.idToken = idToken;
        this.userInfo = userInfo;
    }

    // Returns the OpenID Connect claims map exactly as OidcUser callers expect.
    @Override
    public Map<String, Object> getClaims() {
        return attributes;
    }

    // Returns the /userinfo endpoint payload Spring Security fetched (or null when the provider omits it).
    @Override
    public OidcUserInfo getUserInfo() {
        return userInfo;
    }

    // Returns the OpenID Connect id-token Spring Security received from the provider.
    @Override
    public OidcIdToken getIdToken() {
        return idToken;
    }

    // Returns the raw attribute map that OAuth2User exposes — same content as getClaims for OIDC providers.
    @Override
    public Map<String, Object> getAttributes() {
        return attributes;
    }

    // Returns the display name Spring Security uses for logging; the app UUID is a stable, identity-safe choice.
    @Override
    public String getName() {
        return getId().toString();
    }
}
