package com.desHub.desHub.config;

import com.desHub.desHub.auth.CustomAuthenticationFailureHandler;
import com.desHub.desHub.auth.CustomOidcUserService;
import com.desHub.desHub.auth.CustomUserDetailsService;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.access.AccessDeniedHandlerImpl;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfException;

/*
 * Central Spring Security configuration for the DesHub BFF.
 *
 * Design choices (driven by the lecturer's spec):
 *   - Stateful session-based auth via HttpOnly cookies (no JWT).
 *   - Password hashing with Argon2id (Bouncy Castle on the classpath).
 *   - CSRF protection ENABLED (required for HTML forms in a stateful BFF).
 *   - Custom /login page; /register and static assets are public.
 *   - Session fixation defence via session migration on login.
 *   - At most one concurrent session per user (defends against credential
 *     stuffing reuse and obvious account sharing).
 *   - Google OAuth2 sign-in via .oauth2Login(...) runs ALONGSIDE the
 *     existing form login, sharing the same session, CSRF, and
 *     access-denied handling.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class SecurityConfig {

    private final CustomUserDetailsService userDetailsService;
    private final CustomOidcUserService oidcUserService;
    private final String rememberMeKey;

    // Constructor-injects the UserDetailsService (form login + remember-me), the OIDC user service (Google), and the remember-me key.
    public SecurityConfig(CustomUserDetailsService userDetailsService,
                          CustomOidcUserService oidcUserService,
                          @Value("${deshub.security.remember-me-key}") String rememberMeKey) {
        this.userDetailsService = userDetailsService;
        this.oidcUserService = oidcUserService;
        this.rememberMeKey = rememberMeKey;
    }

    /*
     * Argon2PasswordEncoder using Spring Security's hardened defaults (Argon2id,
     * 16-byte salt, 32-byte hash, parallelism=1, memory=16384 KiB, iterations=2).
     * These parameters are the OWASP-aligned recommended baseline and require
     * Bouncy Castle (bcprov-jdk18on) on the classpath, which we have declared.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    /*
     * Builds the DaoAuthenticationProvider used by the security filter chain.
     * Wired locally (not exposed as a @Bean) on purpose: exposing it as a bean
     * would shadow Spring Boot's auto-configured AuthenticationManager and
     * trigger an InitializeUserDetailsManagerConfigurer warning at startup.
     * This is the canonical pattern in Spring Security 6/7.
     */
    private DaoAuthenticationProvider buildAuthenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        return provider;
    }

    /*
     * Builds the access-denied handler for the filter chain.
     *
     * A CSRF failure (a missing or stale _csrf token — typically a form page
     * that was rendered before the session/token rotated, or left open across
     * an app restart) is redirected to /login?csrf so the user transparently
     * gets a fresh session and token and can retry, instead of hitting a
     * dead-end Whitelabel 403 page. Every OTHER AccessDeniedException (for
     * example a non-admin hitting an /admin URL, or a failed @PreAuthorize
     * ownership check) still returns the standard 403 — the rejection itself is
     * never weakened, only the presentation of a token-expiry is made graceful.
     */
    private AccessDeniedHandler accessDeniedHandler() {
        AccessDeniedHandlerImpl defaultHandler = new AccessDeniedHandlerImpl();
        return (request, response, accessDeniedException) -> {
            if (accessDeniedException instanceof CsrfException) {
                response.sendRedirect(request.getContextPath() + "/login?csrf");
            } else {
                defaultHandler.handle(request, response, accessDeniedException);
            }
        };
    }

    /*
     * Defines the HTTP security filter chain that every request flows through.
     * This is where authorization rules, session policy, CSRF, login, and
     * logout behaviour are stitched together.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // Register the DAO provider so /login form submissions are verified against our database users.
                .authenticationProvider(buildAuthenticationProvider())

                // CSRF protection: enabled (Thymeleaf forms include the token automatically via thymeleaf-extras-springsecurity6).
                // Use a cookie-based CSRF token repository so SPA-style fetches can also read it from JS if we add them later.
                .csrf(csrf -> csrf
                        .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                )

                // Access-denied handling: a stale/missing CSRF token becomes a graceful redirect to
                // /login?csrf (fresh session + token) rather than a raw 403 Whitelabel page; genuine
                // authorization failures still return 403. See accessDeniedHandler().
                .exceptionHandling(exceptions -> exceptions
                        .accessDeniedHandler(accessDeniedHandler())
                )

                // Authorization rules: declare public endpoints explicitly; everything else requires authentication.
                // RBAC is split into TWO layers: URL-level rules below (defence in depth) and method-level
                // @PreAuthorize on the service layer (ownership and fine-grained authority checks).
                .authorizeHttpRequests(auth -> auth
                        // Public pages: homepage, auth pages, error page, terms, and the search endpoint.
                        .requestMatchers("/", "/login", "/register", "/error", "/terms", "/search").permitAll()
                        // Email verification landing page: hit anonymously by users who click the link in their inbox.
                        // The handler validates the token and either flips User.emailVerified or renders a soft error;
                        // authorization is not required — the token IS the credential.
                        .requestMatchers(HttpMethod.GET, "/verify-email").permitAll()
                        // OAuth2 authorization + callback endpoints. Spring Security's OAuth2LoginAuthenticationFilter
                        // owns these paths internally; they must be publicly reachable so anonymous users can start the
                        // Google sign-in flow. /oauth2/authorization/{registrationId} kicks off the redirect; the
                        // provider then bounces the user back to /login/oauth2/code/{registrationId}.
                        .requestMatchers("/oauth2/**", "/login/oauth2/**").permitAll()
                        // Public read-only views of portfolios and individual projects (GET only).
                        .requestMatchers(HttpMethod.GET, "/profile/**", "/project/*").permitAll()
                        // Public read-only access to served media bytes. The single-asterisk pattern matches /media/{uuid}
                        // but NOT any multi-segment path such as /media/foo/bar — preventing directory-listing style probes.
                        // Mutation paths (/project/{id}/media and /project/{id}/media/{mediaId}/delete) deliberately fall
                        // through to anyRequest().authenticated() below; the service layer's @PreAuthorize then enforces
                        // ownership of the project via UUID comparison.
                        .requestMatchers(HttpMethod.GET, "/media/*").permitAll()
                        // Public read-only access to user avatars, using the same single-asterisk pattern so /avatar/{uuid}
                        // is served but any multi-segment /avatar/foo/bar attempt is not. Avatars display on public
                        // profile pages so they must be publicly fetchable. The upload path (/settings/avatar) is a
                        // POST that falls through to anyRequest().authenticated() and the service-layer @PreAuthorize.
                        .requestMatchers(HttpMethod.GET, "/avatar/*").permitAll()
                        // Static resources are unconditionally public.
                        .requestMatchers("/css/**", "/js/**", "/images/**", "/webjars/**", "/favicon.ico").permitAll()
                        // Swagger UI + OpenAPI spec endpoints. Public so the UI can load itself, fetch the spec,
                        // and render the "Authorize" widget. These paths only SERVE documentation — they do not
                        // expose any business endpoint. The documented endpoints themselves remain protected by
                        // the rules below: ADMIN-only paths still require the ADMIN role, and every other
                        // mutation falls through to anyRequest().authenticated() plus the service-layer
                        // @PreAuthorize ownership checks. CSRF is NOT disabled for these paths — Swagger UI's
                        // own traffic is GET-only, and any "Try it out" POSTs must still present a valid CSRF token.
                        .requestMatchers("/swagger-ui/**", "/swagger-ui.html",
                                         "/v3/api-docs/**", "/v3/api-docs.yaml").permitAll()
                        // Admin panel: must hold the ADMIN role.
                        .requestMatchers("/admin/**").hasRole("ADMIN")
                        // Everything else (project mutations, settings, etc.) requires an authenticated session;
                        // ownership checks are then enforced by @PreAuthorize on ProjectService methods.
                        .anyRequest().authenticated()
                )

                // Form login: serve our custom /login page (built in Step 6) and POST credentials to the same path.
                // The custom failure handler routes DisabledException to /login?unverified (unverified accounts)
                // while every other failure keeps flowing to the generic /login?error so we do not leak whether a
                // failed login was a wrong password vs an unknown username.
                .formLogin(form -> form
                        .loginPage("/login")
                        .loginProcessingUrl("/login")
                        .usernameParameter("username")
                        .passwordParameter("password")
                        .defaultSuccessUrl("/", true)
                        .failureHandler(new CustomAuthenticationFailureHandler())
                        .permitAll()
                )

                // Google OAuth2 sign-in. The button in login.html / register.html links to
                // /oauth2/authorization/google, which Spring Security's OAuth2LoginAuthenticationFilter
                // intercepts; on successful callback the CustomOidcUserService provisions / links the
                // backing User row and returns an AppOAuth2UserPrincipal for the security context.
                // Sharing loginPage("/login") means an unauthenticated visitor to a protected page still
                // lands on the same styled login screen (which now offers both form + Google buttons),
                // and defaultSuccessUrl("/", true) keeps parity with formLogin so both routes finish at
                // the homepage. Failures during the OAuth2 handshake also fall back to /login?error via
                // the framework default.
                .oauth2Login(oauth2 -> oauth2
                        .loginPage("/login")
                        .defaultSuccessUrl("/", true)
                        .failureUrl("/login?error")
                        .userInfoEndpoint(userInfo -> userInfo
                                .oidcUserService(oidcUserService)
                        )
                )

                // Logout: invalidate the session, clear the JSESSIONID cookie, and bounce the user back to the login page.
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login?logout")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID")
                        .permitAll()
                )

                // Session management: create sessions on demand, migrate on login to defend against fixation, cap one session per user.
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        .sessionFixation(fixation -> fixation.migrateSession())
                        .maximumSessions(1)
                        .maxSessionsPreventsLogin(false)
                )

                // Remember-me: issue a persistent, signed cookie so users stay logged in across
                // browser restarts. Product decision: a portfolio site should not force re-login
                // after a short idle period, so we replaced the inactivity timeout with this.
                // TokenBasedRememberMeServices signs the cookie with rememberMeKey; the cookie is
                // valid for 30 days and is HttpOnly. On explicit logout Spring Security's built-in
                // remember-me logout handler cancels the cookie automatically. The cookie's Secure
                // flag follows the request scheme (set on HTTPS, omitted on plain-HTTP local dev)
                // so the feature stays testable locally yet hardened in production.
                //
                // Note: remember-me only re-authenticates via the "remember-me" checkbox on the form
                // login POST. OAuth2 users are not covered by this cookie today (Spring Security's
                // OAuth2 filter does not participate in remember-me by default); they simply rely on
                // the session cookie and re-authenticate via Google on session expiry.
                .rememberMe(remember -> remember
                        .key(rememberMeKey)
                        .rememberMeParameter("remember-me")
                        .tokenValiditySeconds(30 * 24 * 60 * 60)
                        .userDetailsService(userDetailsService)
                );

        return http.build();
    }
}
