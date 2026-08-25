package com.desHub.desHub.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;

import java.io.IOException;

/*
 * Login-failure translator for the form-login filter.
 *
 * Spring Security's DaoAuthenticationProvider throws different subclasses of
 * AuthenticationException depending on WHY authentication failed, and by
 * default all of them are collapsed into a single redirect to /login?error.
 * That is the correct behaviour for wrong-password / unknown-user because
 * distinguishing those two leaks user existence — but it is the WRONG
 * behaviour for a valid credential attached to an unverified account,
 * because the user needs specific guidance ("please click the verification
 * link we logged / emailed you").
 *
 * This handler routes DisabledException (which fires when
 * UserDetails.isEnabled() returns false, i.e. when User.emailVerified is
 * still false) to /login?unverified so the login template can render a
 * clear, actionable banner. Every OTHER AuthenticationException keeps
 * flowing to /login?error unchanged, preserving the "bad credentials" opacity.
 */
public class CustomAuthenticationFailureHandler extends SimpleUrlAuthenticationFailureHandler {

    // Delegate used when the exception is NOT a DisabledException (preserves the historical /login?error behaviour).
    private final SimpleUrlAuthenticationFailureHandler badCredentialsHandler =
            new SimpleUrlAuthenticationFailureHandler("/login?error");

    // Handles the form-login failure by routing DisabledException to /login?unverified and everything else to /login?error.
    @Override
    public void onAuthenticationFailure(HttpServletRequest request,
                                        HttpServletResponse response,
                                        AuthenticationException exception) throws IOException, jakarta.servlet.ServletException {
        if (exception instanceof DisabledException) {
            // The credential is correct but the account is not yet verified — send the user to a specific banner
            // that instructs them to click the verification link before retrying.
            getRedirectStrategy().sendRedirect(request, response, "/login?unverified");
            return;
        }
        // Every other failure (bad password, unknown user, locked, expired) surfaces as the generic /login?error
        // so we do not leak which of those it actually was.
        badCredentialsHandler.onAuthenticationFailure(request, response, exception);
    }
}
