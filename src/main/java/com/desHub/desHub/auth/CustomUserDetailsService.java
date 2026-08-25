package com.desHub.desHub.auth;

import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

/*
 * Adapter that lets Spring Security authenticate users that live in our
 * application's database. Spring Security calls loadUserByUsername(...) during
 * every form login attempt; we look the user up in UserRepository and return a
 * Spring-Security-friendly UserDetails carrying the username, the stored Argon2
 * hash, and the user's role mapped to a GrantedAuthority.
 *
 * IMPORTANT: we never compare passwords here. The AuthenticationManager will
 * delegate that to the PasswordEncoder bean (Argon2PasswordEncoder).
 */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    // Constructor-injects the repository so we can look up users by their unique username.
    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /*
     * Loads a user record by username for Spring Security.
     * Wrapped in a read-only transaction so JPA does not flush during the
     * read and any lazy fields (none today, but future-proof) load cleanly.
     * Throws UsernameNotFoundException when the user is missing; Spring
     * Security converts that into a generic "Bad credentials" message so we
     * do NOT leak whether the username exists.
     */
    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        // Pull the entity from the database; an Optional makes the absent case explicit.
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));

        // Translate our application Role enum into Spring Security's GrantedAuthority format with the conventional ROLE_ prefix.
        SimpleGrantedAuthority authority = new SimpleGrantedAuthority("ROLE_" + user.getRole().name());

        // Guard against form login for federated accounts: OAuth2 users have a null passwordHash, so if a caller
        // somehow reaches DaoAuthenticationProvider with a Google-provisioned username Spring's password check
        // would fail in an implementation-defined way. Spring Security's User (superclass) also refuses null
        // credentials in its constructor. Throwing UsernameNotFoundException here yields the same generic
        // "Bad credentials" response that a truly missing user does, so we do not leak which usernames are
        // federated versus local.
        if (user.getPasswordHash() == null || user.getPasswordHash().isBlank()) {
            throw new UsernameNotFoundException("User not found");
        }

        // enabled reflects User.emailVerified: a LOCAL user who has not yet clicked the verification link is
        // rejected by Spring Security's DefaultAuthenticationChecks with a DisabledException, which our
        // CustomAuthenticationFailureHandler maps to /login?unverified. Everything else stays true so the
        // account is not spuriously "expired" or "locked" for reasons we do not model.
        return new AppUserPrincipal(
                user.getId(),
                user.getUsername(),
                user.getPasswordHash(),
                user.isEmailVerified(),     // enabled — the verification gate lives here
                true,                       // accountNonExpired
                true,                       // credentialsNonExpired
                true,                       // accountNonLocked
                List.of(authority)
        );
    }
}
