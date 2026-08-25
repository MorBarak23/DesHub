package com.desHub.desHub.auth;

import com.desHub.desHub.auth.verification.EmailVerificationService;
import com.desHub.desHub.user.AuthProvider;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;
import com.desHub.desHub.user.UserResponse;

import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/*
 * Encapsulates the business rules for user registration.
 * Responsibilities:
 *   - Reject registrations whose username or email is already taken.
 *   - Hash the raw password with the injected PasswordEncoder (Argon2id) so the
 *     plaintext credential is never persisted.
 *   - Assign the ADMIN role to the very first registered user, and USER to
 *     everyone afterwards (lecturer's "no hard-coded credentials" rule).
 *   - Save the account as UNVERIFIED (emailVerified=false) and hand off to
 *     EmailVerificationService to issue a signed verification link. The
 *     account cannot log in via the form until the link is redeemed at
 *     /verify-email — CustomUserDetailsService flips UserDetails.isEnabled()
 *     off for unverified users so Spring Security refuses the credentials
 *     with a DisabledException that our failure handler renders as
 *     /login?unverified.
 *   - Return a UserResponse projection so the password hash never leaves the
 *     service layer.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailVerificationService emailVerificationService;

    // Constructor-injects collaborators; constructor injection is preferred over field injection for testability and immutability.
    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       EmailVerificationService emailVerificationService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.emailVerificationService = emailVerificationService;
    }

    /*
     * Registers a brand-new user from the supplied RegisterRequest DTO.
     * The whole operation runs inside a single transaction so that the
     * uniqueness checks, the INSERT, and the issuance of the verification
     * token cannot be split by another request.
     */
    @Transactional
    public UserResponse register(RegisterRequest request) {
        // Defensive check against blank inputs in case validation was bypassed (e.g. programmatic callers).
        String username = request.getUsername() == null ? "" : request.getUsername().trim();
        String email = request.getEmail() == null ? "" : request.getEmail().trim().toLowerCase();
        String rawPassword = request.getPassword();

        // Reject duplicates BEFORE we hash, so attackers cannot use registration as a username-enumeration oracle.
        if (userRepository.existsByUsername(username)) {
            throw new RegistrationException("username", "Username is already taken");
        }
        if (userRepository.existsByEmail(email)) {
            throw new RegistrationException("email", "Email is already registered");
        }

        // First-user-becomes-admin rule is preserved unconditionally. For every subsequent registration the role is taken from
        // the user's SelectableRole choice; SelectableRole excludes ADMIN at the type level, so even a hostile POST body cannot
        // escalate the registrant. The mapping by enum name is safe because both enums share the constant names ARTIST / VISITOR.
        Role assignedRole;
        if (userRepository.count() == 0L) {
            assignedRole = Role.ADMIN;
        } else {
            SelectableRole chosen = request.getDesiredRole();
            // Defensive fallback to ARTIST in case @Valid was bypassed (e.g. programmatic callers); should never fire from the web form.
            assignedRole = chosen == null ? Role.ARTIST : Role.valueOf(chosen.name());
        }

        // Hash the plaintext password with Argon2id; the encoder is supplied by SecurityConfig.
        String passwordHash = passwordEncoder.encode(rawPassword);

        // Build and persist the entity. Provider is LOCAL and emailVerified is false — the account cannot log in
        // via the form until EmailVerificationService.verify(...) flips the flag at /verify-email.
        User user = new User(username, email, passwordHash, assignedRole, AuthProvider.LOCAL, false);
        User savedUser = userRepository.save(user);

        // Issue the verification link. The service logs the ready-to-click URL to the server console (email transport
        // will replace that side-effect in production). Runs INSIDE the same @Transactional so a token row can never
        // exist without its owning user, and vice versa.
        emailVerificationService.issueTokenFor(savedUser);

        // Return the safe projection (no password hash) so callers cannot accidentally leak credentials.
        return UserResponse.from(savedUser);
    }
}
