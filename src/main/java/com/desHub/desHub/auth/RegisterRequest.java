package com.desHub.desHub.auth;

import com.desHub.desHub.auth.validation.PasswordsMatch;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/*
 * Form DTO that carries registration input from the controller to the service.
 * Using a dedicated DTO (instead of the User entity) prevents mass-assignment
 * attacks where a malicious form could try to set fields like 'role' or 'id'.
 *
 * The class-level @PasswordsMatch annotation declares the cross-field rule
 * that 'password' and 'confirmPassword' must hold identical values. The
 * violation is attached to the 'confirmPassword' field so Thymeleaf renders
 * the error inline beneath the Confirm-password input.
 */
@PasswordsMatch(first = "password", second = "confirmPassword")
public class RegisterRequest {

    // Allowed username characters: letters, digits, underscore, dot, dash. No spaces, no special chars.
    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50, message = "Username must be between 3 and 50 characters")
    @Pattern(
            regexp = "^[a-zA-Z0-9._-]+$",
            message = "Username may only contain letters, digits, dot, underscore and dash"
    )
    private String username;

    // Email must satisfy BOTH the Bean Validation @Email check AND the stricter
    // regexp, which additionally requires a dotted domain with a real top-level
    // domain (so "user@localhost" and "a@b" are rejected). The 254-character cap
    // is the RFC 5321 maximum length of an email address.
    @NotBlank(message = "Email is required")
    @Email(
            regexp = "^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$",
            message = "Enter a valid email address, e.g. name@example.com"
    )
    @Size(max = 254, message = "Email must be at most 254 characters")
    private String email;

    // Password strength policy is enforced by three complementary constraints:
    //   @NotBlank - the field must be present,
    //   @Size     - length must be between 8 and 128 characters,
    //   @Pattern  - composition must include at least one lowercase letter, one
    //               uppercase letter, and one digit (verified with regex
    //               look-aheads, so character ordering does not matter).
    // Length is checked ONLY by @Size and composition ONLY by @Pattern, so each
    // rule yields a single, focused, user-friendly message instead of one vague
    // combined one.
    @NotBlank(message = "Password is required")
    @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
    @Pattern(
            regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).*$",
            message = "Password must include at least one uppercase letter, one lowercase letter, and one number"
    )
    private String password;

    // Confirmation password the user re-types; equality with 'password' is enforced by the class-level @PasswordsMatch annotation.
    @NotBlank(message = "Please confirm your password")
    private String confirmPassword;

    /*
     * Role the registrant chooses for their new account.
     *
     * The field is typed SelectableRole (not the application-wide Role)
     * specifically so Spring's data binder will reject any value other than
     * ARTIST or VISITOR — including 'ADMIN' — before the request ever
     * reaches AuthService. This is type-level privilege-escalation prevention:
     * a hand-crafted POST body cannot escalate the registrant to an admin.
     *
     * AuthService still applies the "first registrant becomes ADMIN" override
     * unconditionally; the desiredRole is only honoured for subsequent
     * registrations.
     */
    @NotNull(message = "Please choose your account type")
    private SelectableRole desiredRole;

    // Default constructor required by Spring MVC to bind form fields into this object.
    public RegisterRequest() {
    }

    // Returns the submitted username.
    public String getUsername() {
        return username;
    }

    // Sets the submitted username; called by Spring during form binding.
    public void setUsername(String username) {
        this.username = username;
    }

    // Returns the submitted email address.
    public String getEmail() {
        return email;
    }

    // Sets the submitted email; called by Spring during form binding.
    public void setEmail(String email) {
        this.email = email;
    }

    // Returns the submitted plain-text password, which the service will hash with Argon2 before storage.
    public String getPassword() {
        return password;
    }

    // Sets the submitted password; called by Spring during form binding.
    public void setPassword(String password) {
        this.password = password;
    }

    // Returns the submitted confirmation password; read by the PasswordsMatchValidator only, never persisted.
    public String getConfirmPassword() {
        return confirmPassword;
    }

    // Sets the submitted confirmation password; called by Spring during form binding.
    public void setConfirmPassword(String confirmPassword) {
        this.confirmPassword = confirmPassword;
    }

    // Returns the role the registrant chose; null until the form is bound or the controller seeds a default.
    public SelectableRole getDesiredRole() {
        return desiredRole;
    }

    // Sets the chosen role; called by Spring during form binding and by the controller when seeding a default selection.
    public void setDesiredRole(SelectableRole desiredRole) {
        this.desiredRole = desiredRole;
    }
}
