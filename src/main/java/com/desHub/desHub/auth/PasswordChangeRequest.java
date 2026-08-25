package com.desHub.desHub.auth;

import com.desHub.desHub.auth.validation.PasswordsMatch;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/*
 * Form DTO carrying the three inputs of the "change password" form on the
 * Settings page. The DTO deliberately carries no user id — the target user
 * is always the currently-authenticated principal, derived from the
 * SecurityContextHolder inside UserService.changePassword (same pattern as
 * updateBio, uploadForCurrentUser, and ProjectService.create).
 *
 * Validation model — mirrors RegisterRequest so a single strength policy
 * governs both registration and change:
 *   - currentPassword MUST be present (verified against the stored Argon2 hash server-side).
 *   - newPassword MUST be 8-128 chars AND include one lowercase, one uppercase, and one digit.
 *   - confirmNewPassword MUST match newPassword (class-level @PasswordsMatch).
 * Each rule has its own message so the template can render focused inline errors.
 */
@PasswordsMatch(first = "newPassword", second = "confirmNewPassword", message = "New passwords do not match")
public class PasswordChangeRequest {

    // The user's existing password; verified against the stored hash with PasswordEncoder.matches before any change.
    @NotBlank(message = "Current password is required")
    private String currentPassword;

    // Same strength policy as RegisterRequest so registration and change agree on what "strong" means.
    @NotBlank(message = "New password is required")
    @Size(min = 8, max = 128, message = "New password must be between 8 and 128 characters")
    @Pattern(
            regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d).*$",
            message = "New password must include at least one uppercase letter, one lowercase letter, and one number"
    )
    private String newPassword;

    // Retyped new password; equality with newPassword is enforced by the class-level @PasswordsMatch annotation.
    @NotBlank(message = "Please confirm your new password")
    private String confirmNewPassword;

    // Default constructor required by Spring MVC to bind form fields into this object.
    public PasswordChangeRequest() {
    }

    // Returns the submitted current password; read by UserService only, never persisted.
    public String getCurrentPassword() {
        return currentPassword;
    }

    // Sets the submitted current password; called by Spring during form binding.
    public void setCurrentPassword(String currentPassword) {
        this.currentPassword = currentPassword;
    }

    // Returns the submitted new password; UserService hashes it with Argon2 before storage.
    public String getNewPassword() {
        return newPassword;
    }

    // Sets the submitted new password; called by Spring during form binding.
    public void setNewPassword(String newPassword) {
        this.newPassword = newPassword;
    }

    // Returns the submitted confirmation of the new password; read by PasswordsMatchValidator only.
    public String getConfirmNewPassword() {
        return confirmNewPassword;
    }

    // Sets the submitted confirmation of the new password; called by Spring during form binding.
    public void setConfirmNewPassword(String confirmNewPassword) {
        this.confirmNewPassword = confirmNewPassword;
    }
}
