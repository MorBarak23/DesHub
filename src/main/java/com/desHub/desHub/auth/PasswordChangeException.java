package com.desHub.desHub.auth;

/*
 * Thrown by UserService.changePassword when the request fails a semantic
 * (post-validation) check — typically "current password does not match".
 *
 * Carries a 'field' name so SettingsController can rebind the error onto
 * the correct BindingResult property and the template renders it inline
 * under the offending input instead of as a global banner.
 */
public class PasswordChangeException extends RuntimeException {

    private final String field;

    // Attaches the error message to a specific form field so the template can render an inline validation error.
    public PasswordChangeException(String field, String message) {
        super(message);
        this.field = field;
    }

    // Returns the JavaBean property name the caller should attach this error to (currentPassword, newPassword, ...).
    public String getField() {
        return field;
    }
}
