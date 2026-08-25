package com.desHub.desHub.auth;

/*
 * Thrown by AuthService when a registration request cannot be fulfilled
 * because the chosen username or email is already taken.
 *
 * The exception carries an optional 'field' name so the controller can
 * attach the error to the exact form input (e.g. the email field) instead
 * of showing a generic form-level banner. When 'field' is null, the
 * controller treats it as a form-global error.
 */
public class RegistrationException extends RuntimeException {

    private final String field;

    // Builds a form-global RegistrationException without a specific offending input field.
    public RegistrationException(String message) {
        super(message);
        this.field = null;
    }

    // Builds a field-scoped RegistrationException so the controller can attach the error to that input on the registration form.
    public RegistrationException(String field, String message) {
        super(message);
        this.field = field;
    }

    // Returns the name of the form field that caused the error, or null if the error is form-global.
    public String getField() {
        return field;
    }
}
