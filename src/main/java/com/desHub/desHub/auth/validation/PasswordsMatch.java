package com.desHub.desHub.auth.validation;

import jakarta.validation.Constraint;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/*
 * Class-level Bean Validation annotation that asserts two designated
 * password fields on a DTO carry the same value.
 *
 * Designed to be reusable across DTOs (RegisterRequest, ChangePasswordRequest,
 * ...): the two field names are configurable via 'first' and 'second' so the
 * same annotation works on any class.
 *
 * The actual comparison lives in PasswordsMatchValidator. The validator
 * attaches the violation to the 'second' field so the form template can
 * render the error inline beneath the "Confirm password" input.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Constraint(validatedBy = PasswordsMatchValidator.class)
public @interface PasswordsMatch {

    // Human-readable error message; defaults can be overridden when the annotation is used on a class.
    String message() default "Passwords do not match";

    // Standard Bean Validation 'groups' attribute; required by the spec even when unused.
    Class<?>[] groups() default {};

    // Standard Bean Validation 'payload' attribute; required by the spec even when unused.
    Class<? extends Payload>[] payload() default {};

    // Name of the JavaBean property holding the original password.
    String first() default "password";

    // Name of the JavaBean property holding the confirmation password; the error is attached to this field so the form can render it inline.
    String second() default "confirmPassword";
}
