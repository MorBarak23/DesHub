package com.desHub.desHub.auth.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import org.springframework.beans.BeanWrapper;
import org.springframework.beans.BeanWrapperImpl;

/*
 * Bean Validation ConstraintValidator that implements the @PasswordsMatch rule.
 *
 * It reads the two configured properties from the validated bean via Spring's
 * BeanWrapper (so the validator stays generic and reusable across DTOs) and
 * compares their values for equality.
 *
 * Important: if either side is null, the validator returns true. This avoids
 * raising a redundant "passwords do not match" message on top of the
 * @NotBlank/@Size error that will already cover the blank case.
 *
 * When the values differ, the validator suppresses the default class-level
 * violation and re-attaches the violation to the 'second' property name so
 * Thymeleaf can render the error inline under the Confirm-password input
 * using the same #fields.hasErrors('confirmPassword') pattern as every other
 * field on the form.
 */
public class PasswordsMatchValidator implements ConstraintValidator<PasswordsMatch, Object> {

    private String firstField;
    private String secondField;
    private String message;

    // Captures the annotation parameters once at startup so isValid() can read them on every call without re-parsing.
    @Override
    public void initialize(PasswordsMatch annotation) {
        this.firstField = annotation.first();
        this.secondField = annotation.second();
        this.message = annotation.message();
    }

    /*
     * Compares the two configured property values on the supplied bean and
     * returns true when they match (or when either side is null, deferring
     * to the field-level @NotBlank/@Size constraints).
     */
    @Override
    public boolean isValid(Object value, ConstraintValidatorContext context) {
        // Defensive null check; Bean Validation generally calls isValid only for non-null beans, but this future-proofs the validator.
        if (value == null) {
            return true;
        }

        // Use Spring's BeanWrapper to read properties by name, keeping the validator generic across DTO types.
        BeanWrapper wrapper = new BeanWrapperImpl(value);
        Object firstValue = wrapper.getPropertyValue(firstField);
        Object secondValue = wrapper.getPropertyValue(secondField);

        // Skip when either side is missing; @NotBlank on the individual fields will produce the blank-input error instead.
        if (firstValue == null || secondValue == null) {
            return true;
        }

        // Happy path: values are equal, the rule passes.
        if (firstValue.equals(secondValue)) {
            return true;
        }

        // Re-target the violation to the confirmation field so the template can render it inline under that input.
        context.disableDefaultConstraintViolation();
        context.buildConstraintViolationWithTemplate(message)
                .addPropertyNode(secondField)
                .addConstraintViolation();
        return false;
    }
}
