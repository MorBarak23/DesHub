package com.desHub.desHub.auth;

import com.desHub.desHub.user.UserResponse;

import jakarta.validation.Valid;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

/*
 * Thymeleaf-facing controller for the public authentication pages.
 *
 * Responsibilities:
 *   - Render the home, login, and registration views.
 *   - Bind and validate the registration form via the RegisterRequest DTO
 *     (Jakarta Bean Validation runs because of @Valid).
 *   - Translate RegistrationException into per-field form errors so the
 *     user sees a clear message next to the offending input.
 *
 * Note: the POST handler for /login is NOT defined here; Spring Security's
 * UsernamePasswordAuthenticationFilter intercepts that request based on the
 * configuration in SecurityConfig.
 */
@Controller
public class AuthController {

    private final AuthService authService;

    // Constructor-injects the AuthService that performs the actual registration business logic.
    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    /*
     * Mass-assignment defence (registration path).
     *
     * The "registerRequest" model attribute is bound by POST /register;
     * this @InitBinder pins the allowed form fields to the five the user
     * is permitted to control. The five are the entire surface of
     * RegisterRequest today — the allowlist therefore changes nothing
     * about successful submissions, but it provides a TYPE-INDEPENDENT
     * guarantee that no future field added to RegisterRequest (for
     * convenience or by mistake) is bindable from the form.
     *
     * "desiredRole" is included so the user can pick ARTIST vs VISITOR
     * via the radio group; the underlying SelectableRole enum already
     * excludes ADMIN, so even an attacker who hand-crafts
     * desiredRole=ADMIN in the request body fails at the binder's enum
     * conversion step BEFORE AuthService runs.
     */
    @InitBinder("registerRequest")
    void initRegisterBinder(WebDataBinder binder) {
        binder.setAllowedFields("username", "email", "password", "confirmPassword", "desiredRole");
    }

    // Renders the login form; the actual POST /login is handled by Spring Security's filter chain, not by this controller.
    @GetMapping("/login")
    public String loginPage() {
        return "login";
    }

    /*
     * Renders the registration form. We seed an empty RegisterRequest into the
     * model so Thymeleaf's th:object / th:field binding has something to bind
     * to. The containsAttribute guard preserves any RegisterRequest that was
     * forwarded from a failed POST (which already contains the user's input).
     */
    @GetMapping("/register")
    public String registerPage(Model model) {
        if (!model.containsAttribute("registerRequest")) {
            // Seed the form with ARTIST pre-selected; visitors who just want to browse can flip the radio.
            RegisterRequest seed = new RegisterRequest();
            seed.setDesiredRole(SelectableRole.ARTIST);
            model.addAttribute("registerRequest", seed);
        }
        return "register";
    }

    /*
     * Handles registration form submissions.
     *
     * Flow:
     *   1. @Valid triggers Bean Validation on the DTO (@NotBlank/@Email/@Size/@Pattern).
     *   2. If validation fails, we re-render the register view with field errors
     *      and the user's input still in place.
     *   3. Otherwise we call AuthService.register(...). On success we redirect
     *      to /login?registered (Post-Redirect-Get pattern) so the form cannot
     *      be re-submitted by a browser refresh.
     *   4. On RegistrationException (duplicate username/email) we attach the
     *      error to the specific field that caused it and re-render the form.
     */
    @PostMapping("/register")
    public String register(@Valid @ModelAttribute("registerRequest") RegisterRequest request,
                           BindingResult bindingResult) {

        // Stop early when Bean Validation has flagged invalid input; the view will display the field errors.
        if (bindingResult.hasErrors()) {
            return "register";
        }

        try {
            // Delegate the hashing, role decision, verification-token issuance, and persistence to the service layer.
            UserResponse newUser = authService.register(request);
            // PRG redirect so a browser refresh on /login does not re-submit the form. The ?registered banner now
            // instructs the user to click the verification link that was logged (production: emailed) to activate
            // their account before they can sign in.
            return "redirect:/login?registered";
        } catch (RegistrationException ex) {
            // Translate the typed exception into a form binding error so Thymeleaf can render it next to the offending input.
            String field = ex.getField();
            if (field != null && !field.isBlank()) {
                bindingResult.rejectValue(field, "duplicate", ex.getMessage());
            } else {
                bindingResult.reject("registration", ex.getMessage());
            }
            return "register";
        }
    }
}
