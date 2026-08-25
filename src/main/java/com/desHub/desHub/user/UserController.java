package com.desHub.desHub.user;

import com.desHub.desHub.auth.AppUserPrincipal;

import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

/*
 * HTTP-layer controller for user-account operations that the profile owner
 * performs on themselves (currently: editing the biography). Read-only user
 * lookups live in the existing UserService and are consumed by
 * ProfileController; this class handles the WRITE side.
 *
 * Authorization: the URL-level rule in SecurityConfig requires authentication
 * for any /profile/bio POST (only /profile/** GET is public). The service
 * additionally carries @PreAuthorize("isAuthenticated()") and derives the
 * target user id from the SecurityContextHolder INSIDE the method — so no
 * caller can name a different user.
 */
@Controller
public class UserController {

    private final UserService userService;

    // Constructor-injects the read/write user service.
    public UserController(UserService userService) {
        this.userService = userService;
    }

    /*
     * Mass-assignment defence (bio update path).
     *
     * The "bioUpdateRequest" model attribute is bound by POST /profile/bio;
     * this @InitBinder pins the allowed fields to a single entry: "bio".
     * Even if BioUpdateRequest later grows setters for id / role / anything
     * else, Spring's WebDataBinder will silently drop unknown inbound fields
     * — the setter is never invoked, the value never reaches the DTO.
     */
    @InitBinder("bioUpdateRequest")
    void initBioUpdateBinder(WebDataBinder binder) {
        binder.setAllowedFields("bio");
    }

    /*
     * Handles the "Edit bio" modal submission from the profile page.
     * The target user is the CURRENTLY-AUTHENTICATED principal (derived
     * inside UserService.updateBio); this method only deals with HTTP
     * plumbing and the PRG redirect-on-error pattern.
     *
     * On validation failure the BindingResult + submitted DTO are flashed
     * so the profile page can re-open the modal with the inline error
     * visible and the user's typed text still in place.
     */
    @PostMapping("/profile/bio")
    public String updateBio(@Valid @ModelAttribute("bioUpdateRequest") BioUpdateRequest request,
                            BindingResult bindingResult,
                            @AuthenticationPrincipal AppUserPrincipal currentUser,
                            RedirectAttributes redirectAttributes) {
        // Defensive null check; URL-level rule already requires authentication, but this guards against future regressions.
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        // On invalid input bounce back via PRG, carrying the BindingResult + the typed DTO so the modal re-opens with errors.
        if (bindingResult.hasErrors()) {
            redirectAttributes.addFlashAttribute("org.springframework.validation.BindingResult.bioUpdateRequest", bindingResult);
            redirectAttributes.addFlashAttribute("bioUpdateRequest", request);
            redirectAttributes.addFlashAttribute("openEditBioModal", true);
            return "redirect:/profile/" + currentUser.getUsername();
        }

        userService.updateBio(request);
        return "redirect:/profile/" + currentUser.getUsername();
    }
}
