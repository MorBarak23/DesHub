package com.desHub.desHub.pages;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.auth.PasswordChangeException;
import com.desHub.desHub.auth.PasswordChangeRequest;
import com.desHub.desHub.project.ProjectRepository;
import com.desHub.desHub.user.AuthProvider;
import com.desHub.desHub.user.AvatarService;
import com.desHub.desHub.user.AvatarValidationException;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;
import com.desHub.desHub.user.UserResponse;
import com.desHub.desHub.user.UserService;

import jakarta.validation.Valid;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.WebDataBinder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.InitBinder;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.time.Instant;

/*
 * Owns every /settings endpoint (GET, avatar upload POST, password change POST).
 * Extracted from PagesController so that the settings surface can grow without
 * bloating the informational-pages controller.
 *
 * Authorization: URL-level rule .anyRequest().authenticated() in SecurityConfig
 * keeps every /settings* path private, and every write action ALSO carries the
 * service-level @PreAuthorize("isAuthenticated()") with the target user id
 * derived from the SecurityContextHolder INSIDE the service (same pattern used
 * by ProjectService.create, UserService.updateBio, AvatarService.uploadForCurrentUser).
 * No caller can name a different user through this controller.
 */
@Controller
public class SettingsController {

    private final UserRepository userRepository;
    private final UserService userService;
    private final AvatarService avatarService;
    private final ProjectRepository projectRepository;

    // Constructor-injects the collaborators (user lookup, bio/password write path, avatar write path, project counting).
    public SettingsController(UserRepository userRepository,
                              UserService userService,
                              AvatarService avatarService,
                              ProjectRepository projectRepository) {
        this.userRepository = userRepository;
        this.userService = userService;
        this.avatarService = avatarService;
        this.projectRepository = projectRepository;
    }

    /*
     * Mass-assignment defence (password change path).
     *
     * The "passwordChangeRequest" model attribute is bound by POST /settings/password;
     * this @InitBinder pins the allowed fields to the three password fields only.
     * Even if PasswordChangeRequest later grows a setter for id / role / anything
     * else, Spring's WebDataBinder will silently drop unknown inbound fields.
     */
    @InitBinder("passwordChangeRequest")
    void initPasswordChangeBinder(WebDataBinder binder) {
        binder.setAllowedFields("currentPassword", "newPassword", "confirmNewPassword");
    }

    /*
     * Renders the authenticated user's Settings page.
     *
     * Model attributes published:
     *   currentUser              — AppUserPrincipal, used by the shared nav fragment.
     *   settingsProfile          — SettingsProfileView with the profile section's read-only data
     *                              (email, project count, member-since instant, avatar filename).
     *   passwordChangeRequest    — DTO for the security section form; seeded empty unless the
     *                              controller has just flashed a failed submission back through
     *                              RedirectAttributes.
     *   avatarUploadError        — flash string, rendered as a red banner in the avatar widget on failure.
     *   passwordChangeSuccess    — flash string, rendered as a green banner in the security section on success.
     */
    @GetMapping("/settings")
    public String settings(Model model, @AuthenticationPrincipal AppUserPrincipal currentUser) {
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        User user = userRepository.findById(currentUser.getId())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authenticated user not found"));
        UserResponse profile = UserResponse.from(user);

        long totalProjects = projectRepository.countByOwner(user);
        SettingsProfileView settingsProfile = new SettingsProfileView(
                profile.email(),
                totalProjects,
                profile.createdAt(),
                profile.avatarStoredFilename(),
                profile.authProvider()
        );

        model.addAttribute("currentUser", currentUser);
        model.addAttribute("settingsProfile", settingsProfile);

        // Seed the password DTO only when the controller has not already flashed a failed submission back.
        if (!model.containsAttribute("passwordChangeRequest")) {
            model.addAttribute("passwordChangeRequest", new PasswordChangeRequest());
        }
        return "settings";
    }

    /*
     * Handles the "Upload avatar" multipart form submission on the Settings
     * page. Authorization + storage-pipeline validation live in
     * AvatarService.uploadForCurrentUser; this method only maps HTTP into
     * flash-attribute error/success signals for the redirect.
     */
    @PostMapping("/settings/avatar")
    public String uploadAvatar(@RequestParam("file") MultipartFile file,
                               @AuthenticationPrincipal AppUserPrincipal currentUser,
                               RedirectAttributes redirectAttributes) {
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        try {
            avatarService.uploadForCurrentUser(file);
            redirectAttributes.addFlashAttribute("avatarUploadSuccess", "Avatar updated.");
        } catch (AvatarValidationException ex) {
            redirectAttributes.addFlashAttribute("avatarUploadError", ex.getMessage());
        }
        return "redirect:/settings";
    }

    /*
     * Handles the password-change form submission on the Settings page.
     *
     * Two failure paths:
     *   - Bean Validation errors (length, composition, passwords-mismatch) come
     *     back on the BindingResult and are flashed so the template re-renders
     *     with inline messages.
     *   - PasswordChangeException from the service (current password wrong,
     *     new password same as current) is rebound onto the appropriate field
     *     via bindingResult.rejectValue so it renders inline too.
     */
    @PostMapping("/settings/password")
    public String changePassword(@Valid @ModelAttribute("passwordChangeRequest") PasswordChangeRequest request,
                                 BindingResult bindingResult,
                                 @AuthenticationPrincipal AppUserPrincipal currentUser,
                                 RedirectAttributes redirectAttributes) {
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        if (!bindingResult.hasErrors()) {
            try {
                userService.changePassword(request);
                redirectAttributes.addFlashAttribute("passwordChangeSuccess", "Password updated successfully.");
                return "redirect:/settings";
            } catch (PasswordChangeException ex) {
                bindingResult.rejectValue(ex.getField(), "passwordChange", ex.getMessage());
            }
        }

        // Flash the BindingResult + submitted DTO so /settings re-renders with the errors visible under the fields.
        // Note: we intentionally do NOT flash the raw plain-text passwords back to the view; a fresh DTO is used so
        // the browser starts from empty inputs on the re-render (defence against shoulder-surfing an oversized paste).
        redirectAttributes.addFlashAttribute(
                "org.springframework.validation.BindingResult.passwordChangeRequest", bindingResult);
        redirectAttributes.addFlashAttribute("passwordChangeRequest", new PasswordChangeRequest());
        // Trigger the change-password modal to auto-reopen after the PRG redirect so the user sees the
        // inline validation errors AND the form they were mid-way through completing, rather than an
        // empty settings page that offers no feedback about what went wrong.
        redirectAttributes.addFlashAttribute("openPasswordModal", true);
        return "redirect:/settings";
    }

    /*
     * Small aggregation used by the Settings "Profile" section. Keeping this
     * a package-private record next to the controller (rather than a first-
     * class DTO) documents that it is a view-layer bundle, not a public API
     * projection like UserResponse.
     */
    public record SettingsProfileView(
            String email,
            long totalProjects,
            Instant memberSince,
            String avatarStoredFilename,
            AuthProvider authProvider
    ) {
    }
}
