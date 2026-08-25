package com.desHub.desHub.profile;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.project.ProjectFormRequest;
import com.desHub.desHub.project.ProjectResponse;
import com.desHub.desHub.project.ProjectService;
import com.desHub.desHub.user.BioUpdateRequest;
import com.desHub.desHub.user.UserResponse;
import com.desHub.desHub.user.UserService;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/*
 * Public read-only controller for artist portfolios.
 *
 * Anyone (including anonymous visitors) can view a profile and the projects
 * it contains; the URL-level permitAll rule in SecurityConfig allows it. The
 * controller publishes an 'isOwner' flag into the model so the Thymeleaf
 * template can decide whether to render the "Add new project" placeholder
 * card and the Edit/Delete buttons on each project. The flag is BOTH a UI
 * convenience AND a backstop: even if a malicious user crafts a URL or
 * manipulates the rendered HTML, the actual mutation endpoints on
 * ProjectController are protected by @PreAuthorize ownership checks in
 * ProjectService.
 */
@Controller
public class ProfileController {

    private final UserService userService;
    private final ProjectService projectService;

    // Constructor-injects the two read services that populate the profile page.
    public ProfileController(UserService userService, ProjectService projectService) {
        this.userService = userService;
        this.projectService = projectService;
    }

    /*
     * Renders the profile page of the artist identified by {username}.
     *
     * If no such user exists we raise a 404 via ResponseStatusException so
     * Spring MVC serves the standard error view rather than crashing.
     *
     * Model attributes published to the view:
     *   profile      — UserResponse for the profile owner (never exposes the hash).
     *   projects     — list of ProjectResponse owned by that user, newest first.
     *   isOwner      — true when the currently-authenticated user IS the
     *                  profile owner; used by the template to gate the
     *                  Add/Edit/Delete controls.
     *   currentUser  — UserDetails (or null), needed by the shared nav bar.
     */
    @GetMapping("/profile/{username}")
    public String view(@PathVariable("username") String username,
                       Model model,
                       @AuthenticationPrincipal AppUserPrincipal currentUser) {
        // Look up the profile owner; 404 cleanly when the username does not exist.
        UserResponse profile = userService.findByUsername(username)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Profile not found"));

        // Pull the owner's projects via the public list method; ProjectResponse flattens away the LAZY owner.
        List<ProjectResponse> projects = projectService.listByOwnerUsername(username);

        // Compute the ownership flag via UUID equality so a future username-change feature cannot widen access.
        boolean isOwner = currentUser != null && currentUser.getId().equals(profile.id());

        model.addAttribute("profile", profile);
        model.addAttribute("projects", projects);
        model.addAttribute("isOwner", isOwner);
        model.addAttribute("currentUser", currentUser);
        // Seed an empty form so the "Add new project" modal can bind via th:object without an extra controller round-trip.
        model.addAttribute("newProject", new ProjectFormRequest());
        // Seed the Edit-bio DTO ONLY when the modal has not already been flashed back from a failed submit;
        // otherwise we would overwrite the user's in-flight input. When flashed, the seeded value is pre-populated
        // with the owner's current bio so the modal opens with the existing text visible for editing.
        if (!model.containsAttribute("bioUpdateRequest")) {
            BioUpdateRequest bioForm = new BioUpdateRequest();
            bioForm.setBio(profile.bio());
            model.addAttribute("bioUpdateRequest", bioForm);
        }
        return "profile";
    }
}
