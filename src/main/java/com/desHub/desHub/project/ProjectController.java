package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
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
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.UUID;

/*
 * HTTP-layer controller for project CRUD operations.
 *
 * Authorization model:
 *   - GET /project/{id}                — public; anyone may view a project.
 *   - POST /project                    — must be authenticated; @PreAuthorize
 *                                        on ProjectService.create() additionally
 *                                        requires that the supplied owner UUID
 *                                        equals principal.id, which prevents a
 *                                        user from creating a project on
 *                                        someone else's behalf.
 *   - POST /project/{id}/update        — caller's principal.id MUST equal the
 *                                        project's owner UUID
 *                                        (@PreAuthorize on ProjectService.update()).
 *   - POST /project/{id}/delete        — caller's principal.id MUST equal the
 *                                        project's owner UUID
 *                                        (@PreAuthorize on ProjectService.delete()).
 *
 * Ownership is decided entirely by UUID comparison; the controller never
 * accepts a username as the authority on identity. This avoids a class of
 * regressions where a future rename feature would silently let the wrong
 * account in.
 *
 * The controller never performs ownership checks itself: that responsibility
 * lives in the service layer so it cannot be accidentally bypassed by a future
 * code path (a background job, a REST API, a test, etc.).
 */
@Controller
public class ProjectController {

    private final ProjectService projectService;
    private final UserService userService;
    private final MediaService mediaService;

    // Constructor-injects the project service, the user-lookup helper, and the media service used to render the project gallery.
    public ProjectController(ProjectService projectService,
                             UserService userService,
                             MediaService mediaService) {
        this.projectService = projectService;
        this.userService = userService;
        this.mediaService = mediaService;
    }

    /*
     * Mass-assignment defence (create path).
     *
     * The "newProject" model attribute is bound by the POST /project handler;
     * this @InitBinder pins the allowed form fields to title + description.
     * Even if ProjectFormRequest later grows a setter for id / owner / a
     * createdAt timestamp, Spring's WebDataBinder will SILENTLY DROP any
     * inbound field that is not in this allowlist — the setter is never
     * invoked, so the value never reaches the DTO and therefore never
     * reaches the entity.
     *
     * This is the controller-boundary equivalent of Jackson's
     * fail-on-unknown-properties: declarative, narrow, audited in ONE place.
     */
    @InitBinder("newProject")
    void initNewProjectBinder(WebDataBinder binder) {
        binder.setAllowedFields("title", "description");
    }

    /*
     * Mass-assignment defence (update path).
     *
     * Same reasoning as initNewProjectBinder, scoped to the "project" model
     * attribute bound by POST /project/{projectId}/update. The path variable
     * projectId is supplied separately and CANNOT be overridden by an inbound
     * body field — but the binder allowlist closes a second door: if a
     * future developer accidentally adds a "projectId" setter to
     * ProjectFormRequest, this rule blocks the regression.
     */
    @InitBinder("project")
    void initProjectUpdateBinder(WebDataBinder binder) {
        binder.setAllowedFields("title", "description");
    }

    /*
     * Renders the public read-only view of a single project.
     * Publishes 'isOwner' into the model so the template can conditionally
     * show the Edit / Delete / Add-media controls — but those controls are
     * also independently protected at the service layer.
     */
    @GetMapping("/project/{projectId}")
    public String view(@PathVariable("projectId") UUID projectId,
                       Model model,
                       @AuthenticationPrincipal AppUserPrincipal currentUser) {
        // Load the project; ProjectService raises ProjectNotFoundException (mapped to 404) when the id is unknown.
        ProjectResponse project = projectService.getById(projectId);

        // Compute the owner flag via UUID equality so a future username-change feature cannot widen access.
        boolean isOwner = currentUser != null && currentUser.getId().equals(project.ownerId());

        // Load the owner's UserResponse so the template can render the breadcrumb header (avatar + username).
        UserResponse owner = userService.findByUsername(project.ownerUsername())
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Project owner not found"));

        // Load the media gallery for this project; empty list when no media has been uploaded yet.
        var mediaItems = mediaService.listByProject(projectId);

        model.addAttribute("project", project);
        model.addAttribute("owner", owner);
        model.addAttribute("isOwner", isOwner);
        model.addAttribute("currentUser", currentUser);
        model.addAttribute("mediaItems", mediaItems);
        model.addAttribute("mediaCount", mediaItems.size());
        // Per-project upload cap mirrored into the view so the template can disable the form when full.
        model.addAttribute("mediaMaxPerProject", 20);
        return "project/view";
    }

    /*
     * Handles the "Create new project" form submission from the profile page.
     * The DTO carries only title + description; the owner is derived inside
     * ProjectService.create() from the SecurityContextHolder, so it can neither
     * be supplied nor spoofed via the HTTP request.
     */
    @PostMapping("/project")
    public String create(@Valid @ModelAttribute("newProject") ProjectFormRequest request,
                         BindingResult bindingResult,
                         @AuthenticationPrincipal AppUserPrincipal currentUser,
                         RedirectAttributes redirectAttributes) {
        // Defensive null check; URL-level rule already requires authentication, but this guards against future regressions.
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }

        // On invalid input bounce the user back to their profile via PRG, forwarding the BindingResult and the typed
        // form data through Spring MVC flash attributes so the modal re-opens with the user's input AND the inline errors.
        if (bindingResult.hasErrors()) {
            redirectAttributes.addFlashAttribute("org.springframework.validation.BindingResult.newProject", bindingResult);
            redirectAttributes.addFlashAttribute("newProject", request);
            redirectAttributes.addFlashAttribute("openNewProjectModal", true);
            return "redirect:/profile/" + currentUser.getUsername();
        }

        ProjectResponse created = projectService.create(request);
        return "redirect:/project/" + created.id();
    }

    /*
     * Handles the "Update project" form submission. Ownership is enforced
     * at the service layer; this method only deals with HTTP plumbing.
     */
    @PostMapping("/project/{projectId}/update")
    public String update(@PathVariable("projectId") UUID projectId,
                         @Valid @ModelAttribute("project") ProjectFormRequest request,
                         BindingResult bindingResult,
                         @AuthenticationPrincipal AppUserPrincipal currentUser) {
        if (bindingResult.hasErrors()) {
            return "redirect:/project/" + projectId + "?updateFailed";
        }
        projectService.update(projectId, request);
        return "redirect:/project/" + projectId;
    }

    /*
     * Handles the "Delete project" form submission. Ownership is enforced
     * at the service layer; on success we redirect to the now-shrunken profile.
     */
    @PostMapping("/project/{projectId}/delete")
    public String delete(@PathVariable("projectId") UUID projectId,
                         @AuthenticationPrincipal AppUserPrincipal currentUser) {
        projectService.delete(projectId);
        // Redirect to the deleter's profile because the project page no longer exists.
        String redirectTarget = currentUser == null ? "/" : "/profile/" + currentUser.getUsername();
        return "redirect:" + redirectTarget;
    }
}
