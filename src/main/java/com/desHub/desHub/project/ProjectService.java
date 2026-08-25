package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

/*
 * Business-logic layer for projects.
 *
 * Security model:
 *   - Public read methods (getById, listByOwner, listRecent) are unannotated;
 *     viewing portfolios is open to everyone, including anonymous users.
 *   - Write methods (create, update, delete) carry @PreAuthorize so Spring
 *     Security blocks unauthorised callers BEFORE any business code runs.
 *     create() requires authentication and derives the owning user's UUID
 *     directly from the SecurityContextHolder INSIDE the method, so the
 *     owner is always the caller by construction — no caller (HTTP or
 *     otherwise) can supply an id at all, so no caller can supply a wrong
 *     one. update() and delete() additionally verify that the caller is the
 *     actual owner of the specific project, consulting the ProjectSecurity
 *     helper bean by UUID.
 *
 * Identity model:
 *   All ownership comparisons use the user's UUID (principal.id), never the
 *   username. UUIDs are stable for the lifetime of the row, so a future
 *   username-change feature cannot accidentally widen access.
 *
 * Method-level security enforcement is enabled by @EnableMethodSecurity in
 * SecurityConfig. The annotations on this class are the second tier of the
 * BFF's two-tier security model (the UI-level checks in Thymeleaf are the
 * first tier; this is the one that actually keeps an attacker out).
 */
@Service
public class ProjectService {

    // Logger used to make write-path authorization failures visible in the server console.
    private static final Logger log = LoggerFactory.getLogger(ProjectService.class);

    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final MediaService mediaService;

    // Constructor-injects the repositories plus the media service so deletes cascade cleanly to the media table and on-disk files.
    public ProjectService(ProjectRepository projectRepository,
                          UserRepository userRepository,
                          MediaService mediaService) {
        this.projectRepository = projectRepository;
        this.userRepository = userRepository;
        this.mediaService = mediaService;
    }

    // Returns a single project by id, projected to ProjectResponse; used by the public project view page.
    @Transactional(readOnly = true)
    public ProjectResponse getById(UUID projectId) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ProjectNotFoundException("Project not found"));
        return ProjectResponse.from(project);
    }

    // Returns all projects owned by the user with the given username, newest first; used by the artist profile page.
    @Transactional(readOnly = true)
    public List<ProjectResponse> listByOwnerUsername(String username) {
        return projectRepository.findByOwnerUsernameOrderByCreatedAtDesc(username).stream()
                .map(ProjectResponse::from)
                .toList();
    }

    // Returns the 12 most-recently-created projects across the platform; powers the homepage feed.
    @Transactional(readOnly = true)
    public List<ProjectResponse> listRecent() {
        return projectRepository.findTop12ByOrderByCreatedAtDesc().stream()
                .map(ProjectResponse::from)
                .toList();
    }

    /*
     * Creates a new project owned by the currently-authenticated user.
     *
     * @PreAuthorize requires the caller to be authenticated. The owner's UUID
     * is read from the SecurityContextHolder INSIDE the method rather than
     * accepted as a parameter, so no caller can pass an id at all — a wrong
     * id is impossible by construction. The DTO (ProjectFormRequest) carries
     * only title + description; there is no owner field to spoof.
     */
    @PreAuthorize("isAuthenticated()")
    @Transactional
    public ProjectResponse create(ProjectFormRequest request) {
        // Extract the caller's UUID from the security context; the owner is always the caller by construction.
        UUID ownerUserId = currentPrincipalId();

        // Resolve the owning user from the database. A miss here means the authenticated principal's UUID has
        // no matching users row — typically a session/remember-me cookie that outlived a database reset, or
        // the app pointing at a different datasource than the one the account was created in. Log it so the
        // real cause is visible instead of an opaque 403.
        User owner = userRepository.findById(ownerUserId)
                .orElseThrow(() -> {
                    log.warn("Project creation denied: authenticated principal id {} has no matching users row "
                            + "(stale session or wrong datasource?)", ownerUserId);
                    return new AccessDeniedException("Authenticated user not found");
                });

        // Build and persist the project; the entity stores the resolved owner reference, not anything from the form.
        Project project = new Project(request.getTitle(), trimToNull(request.getDescription()), owner);
        Project saved = projectRepository.save(project);
        return ProjectResponse.from(saved);
    }

    // Extracts the current authenticated principal's UUID from Spring Security's context.
    private UUID currentPrincipalId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof AppUserPrincipal principal)) {
            throw new AccessDeniedException("No authenticated AppUserPrincipal in the security context");
        }
        return principal.getId();
    }

    /*
     * Updates an existing project's title and description.
     * @PreAuthorize delegates the ownership check to the ProjectSecurity bean:
     * the caller's principal.id must match the project's owner UUID, which is
     * verified by looking up the project by id and comparing
     * project.owner.id with principal.id. Spring Security throws
     * AccessDeniedException BEFORE this method runs if the check fails.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public ProjectResponse update(UUID projectId, ProjectFormRequest request) {
        // Load the project; @PreAuthorize has already confirmed the caller owns it, so this lookup will always succeed.
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ProjectNotFoundException("Project not found"));

        // Apply the mutable fields; the JPA dirty-checking mechanism flushes the UPDATE at commit.
        project.setTitle(request.getTitle());
        project.setDescription(trimToNull(request.getDescription()));
        return ProjectResponse.from(project);
    }

    /*
     * Deletes an existing project.
     * Same ownership rule as update(): the caller's principal.id MUST match
     * the project's owner UUID or Spring Security blocks the call.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public void delete(UUID projectId) {
        // Load to guarantee the project exists before issuing the DELETE; cheap because @PreAuthorize already hit the row.
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ProjectNotFoundException("Project not found"));
        // Cascade: remove every media row and the corresponding on-disk files BEFORE the FK-protected project row is deleted.
        mediaService.deleteAllForProject(projectId);
        projectRepository.delete(project);
    }

    // Normalises an empty or whitespace-only description to null so the database does not store meaningless blanks.
    private String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
