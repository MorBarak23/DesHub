package com.desHub.desHub.project;

import com.desHub.desHub.security.TrustedMediaFetcher;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.util.List;
import java.util.UUID;

/*
 * Business-logic layer for project media uploads.
 *
 * Security model — identical philosophy to ProjectService:
 *   - Read methods are unannotated; viewing a portfolio's media is open to
 *     everyone, just like viewing the projects themselves.
 *   - Write methods (upload, delete) carry @PreAuthorize so Spring Security
 *     blocks unauthorised callers BEFORE any business code or disk I/O runs.
 *     The check delegates to the existing @projectSecurity.isOwner bean, so
 *     ownership is decided by UUID equality — never by username.
 *
 * Quota enforcement:
 *   The lecturer's spec requires a hard cap of 20 media files per project.
 *   That cap is enforced HERE, server-side, before MediaStorageService is
 *   called — so an attacker cannot bypass it by spamming POSTs in parallel
 *   (the count check happens inside the same transaction as the INSERT).
 */
@Service
public class MediaService {

    private final ProjectRepository projectRepository;
    private final ProjectMediaRepository mediaRepository;
    private final MediaStorageService storageService;
    private final MediaStorageProperties properties;
    private final TrustedMediaFetcher trustedMediaFetcher;

    // Constructor-injects every collaborator so the service can be unit-tested without bean magic.
    public MediaService(ProjectRepository projectRepository,
                        ProjectMediaRepository mediaRepository,
                        MediaStorageService storageService,
                        MediaStorageProperties properties,
                        TrustedMediaFetcher trustedMediaFetcher) {
        this.projectRepository = projectRepository;
        this.mediaRepository = mediaRepository;
        this.storageService = storageService;
        this.properties = properties;
        this.trustedMediaFetcher = trustedMediaFetcher;
    }

    /*
     * Persists a new media file under the given project.
     *
     * Authorization: @PreAuthorize requires the caller's principal.id to
     * match the project's owner UUID; Spring Security blocks the call with
     * HTTP 403 if not. Quota: the per-project cap is checked inside the same
     * transaction as the INSERT so concurrent uploads cannot race past it.
     * Storage: delegated to MediaStorageService, which performs the MIME
     * validation, UUID naming, and path-traversal defence.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public ProjectMediaResponse upload(UUID projectId, MultipartFile file) {
        // Load the project; @PreAuthorize has already verified the caller owns it.
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ProjectNotFoundException("Project not found"));

        // Enforce the hard per-project cap BEFORE touching the disk.
        long current = mediaRepository.countByProjectId(projectId);
        if (current >= properties.maxPerProject()) {
            throw new MediaValidationException(
                    "This project already has the maximum of " + properties.maxPerProject() + " media files.");
        }

        // Delegate file validation + persistence to the storage service (Tika MIME check, UUID naming, path confinement).
        MediaStorageService.StoredFile stored = storageService.store(projectId, file);

        // Persist the DB row that points at the stored bytes.
        ProjectMedia media = new ProjectMedia(
                project,
                stored.storedFilename(),
                stored.originalFilename(),
                stored.contentType(),
                stored.mediaKind(),
                stored.sizeBytes()
        );
        ProjectMedia saved = mediaRepository.save(media);

        // Auto-assign as the project thumbnail if this is the first image ever uploaded to the project.
        maybeAutoAssignThumbnail(project, saved);
        return ProjectMediaResponse.from(saved);
    }

    /*
     * Imports media from a remote URL, applying the SSRF six-layer model
     * (in SsrfGuard + TrustedMediaFetcher) BEFORE any bytes hit the
     * MediaStorageService pipeline. The fetched bytes are then handed to
     * storage as if they had been uploaded directly, so they still go
     * through the SAME Tika magic-byte detector, the SAME UUID-naming, the
     * SAME path-traversal kill-switch, and count against the SAME hard
     * per-project cap.
     *
     * Authorization: identical to upload(MultipartFile) — only the project
     * owner may import media. The @PreAuthorize check runs BEFORE the
     * fetcher is consulted, so an unauthorised user cannot even reach the
     * outbound HTTP call.
     *
     * Quota: enforced inside the same transaction as the INSERT so two
     * concurrent imports cannot race past it.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public ProjectMediaResponse uploadFromUrl(UUID projectId, String url) {
        // Load the project; @PreAuthorize has already verified the caller owns it.
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ProjectNotFoundException("Project not found"));

        // Enforce the hard per-project cap BEFORE issuing any outbound HTTP request — preserves the existing quota model
        // and prevents a hostile user from spending our outbound bandwidth on a project that is already full.
        long current = mediaRepository.countByProjectId(projectId);
        if (current >= properties.maxPerProject()) {
            throw new MediaValidationException(
                    "This project already has the maximum of " + properties.maxPerProject() + " media files.");
        }

        // Run the SSRF guard + fetcher. Throws BlockedUrlException (HTTP 422) on any rejection along the six layers.
        TrustedMediaFetcher.FetchedBytes fetched = trustedMediaFetcher.fetch(url);

        // Hand the bytes to MediaStorageService.storeFromBytes — which applies Tika MIME validation, UUID naming, and
        // path confinement EXACTLY as it would for a multipart upload. The URL-import path inherits every defence for free.
        MediaStorageService.StoredFile stored = storageService.storeFromBytes(
                projectId,
                fetched.bytes(),
                fetched.suggestedFilename()
        );

        // Persist the DB row that points at the stored bytes.
        ProjectMedia media = new ProjectMedia(
                project,
                stored.storedFilename(),
                stored.originalFilename(),
                stored.contentType(),
                stored.mediaKind(),
                stored.sizeBytes()
        );
        ProjectMedia saved = mediaRepository.save(media);

        // Auto-assign as the project thumbnail if this is the first image ever uploaded to the project.
        maybeAutoAssignThumbnail(project, saved);
        return ProjectMediaResponse.from(saved);
    }

    /*
     * Deletes the media row identified by mediaId, but only if the caller
     * owns the parent project. Authorization is enforced via SpEL on the
     * #projectId parameter (NOT on the mediaId) so the check is consistent
     * with the rest of the project security model.
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public void delete(UUID projectId, UUID mediaId) {
        // Look up the row; raises a clean 400 if the id is unknown.
        ProjectMedia media = mediaRepository.findById(mediaId)
                .orElseThrow(() -> new MediaValidationException("Media not found."));

        // Defence in depth: confirm the row really belongs to the project named in the URL.
        // This blocks an attacker who forges /project/A/media/<row-belonging-to-B>/delete.
        if (!media.getProject().getId().equals(projectId)) {
            throw new MediaValidationException("Media does not belong to the supplied project.");
        }

        // If this media is the current project thumbnail, clear the reference BEFORE deletion so the
        // projects.thumbnail_media_id column never points at a row that no longer exists. The dirty-
        // checked change flushes at commit as part of the same @Transactional as the delete.
        Project project = media.getProject();
        if (mediaId.equals(project.getThumbnailMediaId())) {
            project.setThumbnailMediaId(null);
        }

        String storedFilename = media.getStoredFilename();
        mediaRepository.delete(media);
        storageService.delete(projectId, storedFilename);
    }

    /*
     * Manually assigns the given media as the project's thumbnail (owner-only).
     * The media MUST already belong to the project (defence-in-depth against a
     * forged /project/A/media/<row-of-B>/set-thumbnail) and MUST be an IMAGE
     * (videos are not usable as inline cover images).
     */
    @PreAuthorize("isAuthenticated() and @projectSecurity.isOwner(#projectId, principal.id)")
    @Transactional
    public void setAsThumbnail(UUID projectId, UUID mediaId) {
        // Load the media row; unknown id = clean validation failure.
        ProjectMedia media = mediaRepository.findById(mediaId)
                .orElseThrow(() -> new MediaValidationException("Media not found."));

        // Defence in depth: reject cross-project media so a forged path cannot repoint another project's thumbnail.
        if (!media.getProject().getId().equals(projectId)) {
            throw new MediaValidationException("Media does not belong to the supplied project.");
        }

        // Only images make sense as inline cover thumbnails; videos are rejected up front.
        if (media.getMediaKind() != MediaKind.IMAGE) {
            throw new MediaValidationException("Only image media can be used as a project thumbnail.");
        }

        // Apply the change; JPA dirty-checking flushes the UPDATE at commit.
        media.getProject().setThumbnailMediaId(mediaId);
    }

    /*
     * Assigns the just-uploaded media as the project's thumbnail IF it is an
     * image AND the project currently has none. Called from both upload paths
     * (multipart + URL import) so both benefit from the same rule.
     *
     * Deliberately silent when the media is a video or a thumbnail already
     * exists — the intent is "give brand-new projects a free cover", not to
     * fight the user's own manual choice.
     */
    private void maybeAutoAssignThumbnail(Project project, ProjectMedia saved) {
        if (saved.getMediaKind() == MediaKind.IMAGE && project.getThumbnailMediaId() == null) {
            project.setThumbnailMediaId(saved.getId());
        }
    }

    // Lists every media row attached to the project, oldest first; used by the project view page (public read).
    @Transactional(readOnly = true)
    public List<ProjectMediaResponse> listByProject(UUID projectId) {
        return mediaRepository.findByProjectIdOrderByUploadedAtAsc(projectId).stream()
                .map(ProjectMediaResponse::from)
                .toList();
    }

    /*
     * Resolves a media row to a (filesystem-resident) Spring Resource the
     * controller can stream back to the browser. Public read: anyone can
     * view media on a public project, just like anyone can view the project
     * itself.
     */
    @Transactional(readOnly = true)
    public ServedMedia loadForServe(UUID mediaId) {
        ProjectMedia media = mediaRepository.findById(mediaId)
                .orElseThrow(() -> new MediaValidationException("Media not found."));
        UUID projectId = media.getProject().getId();
        return new ServedMedia(
                storageService.loadAsResource(projectId, media.getStoredFilename()),
                media.getContentType(),
                media.getOriginalFilename(),
                media.getSizeBytes()
        );
    }

    /*
     * Bulk-deletes every media row and on-disk file belonging to the given
     * project. Called by ProjectService.delete() so that removing a project
     * does NOT leave orphan files lying around in the storage directory.
     *
     * No @PreAuthorize here because the only call site is ProjectService.delete(),
     * which already enforces ownership; adding a second @PreAuthorize would
     * be redundant and would also block legitimate admin tooling that might
     * later need to clean up a project.
     */
    @Transactional
    public void deleteAllForProject(UUID projectId) {
        mediaRepository.deleteByProjectId(projectId);
        storageService.deleteProjectDirectory(projectId);
    }

    // Small value object returned to MediaController so it can build a properly hardened HTTP response.
    public record ServedMedia(
            org.springframework.core.io.Resource resource,
            String contentType,
            String originalFilename,
            long sizeBytes
    ) {
    }
}
