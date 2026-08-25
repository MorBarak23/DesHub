package com.desHub.desHub.project;

import java.time.Instant;
import java.util.UUID;

/*
 * Read-only projection of a Project that is safe to pass into Thymeleaf
 * templates. It flattens the owning user down to two scalar fields:
 *   - ownerId          (UUID, identity-stable; used for ownership comparisons)
 *   - ownerUsername    (String, used for human-readable display and links)
 * so the template never needs to drill into the LAZY Project.owner
 * association — which would otherwise blow up with a
 * LazyInitializationException outside the transaction.
 *
 * thumbnailMediaId is the id of the ProjectMedia row used as the project's
 * cover image, or null when no thumbnail has been assigned yet. Templates
 * build the image URL as /media/{thumbnailMediaId} and fall back to the
 * generic placeholder icon when the value is null.
 */
public record ProjectResponse(
        UUID id,
        String title,
        String description,
        UUID ownerId,
        String ownerUsername,
        UUID thumbnailMediaId,
        Instant createdAt,
        Instant updatedAt
) {

    // Builds a ProjectResponse from a persisted Project; MUST be called from within an active transaction because it touches the LAZY owner association.
    public static ProjectResponse from(Project project) {
        return new ProjectResponse(
                project.getId(),
                project.getTitle(),
                project.getDescription(),
                project.getOwner().getId(),
                project.getOwner().getUsername(),
                project.getThumbnailMediaId(),
                project.getCreatedAt(),
                project.getUpdatedAt()
        );
    }
}
