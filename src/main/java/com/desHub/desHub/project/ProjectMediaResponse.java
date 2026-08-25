package com.desHub.desHub.project;

import java.time.Instant;
import java.util.UUID;

/*
 * Read-only projection of a ProjectMedia row that is safe to pass into
 * Thymeleaf templates.
 *
 * Notice what is NOT exposed:
 *   - storedFilename  — keeping the on-disk filename out of the DTO means
 *                       templates can never accidentally embed it in a URL.
 *                       The serve endpoint (/media/{id}) resolves the
 *                       physical path server-side from the row id.
 *
 * Notice what IS exposed:
 *   - id              — used to build the /media/{id} URL.
 *   - mediaKind       — lets the template choose <img> vs <video>.
 *   - contentType     — used for the <source type="..."> on video tags.
 *   - originalFilename- only as alt-text / hover hint, always HTML-escaped.
 */
public record ProjectMediaResponse(
        UUID id,
        UUID projectId,
        String originalFilename,
        String contentType,
        MediaKind mediaKind,
        long sizeBytes,
        Instant uploadedAt
) {

    // Builds a ProjectMediaResponse from a persisted entity; MUST be called from within an active transaction because it touches the LAZY project association.
    public static ProjectMediaResponse from(ProjectMedia media) {
        return new ProjectMediaResponse(
                media.getId(),
                media.getProject().getId(),
                media.getOriginalFilename(),
                media.getContentType(),
                media.getMediaKind(),
                media.getSizeBytes(),
                media.getUploadedAt()
        );
    }
}
