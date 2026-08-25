package com.desHub.desHub.project;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/*
 * JPA entity representing a single uploaded media file (image or video) that
 * belongs to a Project.
 *
 * Storage model:
 *   - The PHYSICAL bytes live on the host filesystem under the directory
 *     configured by deshub.media.storage-path (see MediaStorageProperties).
 *   - The DATABASE stores only a reference: the UUID-derived storedFilename,
 *     the server-detected contentType, the coarse mediaKind, the original
 *     display name (escaped before rendering), the size in bytes, and the
 *     upload timestamp. We deliberately do NOT store absolute disk paths in
 *     the database — that way moving the storage directory does not require
 *     a database migration, and a hostile SQL injection cannot ever resolve
 *     to a path outside the configured base.
 *
 * Security invariants:
 *   - storedFilename is a server-generated UUID + safe extension. There is no
 *     setter; it is fixed at construction time. The user's original filename
 *     never participates in the on-disk path.
 *   - project association is non-null and updatable=false; a media row can
 *     never be reassigned to a different project even via hand-crafted SQL.
 *   - contentType holds the SERVER-detected MIME (via Apache Tika), not the
 *     client-supplied Content-Type header.
 */
@Entity
@Table(
        name = "project_media",
        indexes = {
                @Index(name = "idx_project_media_project_id", columnList = "project_id"),
                @Index(name = "idx_project_media_uploaded_at", columnList = "uploaded_at")
        }
)
public class ProjectMedia {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    // Mandatory many-to-one link to the owning Project; LAZY because we never need the project graph in list views.
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false, updatable = false)
    private Project project;

    // Server-generated on-disk filename, e.g. "<uuid>.jpg"; immutable once written.
    @Column(name = "stored_filename", nullable = false, updatable = false, length = 100)
    private String storedFilename;

    // The user-supplied filename, kept ONLY for display purposes; always escaped when rendered.
    @Column(name = "original_filename", length = 255)
    private String originalFilename;

    // The MIME type detected by Apache Tika from the file's magic bytes — NOT the client header.
    @Column(name = "content_type", nullable = false, length = 100)
    private String contentType;

    // Coarse IMAGE/VIDEO classification used by templates to choose between <img> and <video>.
    @Enumerated(EnumType.STRING)
    @Column(name = "media_kind", nullable = false, length = 10)
    private MediaKind mediaKind;

    // Size of the stored file in bytes; kept for display and quota-style audits.
    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    // Moment the row was first inserted; set by @PrePersist so callers cannot forge it.
    @Column(name = "uploaded_at", nullable = false, updatable = false)
    private Instant uploadedAt;

    // JPA-required protected no-args constructor; not intended for application code.
    protected ProjectMedia() {
    }

    // Builds a new media row with all server-validated metadata; the storedFilename is fixed for the lifetime of the row.
    public ProjectMedia(Project project,
                        String storedFilename,
                        String originalFilename,
                        String contentType,
                        MediaKind mediaKind,
                        long sizeBytes) {
        this.project = project;
        this.storedFilename = storedFilename;
        this.originalFilename = originalFilename;
        this.contentType = contentType;
        this.mediaKind = mediaKind;
        this.sizeBytes = sizeBytes;
    }

    // Initialises the uploadedAt timestamp just before the entity is first inserted.
    @PrePersist
    void onCreate() {
        this.uploadedAt = Instant.now();
    }

    // Returns the row's UUID primary key, used in /media/{id} serve URLs.
    public UUID getId() {
        return id;
    }

    // Returns the owning Project; access only inside an active transaction because the association is LAZY.
    public Project getProject() {
        return project;
    }

    // Returns the immutable on-disk filename (e.g. "<uuid>.jpg") used by MediaStorageService to resolve the file path.
    public String getStoredFilename() {
        return storedFilename;
    }

    // Returns the original filename the user uploaded; escape before rendering in any template.
    public String getOriginalFilename() {
        return originalFilename;
    }

    // Returns the server-detected MIME type (Apache Tika); use this in the Content-Type response header.
    public String getContentType() {
        return contentType;
    }

    // Returns the coarse IMAGE/VIDEO category used by the view template to pick the right HTML element.
    public MediaKind getMediaKind() {
        return mediaKind;
    }

    // Returns the size of the stored file in bytes.
    public long getSizeBytes() {
        return sizeBytes;
    }

    // Returns the moment the row was inserted.
    public Instant getUploadedAt() {
        return uploadedAt;
    }
}
