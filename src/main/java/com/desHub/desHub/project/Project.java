package com.desHub.desHub.project;

import com.desHub.desHub.user.User;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

/*
 * JPA entity representing a project (portfolio folder) owned by an ARTIST.
 *
 * A Project carries a title and an optional description and is linked back to
 * its owning User via a mandatory @ManyToOne association. The association is
 * declared LAZY because views never receive the raw entity — service methods
 * always project Projects into ProjectResponse records inside a transaction,
 * so no Thymeleaf template can trigger lazy initialisation outside the
 * persistence context.
 *
 * Timestamps are managed automatically by @PrePersist / @PreUpdate so that
 * callers cannot forge them.
 */
@Entity
@Table(
        name = "projects",
        indexes = {
                @Index(name = "idx_projects_owner_id", columnList = "owner_id"),
                @Index(name = "idx_projects_created_at", columnList = "created_at")
        }
)
public class Project {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @Column(name = "id", updatable = false, nullable = false)
    private UUID id;

    @Column(name = "title", nullable = false, length = 100)
    private String title;

    @Column(name = "description", length = 1000)
    private String description;

    // Mandatory many-to-one link to the owning user; LAZY so list pages do not pull the whole user graph by accident.
    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "owner_id", nullable = false, updatable = false)
    private User owner;

    // Optional pointer to a ProjectMedia.id used as the project's cover image on card views.
    // Stored as a plain UUID (no FK constraint) so this column does not tie the projects table
    // to the project_media table at the database level; the reference is kept consistent in code
    // by MediaService: auto-assigned when the first IMAGE upload lands, updated by the "Set as
    // thumbnail" endpoint, and cleared when the referenced media is deleted. Nullable so existing
    // rows and projects that have never had an image upload safely default to null (ddl-auto=update
    // adds the column with NULL for every pre-existing row).
    @Column(name = "thumbnail_media_id")
    private UUID thumbnailMediaId;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    // JPA-required protected no-args constructor; not intended for application code.
    protected Project() {
    }

    // Creates a new project with the supplied title, description, and owning user; timestamps are set by @PrePersist.
    public Project(String title, String description, User owner) {
        this.title = title;
        this.description = description;
        this.owner = owner;
    }

    // Initialises both timestamps just before the entity is first inserted.
    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    // Refreshes the updated-at timestamp just before every UPDATE.
    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    // Returns the project's UUID primary key.
    public UUID getId() {
        return id;
    }

    // Returns the project's display title.
    public String getTitle() {
        return title;
    }

    // Updates the project's title; the persistence-context flush will trigger @PreUpdate.
    public void setTitle(String title) {
        this.title = title;
    }

    // Returns the project's free-form description, or null if not set.
    public String getDescription() {
        return description;
    }

    // Updates the project's description.
    public void setDescription(String description) {
        this.description = description;
    }

    // Returns the owning User; access only inside an active transaction because the association is LAZY.
    public User getOwner() {
        return owner;
    }

    // Returns the id of the media currently used as this project's thumbnail, or null when none is set.
    public UUID getThumbnailMediaId() {
        return thumbnailMediaId;
    }

    // Updates the thumbnail reference; MediaService is the sole authority on when this is called.
    public void setThumbnailMediaId(UUID thumbnailMediaId) {
        this.thumbnailMediaId = thumbnailMediaId;
    }

    // Returns the moment the project was created.
    public Instant getCreatedAt() {
        return createdAt;
    }

    // Returns the moment the project was last modified.
    public Instant getUpdatedAt() {
        return updatedAt;
    }
}
