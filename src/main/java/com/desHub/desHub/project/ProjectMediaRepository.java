package com.desHub.desHub.project;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

// Spring Data JPA repository exposing lookup and persistence operations for ProjectMedia rows.
@Repository
public interface ProjectMediaRepository extends JpaRepository<ProjectMedia, UUID> {

    // Returns the media rows belonging to the given project, oldest first; powers the project view gallery.
    List<ProjectMedia> findByProjectIdOrderByUploadedAtAsc(UUID projectId);

    // Returns the current count of media rows for the given project; used to enforce the per-project upload cap.
    long countByProjectId(UUID projectId);

    // Bulk-deletes every media row for the given project; called when the parent Project is being deleted.
    long deleteByProjectId(UUID projectId);
}
