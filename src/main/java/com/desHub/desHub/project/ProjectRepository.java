package com.desHub.desHub.project;

import com.desHub.desHub.user.User;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.UUID;

// Spring Data JPA repository exposing lookup and persistence operations for Project entities.
@Repository
public interface ProjectRepository extends JpaRepository<Project, UUID> {

    // Returns all projects owned by the given user, newest first; used by the artist's profile page.
    List<Project> findByOwnerOrderByCreatedAtDesc(User owner);

    // Returns all projects owned by the user with the given username; convenient when the controller only has the username on hand.
    List<Project> findByOwnerUsernameOrderByCreatedAtDesc(String username);

    // Returns the 12 most-recently-created projects across the entire platform; powers the homepage feed.
    List<Project> findTop12ByOrderByCreatedAtDesc();

    // Counts how many projects a given user owns; used to surface featured artists on the homepage.
    long countByOwner(User owner);
}
