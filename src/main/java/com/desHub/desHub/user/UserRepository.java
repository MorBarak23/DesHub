package com.desHub.desHub.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

// Spring Data JPA repository that exposes lookup and persistence operations for the User entity.
@Repository
public interface UserRepository extends JpaRepository<User, UUID> {

    // Looks up a user by their unique username; used by the custom UserDetailsService during login.
    Optional<User> findByUsername(String username);

    // Looks up a user by their unique email address; used to reject duplicate-email registrations.
    Optional<User> findByEmail(String email);

    // Reports whether any user already owns the given username, enabling cheap pre-insert duplicate checks.
    boolean existsByUsername(String username);

    // Reports whether any user already owns the given email, enabling cheap pre-insert duplicate checks.
    boolean existsByEmail(String email);

    // Returns every user holding the supplied role; used by the homepage to surface featured artists.
    List<User> findByRole(Role role);

    // Case-insensitive substring search across usernames and email addresses; used by the public search bar.
    List<User> findTop20ByUsernameContainingIgnoreCaseOrEmailContainingIgnoreCaseOrderByUsernameAsc(
            String usernameFragment,
            String emailFragment
    );
}
