package com.desHub.desHub.user;

import jakarta.validation.constraints.Size;

/*
 * Form DTO used to update the authenticated user's biography from the profile
 * "Edit bio" modal. The DTO deliberately carries ONLY the bio text — no user
 * id, no role, no email — so a malicious form payload cannot mutate anything
 * else about the account through this endpoint (mass-assignment defence
 * Layer 1). The target user is always derived from the SecurityContextHolder
 * inside UserService; the caller has no way to name a different user.
 *
 * The bio is intentionally nullable so that clearing an existing bio (empty
 * textarea submission) is a valid operation, distinct from validation failure.
 */
public class BioUpdateRequest {

    // Optional field; when null / blank the user's bio is cleared.
    // Length cap matches the "up to 1000 characters" product decision.
    @Size(max = 1000, message = "Bio must be at most 1000 characters")
    private String bio;

    // Default constructor required by Spring MVC to bind form fields into this
    // object.
    public BioUpdateRequest() {
    }

    // Returns the submitted bio text, or null when the user is clearing their bio.
    public String getBio() {
        return bio;
    }

    // Sets the submitted bio; called by Spring during form binding.
    public void setBio(String bio) {
        this.bio = bio;
    }
}
