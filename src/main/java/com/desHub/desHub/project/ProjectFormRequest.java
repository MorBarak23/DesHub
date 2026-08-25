package com.desHub.desHub.project;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/*
 * Form DTO used for both creating and updating a Project.
 *
 * Using a dedicated DTO (rather than the Project entity) prevents mass-assignment
 * attacks: a malicious form could otherwise try to POST 'owner' or 'createdAt'
 * and have those values overwrite trusted server-side fields. The DTO carries
 * ONLY the two fields the user is permitted to edit.
 */
public class ProjectFormRequest {

    // Product decision: keep project titles short so card layouts stay tidy.
    @NotBlank(message = "Title is required")
    @Size(min = 1, max = 30, message = "Title must be between 1 and 30 characters")
    private String title;

    // Description is optional; the length cap keeps card previews readable.
    // Note: the underlying Project.description column is length=1000 in the entity so pre-existing rows
    // are not truncated by this DTO change; validation is the enforcement point for new / updated content.
    @Size(max = 200, message = "Description must be at most 200 characters")
    private String description;

    // Default constructor required by Spring MVC to bind form fields into this object.
    public ProjectFormRequest() {
    }

    // Returns the submitted title.
    public String getTitle() {
        return title;
    }

    // Sets the submitted title; called by Spring during form binding.
    public void setTitle(String title) {
        this.title = title;
    }

    // Returns the submitted description, or null when omitted.
    public String getDescription() {
        return description;
    }

    // Sets the submitted description; called by Spring during form binding.
    public void setDescription(String description) {
        this.description = description;
    }
}
