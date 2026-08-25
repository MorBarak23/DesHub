package com.desHub.desHub.project;

/*
 * Thrown by ProjectService when the requested project does not exist.
 *
 * Marked with the Spring MVC ResponseStatus(404) so the framework
 * translates it into a 404 Not Found response automatically when raised
 * from a controller without explicit handling.
 */
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.NOT_FOUND)
public class ProjectNotFoundException extends RuntimeException {

    // Builds a ProjectNotFoundException with the supplied human-readable message.
    public ProjectNotFoundException(String message) {
        super(message);
    }
}
