package com.desHub.desHub.config;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.net.URI;

/*
 * Application-wide exception handler for cross-cutting failures that would
 * otherwise bubble up to Spring Boot's whitelabel error page.
 *
 * Currently handles only multipart-upload failures: when Spring's
 * StandardServletMultipartResolver rejects an oversized upload it throws a
 * MaxUploadSizeExceededException BEFORE the request reaches the controller.
 * Without this advice the user would see a raw 500 / whitelabel page and the
 * "mediaUploadError" flash banner on project/view.html would never get a
 * chance to render — exactly the regression noticed during testing.
 *
 * The advice translates the failure into a flash attribute the existing
 * project view template already knows how to render, then bounces the user
 * back to the page they came from via the Referer header.
 */
@ControllerAdvice
public class GlobalExceptionHandler {

    // Human-readable size cap that mirrors spring.servlet.multipart.max-file-size; kept here so the user sees the same number.
    private static final String MAX_SIZE_MESSAGE =
            "The uploaded file exceeds the maximum allowed size of 50MB.";

    // Generic fallback message for any other multipart-parsing failure (corrupted body, missing boundary, etc.).
    private static final String GENERIC_MULTIPART_MESSAGE =
            "We could not process the uploaded file. Please try again.";

    /*
     * Handles the specific "file too large" case.
     * Spring throws MaxUploadSizeExceededException from the multipart resolver
     * the moment the request body exceeds spring.servlet.multipart.max-file-size
     * (50MB) or max-request-size (60MB). Catch it here, attach a flash
     * attribute the project view template already renders as a red banner,
     * and bounce the user back to the originating page.
     */
    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public String handleMaxUploadSize(MaxUploadSizeExceededException ex,
                                      HttpServletRequest request,
                                      RedirectAttributes redirectAttributes) {
        redirectAttributes.addFlashAttribute("mediaUploadError", MAX_SIZE_MESSAGE);
        return "redirect:" + resolveSafeRedirectPath(request.getHeader("Referer"));
    }

    /*
     * Catch-all for any other multipart parsing failure that is NOT the size
     * cap (corrupted body, missing boundary, premature EOF, ...). Declared
     * separately from the size handler so the more specific subclass wins
     * dispatch when applicable; this fallback only fires for the broader
     * MultipartException superclass.
     */
    @ExceptionHandler(MultipartException.class)
    public String handleMultipart(MultipartException ex,
                                  HttpServletRequest request,
                                  RedirectAttributes redirectAttributes) {
        redirectAttributes.addFlashAttribute("mediaUploadError", GENERIC_MULTIPART_MESSAGE);
        return "redirect:" + resolveSafeRedirectPath(request.getHeader("Referer"));
    }

    /*
     * Extracts ONLY the path portion of the Referer header before using it as
     * a redirect target. This is a deliberate open-redirect defence: even if
     * an attacker tricks a user into POSTing from a phishing site whose
     * Referer is https://evil.example.com/project/123, we strip the host and
     * scheme and redirect to /project/123 on OUR origin — never theirs.
     *
     * Returns "/" when the Referer is missing, blank, or malformed.
     */
    private String resolveSafeRedirectPath(String referer) {
        if (referer == null || referer.isBlank()) {
            return "/";
        }
        try {
            URI uri = URI.create(referer);
            String path = uri.getRawPath();
            if (path == null || path.isBlank()) {
                return "/";
            }
            String query = uri.getRawQuery();
            return query == null || query.isBlank() ? path : path + "?" + query;
        } catch (IllegalArgumentException ex) {
            return "/";
        }
    }
}
