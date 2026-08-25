package com.desHub.desHub.user;

import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.UUID;

/*
 * Serves user avatar images. Deliberately PUBLIC (like MediaController.serve
 * for project media): profile pages are public, so their avatars must be too.
 *
 * The URL scheme is /avatar/{userId} — clients construct it directly from a
 * user id and append the stored filename as a cache-buster query parameter
 * (?v=<filename>) so browsers refetch the image the moment it changes.
 *
 * Response hardening:
 *   - Content-Type is the SERVER-detected MIME stored on the user row,
 *     never anything the client claims.
 *   - X-Content-Type-Options: nosniff blocks the browser from overriding
 *     the declared Content-Type.
 *   - Content-Disposition: inline lets the browser render the image
 *     directly.
 *   - Cache-Control: 1 hour public max-age balances CDN-friendliness with
 *     the risk of a cache-buster miss briefly showing an outdated image.
 */
@Controller
public class AvatarController {

    private final UserRepository userRepository;
    private final AvatarStorageService avatarStorageService;

    // Constructor-injects the user repository and the disk-facing storage service.
    public AvatarController(UserRepository userRepository, AvatarStorageService avatarStorageService) {
        this.userRepository = userRepository;
        this.avatarStorageService = avatarStorageService;
    }

    /*
     * Streams the current avatar image for the given user. Returns 404 when
     * the user does not exist OR when the user has no avatar set — templates
     * are expected to render the initial-letter placeholder in that case
     * and NOT hit this endpoint at all, so a 404 here is a UI bug worth
     * surfacing rather than silently substituting a placeholder image.
     */
    @GetMapping("/avatar/{userId}")
    @Transactional(readOnly = true)
    public ResponseEntity<Resource> serve(@PathVariable("userId") UUID userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "User not found"));

        String storedFilename = user.getAvatarStoredFilename();
        String contentType = user.getAvatarContentType();
        if (storedFilename == null || storedFilename.isBlank() || contentType == null) {
            throw new ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND, "Avatar not set");
        }

        Resource resource = avatarStorageService.loadAsResource(storedFilename);

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.parseMediaType(contentType));
        headers.setCacheControl(CacheControl.maxAge(Duration.ofHours(1)).cachePublic());
        headers.add(HttpHeaders.CONTENT_DISPOSITION, "inline");
        headers.add("X-Content-Type-Options", "nosniff");

        return ResponseEntity.ok().headers(headers).body(resource);
    }
}
