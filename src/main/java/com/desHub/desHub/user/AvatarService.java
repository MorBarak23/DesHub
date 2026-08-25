package com.desHub.desHub.user;

import com.desHub.desHub.auth.AppUserPrincipal;

import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.util.UUID;

/*
 * Orchestrator for avatar uploads. Same principal-derivation pattern used by
 * ProjectService.create() and UserService.updateBio():
 *
 *   - @PreAuthorize("isAuthenticated()") — no other authorization is needed
 *     because the target user id is read from the SecurityContextHolder
 *     INSIDE the method. No caller (HTTP or otherwise) can name a different
 *     user, so IDOR is impossible by construction.
 *
 * Ordering matters on re-upload:
 *   1. Store the new file on disk (may throw AvatarValidationException;
 *      nothing has changed on the user row yet, so a failed upload is a
 *      clean no-op).
 *   2. Capture the old filename (may be null).
 *   3. Update the user row with the new filename + MIME.
 *   4. Delete the old file from disk LAST — after the DB is updated so a
 *      crash between steps 3 and 4 leaves an orphan file, not a broken
 *      /avatar/{id} pointer.
 */
@Service
public class AvatarService {

    private final UserRepository userRepository;
    private final AvatarStorageService avatarStorageService;

    // Constructor-injects the user repository and the disk-facing storage service.
    public AvatarService(UserRepository userRepository, AvatarStorageService avatarStorageService) {
        this.userRepository = userRepository;
        this.avatarStorageService = avatarStorageService;
    }

    /*
     * Uploads a new avatar for the currently-authenticated user, replacing
     * any existing avatar. Delegates image validation, UUID naming, and
     * path confinement to AvatarStorageService.
     */
    @PreAuthorize("isAuthenticated()")
    @Transactional
    public void uploadForCurrentUser(MultipartFile file) {
        UUID userId = currentPrincipalId();

        User user = userRepository.findById(userId)
                .orElseThrow(() -> new AccessDeniedException("Authenticated user not found"));

        // Step 1: run the storage pipeline first. If it throws AvatarValidationException the user row is untouched.
        AvatarStorageService.StoredAvatar stored = avatarStorageService.store(file);

        // Step 2: capture the previous filename so we can remove its bytes from disk after the DB is updated.
        String previousFilename = user.getAvatarStoredFilename();

        // Step 3: update the user row with the new pointer + MIME; JPA dirty-checking flushes the UPDATE at commit.
        user.setAvatarStoredFilename(stored.storedFilename());
        user.setAvatarContentType(stored.contentType());

        // Step 4: delete the old on-disk file LAST. If this fails the orphan is tolerable; the row is already correct.
        if (previousFilename != null && !previousFilename.isBlank()) {
            avatarStorageService.delete(previousFilename);
        }
    }

    // Extracts the current authenticated principal's UUID from Spring Security's context.
    private UUID currentPrincipalId() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !(authentication.getPrincipal() instanceof AppUserPrincipal principal)) {
            throw new AccessDeniedException("No authenticated AppUserPrincipal in the security context");
        }
        return principal.getId();
    }
}
