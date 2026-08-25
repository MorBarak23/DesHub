package com.desHub.desHub.auth;

import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.springframework.core.annotation.Order;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ModelAttribute;

/*
 * Global ControllerAdvice that publishes ONE extra model attribute to every
 * controller-rendered view: currentUserAvatarFilename — the stored filename
 * of the logged-in user's avatar (or null when none / when anonymous).
 *
 * Purpose: the shared fragments/nav.html renders an avatar circle in the top
 * bar on every page. Whether it should render the real /avatar/{id} image or
 * the initial-letter placeholder depends on a field that only the User entity
 * carries (avatarStoredFilename). AppUserPrincipal is a Spring Security
 * UserDetails and is deliberately loaded ONCE at login — so it cannot be the
 * source of truth for a value that changes when the user re-uploads.
 *
 * Trade-off: one extra findById per request while the user is authenticated.
 * Acceptable for this app; if the load ever becomes measurable it can be
 * turned into a projection query returning just the filename column.
 *
 * Implementation note: the method takes Model directly and calls
 * model.addAttribute(name, value) rather than returning a value. If we
 * returned null from an @ModelAttribute-annotated method Spring would SKIP
 * adding the attribute (see ModelFactory.invokeModelAttributeMethods:
 * "if (returnValue != null)"), which would break templates that expect the
 * key to be present.
 */
@ControllerAdvice
@Order(0)
public class CurrentUserModelAdvice {

    private final UserRepository userRepository;

    // Constructor-injects the user repository for the per-request avatar lookup.
    public CurrentUserModelAdvice(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /*
     * Publishes 'currentUserAvatarFilename' (String or null) on every model
     * before the controller method runs. Anonymous users -> null. Authenticated
     * users with no avatar -> null. Authenticated users with an avatar -> the
     * stored UUID.ext filename which doubles as a cache-buster on the
     * /avatar/{id} URL.
     *
     * Wrapped in a read-only transaction so JPA does not flush during the
     * lookup even when the calling controller method is itself transactional.
     */
    @ModelAttribute
    @Transactional(readOnly = true)
    public void populateCurrentUserAvatarFilename(@AuthenticationPrincipal AppUserPrincipal principal,
                                                  Model model) {
        String filename = null;
        if (principal != null) {
            filename = userRepository.findById(principal.getId())
                    .map(User::getAvatarStoredFilename)
                    .orElse(null);
        }
        model.addAttribute("currentUserAvatarFilename", filename);
    }
}
