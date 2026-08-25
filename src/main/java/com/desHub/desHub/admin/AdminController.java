package com.desHub.desHub.admin;

// line for running the app: .\gradlew.bat bootRun
// url of the running enviroment: http://localhost:8080
import com.desHub.desHub.user.UserService;

import org.springframework.security.access.prepost.PreAuthorize;
import com.desHub.desHub.auth.AppUserPrincipal;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

/*
 * Read-only landing controller for the administrative area.
 *
 * Two-tier security as everywhere else:
 *   1. URL-level rule in SecurityConfig: "/admin/**" requires hasRole("ADMIN").
 *   2. Method-level @PreAuthorize on this class as defence in depth — even if
 *      a future refactor weakens the URL rule, the method annotation will keep
 *      the panel inaccessible to non-admins.
 */
@Controller
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    private final UserService userService;

    // Constructor-injects the user service used to populate the admin landing page
    // with the full user list.
    public AdminController(UserService userService) {
        this.userService = userService;
    }

    /*
     * Renders the admin landing page.
     *
     * For Phase 2 we only need to confirm RBAC routing works; the panel
     * currently shows the full user list. Phase 3 will add the UI controls
     * for promoting / demoting / deleting accounts.
     */
    @GetMapping
    public String index(Model model, @AuthenticationPrincipal AppUserPrincipal currentUser) {
        model.addAttribute("currentUser", currentUser);
        model.addAttribute("users", userService.listAll());
        return "admin/index";
    }
}
