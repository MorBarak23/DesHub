package com.desHub.desHub.home;

import com.desHub.desHub.project.ProjectResponse;
import com.desHub.desHub.project.ProjectService;
import com.desHub.desHub.user.UserResponse;
import com.desHub.desHub.user.UserService;

import com.desHub.desHub.auth.AppUserPrincipal;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

/*
 * Public-facing controller for the platform's landing page and global
 * user-search endpoint.
 *
 * Both endpoints are open to anonymous visitors (URL-level permitAll in
 * SecurityConfig). The home page personalises content for authenticated
 * users via the @AuthenticationPrincipal injection, while the search page
 * returns at most 20 case-insensitive substring matches.
 */
@Controller
public class HomeController {

    private final UserService userService;
    private final ProjectService projectService;

    // Constructor-injects the read services that supply data to the homepage and search results.
    public HomeController(UserService userService, ProjectService projectService) {
        this.userService = userService;
        this.projectService = projectService;
    }

    /*
     * Renders the platform homepage.
     *
     * Model attributes published to the view:
     *   currentUser      — the logged-in user (UserDetails) or null when anonymous,
     *                      used by the nav bar to render "My Profile" / "Sign out"
     *                      or "Sign in" / "Create account".
     *   featuredArtists  — every user holding the ARTIST role; the template can
     *                      slice / shuffle as it sees fit.
     *   recentProjects   — the 12 most-recently-created projects across the
     *                      platform, newest first.
     */
    @GetMapping("/")
    public String home(Model model, @AuthenticationPrincipal AppUserPrincipal currentUser) {
        model.addAttribute("currentUser", currentUser);
        model.addAttribute("featuredArtists", userService.listArtists());
        model.addAttribute("recentProjects", projectService.listRecent());
        return "home";
    }

    /*
     * Renders the search-results page.
     *
     * The query parameter 'q' is the case-insensitive substring to look for in
     * usernames and email addresses. A missing or blank query produces an empty
     * result list rather than dumping every account; this is enforced inside
     * UserService.search().
     */
    @GetMapping("/search")
    public String search(@RequestParam(name = "q", required = false) String query,
                         Model model,
                         @AuthenticationPrincipal AppUserPrincipal currentUser) {
        List<UserResponse> results = userService.search(query);
        model.addAttribute("currentUser", currentUser);
        model.addAttribute("query", query == null ? "" : query);
        model.addAttribute("results", results);
        return "search";
    }
}
