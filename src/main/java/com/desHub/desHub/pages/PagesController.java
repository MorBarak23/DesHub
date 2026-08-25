package com.desHub.desHub.pages;

import com.desHub.desHub.auth.AppUserPrincipal;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/*
 * Simple read-only controller for the public Terms of Use page.
 *
 *   GET /terms — public; the Terms of Use page (linked from the nav).
 *
 * The /settings endpoints moved to SettingsController when the settings page
 * grew beyond a placeholder (Sprint 3).
 */
@Controller
public class PagesController {

    // Renders the public Terms of Use page.
    @GetMapping("/terms")
    public String terms(Model model, @AuthenticationPrincipal AppUserPrincipal currentUser) {
        model.addAttribute("currentUser", currentUser);
        return "terms";
    }
}
