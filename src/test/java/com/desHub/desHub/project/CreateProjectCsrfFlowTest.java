package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import jakarta.servlet.http.Cookie;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 * Reproduces the REAL browser CSRF flow for the create-project form, without
 * the .with(csrf()) shortcut used elsewhere. It renders the profile page,
 * extracts the hidden _csrf token that Thymeleaf injected, then POSTs /project
 * with that token plus the XSRF-TOKEN cookie. This is the definitive check of
 * whether the live form submission is accepted (302) or blocked (403).
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class CreateProjectCsrfFlowTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    // Builds an authentication token whose principal is our AppUserPrincipal, so @PreAuthorize can read principal.id.
    private UsernamePasswordAuthenticationToken authFor(User user) {
        AppUserPrincipal principal = new AppUserPrincipal(
                user.getId(), user.getUsername(), user.getPasswordHash(),
                true, true, true, true,
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())));
        return new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    }

    // The rendered create-project form must carry a hidden _csrf field, and a POST using that real token must be accepted.
    @Test
    void profileFormInjectsCsrf_andRealTokenPostIsAccepted() throws Exception {
        User artist = userRepository.save(new User("csrfartist", "csrf@example.com", "hash", Role.ARTIST));
        UsernamePasswordAuthenticationToken auth = authFor(artist);

        // 1. Render the profile page exactly as the browser would receive it.
        MvcResult page = mockMvc.perform(get("/profile/" + artist.getUsername()).with(authentication(auth)))
                .andExpect(status().isOk())
                .andReturn();
        String html = page.getResponse().getContentAsString();
        Cookie xsrf = page.getResponse().getCookie("XSRF-TOKEN");

        // 2. Prove Thymeleaf injected the hidden _csrf field into the form.
        assertTrue(html.contains("name=\"_csrf\""),
                "The create-project form should contain a hidden _csrf field");

        Matcher matcher = Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\"").matcher(html);
        assertTrue(matcher.find(), "Should be able to extract the _csrf token value from the rendered form");
        String csrfToken = matcher.group(1);

        // 3. POST with the REAL token from the form (+ the XSRF-TOKEN cookie), not the .with(csrf()) shortcut.
        MockHttpServletRequestBuilder postRequest = post("/project")
                .param("title", "CSRF Real Flow")
                .param("description", "posted with a real token")
                .param("_csrf", csrfToken)
                .with(authentication(auth));
        if (xsrf != null) {
            postRequest = postRequest.cookie(xsrf);
        }

        mockMvc.perform(postRequest)
                .andExpect(status().is3xxRedirection());
    }

    // An authenticated POST carrying no CSRF token must be redirected to /login?csrf (graceful handler), never a raw 403.
    @Test
    void authenticatedPostWithoutCsrf_redirectsToLoginCsrf() throws Exception {
        User artist = userRepository.save(new User("csrffail", "csrffail@example.com", "hash", Role.ARTIST));
        UsernamePasswordAuthenticationToken auth = authFor(artist);

        MvcResult result = mockMvc.perform(post("/project")
                        .param("title", "No token")
                        .param("description", "missing csrf")
                        .with(authentication(auth)))
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String location = result.getResponse().getRedirectedUrl();
        assertTrue(location != null && location.endsWith("/login?csrf"),
                "CSRF failure should redirect to /login?csrf but was: " + location);
    }
}
