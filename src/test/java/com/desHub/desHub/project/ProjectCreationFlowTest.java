package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 * End-to-end regression test for the "Create project" flow
 * (profile modal -> POST /project -> redirect -> project view).
 *
 * It reproduces the exact browser scenario a user reported as returning a
 * white-screen HTTP 404, so the flow is pinned against that regression: the
 * submission must resolve to a redirect and the redirect target must render.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ProjectCreationFlowTest {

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

    // A valid submission must 302-redirect to the new project's view page, which itself must render (200) rather than 404.
    @Test
    void validSubmission_redirectsToProjectView_andRendersWithout404() throws Exception {
        User artist = userRepository.save(new User("artistcreate", "artistcreate@example.com", "hash", Role.ARTIST));
        UsernamePasswordAuthenticationToken auth = authFor(artist);

        MvcResult result = mockMvc.perform(post("/project")
                        .param("title", "My First Project")
                        .param("description", "Sketches and notes")
                        .with(csrf())
                        .with(authentication(auth)))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("/project/*"))
                .andReturn();

        String location = result.getResponse().getRedirectedUrl();
        mockMvc.perform(get(location).with(authentication(auth)))
                .andExpect(status().isOk());
    }

    // An invalid submission (blank title) must 302-redirect back to the profile via PRG, NOT 404.
    @Test
    void invalidSubmission_redirectsBackToProfile_notNotFound() throws Exception {
        User artist = userRepository.save(new User("artistblank", "artistblank@example.com", "hash", Role.ARTIST));
        UsernamePasswordAuthenticationToken auth = authFor(artist);

        mockMvc.perform(post("/project")
                        .param("title", "")
                        .param("description", "no title provided")
                        .with(csrf())
                        .with(authentication(auth)))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/profile/artistblank"));
    }
}
