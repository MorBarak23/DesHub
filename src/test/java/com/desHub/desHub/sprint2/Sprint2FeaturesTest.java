package com.desHub.desHub.sprint2;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.project.MediaKind;
import com.desHub.desHub.project.Project;
import com.desHub.desHub.project.ProjectMedia;
import com.desHub.desHub.project.ProjectMediaRepository;
import com.desHub.desHub.project.ProjectRepository;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 * Regression tests for Sprint 2 features:
 *  - POST /profile/bio            updates the authenticated user's bio.
 *  - Bio validation over 1000 chars redirects back to the profile with the DTO reflashed.
 *  - POST /project/{id}/media/{mediaId}/set-thumbnail assigns an IMAGE as the cover.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Sprint2FeaturesTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private ProjectRepository projectRepository;

    @Autowired
    private ProjectMediaRepository mediaRepository;

    // Builds an authentication token whose principal is our AppUserPrincipal so @PreAuthorize can read principal.id.
    private UsernamePasswordAuthenticationToken authFor(User user) {
        AppUserPrincipal principal = new AppUserPrincipal(
                user.getId(), user.getUsername(), user.getPasswordHash(),
                true, true, true, true,
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())));
        return new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    }

    // POSTing a valid bio must persist the trimmed value on the authenticated user.
    @Test
    void bioUpdate_persistsTrimmedValueOnAuthenticatedUser() throws Exception {
        User user = userRepository.save(new User("bioartist", "bioartist@example.com", "hash", Role.ARTIST));

        mockMvc.perform(post("/profile/bio")
                        .param("bio", "  Illustrator based in Berlin.  ")
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/profile/bioartist"));

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertEquals("Illustrator based in Berlin.", reloaded.getBio(),
                "Bio should be persisted trimmed on the authenticated user");
    }

    // A bio longer than the DTO size cap must NOT persist and must redirect back to the profile. The
    // exact value tracks whatever cap BioUpdateRequest enforces today (currently @Size(max=1000)).
    @Test
    void bioUpdate_overSizeCap_isRejectedAndDoesNotPersist() throws Exception {
        User user = userRepository.save(new User("biotoo", "biotoo@example.com", "hash", Role.ARTIST));
        String tooLong = "x".repeat(1001);

        mockMvc.perform(post("/profile/bio")
                        .param("bio", tooLong)
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/profile/biotoo"));

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertNull(reloaded.getBio(), "Bio must remain null when validation rejects the input");
    }

    // POSTing set-thumbnail on an IMAGE media the caller owns must set project.thumbnailMediaId.
    @Test
    void setAsThumbnail_assignsImageAsProjectCover() throws Exception {
        User owner = userRepository.save(new User("thumbowner", "thumb@example.com", "hash", Role.ARTIST));
        Project project = projectRepository.save(new Project("My Project", "Sprint 2 test", owner));
        ProjectMedia image = mediaRepository.save(new ProjectMedia(
                project, "stored.png", "photo.png", "image/png", MediaKind.IMAGE, 1234L));

        assertNull(project.getThumbnailMediaId(), "Project starts with no thumbnail set");

        mockMvc.perform(post("/project/" + project.getId() + "/media/" + image.getId() + "/set-thumbnail")
                        .with(authentication(authFor(owner)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/project/" + project.getId()));

        Project reloaded = projectRepository.findById(project.getId()).orElseThrow();
        assertNotNull(reloaded.getThumbnailMediaId(), "Thumbnail should be assigned after the POST");
        assertEquals(image.getId(), reloaded.getThumbnailMediaId(), "Thumbnail should point at the chosen image");
    }
}
