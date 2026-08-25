package com.desHub.desHub.project;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.auth.CustomUserDetailsService;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrlPattern;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 * Verifies the authorization chain for project creation using the REAL login
 * path (CustomUserDetailsService -> AppUserPrincipal), which the other tests
 * bypass by hand-building the principal. This is what would surface a genuine
 * AccessDeniedException on POST /project if principal.id were wrong, if a role
 * gate blocked the user, or if the owner lookup failed.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class CreateProjectAuthorizationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private CustomUserDetailsService userDetailsService;

    // The principal built at login must carry the user's real UUID, so @PreAuthorize's principal.id check can match.
    @Test
    void loadUserByUsername_populatesPrincipalIdFromDatabase() {
        User saved = userRepository.save(new User("iduser", "iduser@example.com",
                passwordEncoder.encode("StrongPass1"), Role.VISITOR));

        UserDetails details = userDetailsService.loadUserByUsername("iduser");

        AppUserPrincipal principal = assertInstanceOf(AppUserPrincipal.class, details);
        assertEquals(saved.getId(), principal.getId(),
                "principal.id must equal the persisted user's UUID");
    }

    // A real form login (even as a VISITOR) followed by POST /project must be authorized (302 to the new project), not a 403.
    @Test
    void realLoginThenCreateProject_isAuthorized() throws Exception {
        userRepository.save(new User("e2euser", "e2euser@example.com",
                passwordEncoder.encode("StrongPass1"), Role.VISITOR));

        // 1. Log in through the real form-login filter so CustomUserDetailsService builds the principal.
        MockHttpSession session = (MockHttpSession) mockMvc.perform(
                        formLogin("/login").user("e2euser").password("StrongPass1"))
                .andExpect(authenticated().withUsername("e2euser"))
                .andReturn()
                .getRequest()
                .getSession();

        // 2. Create a project in that authenticated session; a genuine AccessDeniedException would surface as 403 here.
        mockMvc.perform(post("/project")
                        .param("title", "Authorized Project")
                        .param("description", "created after a real login")
                        .session(session)
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrlPattern("/project/*"));
    }

    // The ONLY genuine AccessDeniedException path: a fully-authenticated principal whose UUID has no matching
    // users row (e.g. a session that outlived a database reset) is denied with 403 on create.
    @Test
    void authenticatedPrincipalWithNoMatchingUserRow_isForbidden() throws Exception {
        // A principal whose UUID is deliberately NOT persisted, mirroring a stale session after a DB reset.
        UUID orphanId = UUID.randomUUID();
        AppUserPrincipal orphan = new AppUserPrincipal(orphanId, "orphan", "hash",
                true, true, true, true, List.of(new SimpleGrantedAuthority("ROLE_ARTIST")));
        UsernamePasswordAuthenticationToken auth =
                new UsernamePasswordAuthenticationToken(orphan, null, orphan.getAuthorities());

        // @PreAuthorize passes (ownerUserId == principal.id), but the owner lookup misses -> AccessDeniedException -> 403.
        mockMvc.perform(post("/project")
                        .param("title", "Orphan")
                        .param("description", "principal id not in DB")
                        .with(authentication(auth))
                        .with(csrf()))
                .andExpect(status().isForbidden());
    }
}
