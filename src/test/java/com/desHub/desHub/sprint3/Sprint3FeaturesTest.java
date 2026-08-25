package com.desHub.desHub.sprint3;

import com.desHub.desHub.auth.AppUserPrincipal;
import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.multipart;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.model;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

import org.hamcrest.Matchers;

/*
 * Regression tests for Sprint 3 features:
 *  - POST /settings/password         changes the hash when the current password is correct.
 *  - POST /settings/password         leaves the hash intact when the current password is wrong.
 *  - POST /settings/avatar           populates avatarStoredFilename + avatarContentType on the user row.
 *  - GET  /avatar/{userId}           publicly serves the stored image bytes with the right headers.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class Sprint3FeaturesTest {

    // Minimal valid 1x1 PNG (magic bytes + IHDR + IDAT + IEND); Tika detects it as image/png from the signature.
    private static final byte[] MINIMAL_PNG = new byte[] {
            (byte)0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
            0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
            0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, (byte)0xC4,
            (byte)0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41,
            0x54, 0x78, (byte)0x9C, 0x62, 0x00, 0x01, 0x00, 0x00,
            0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, (byte)0xB4,
            0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44,
            (byte)0xAE, 0x42, 0x60, (byte)0x82
    };

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    // Builds an authentication token whose principal is our AppUserPrincipal so @PreAuthorize can read principal.id.
    private UsernamePasswordAuthenticationToken authFor(User user) {
        AppUserPrincipal principal = new AppUserPrincipal(
                user.getId(), user.getUsername(), user.getPasswordHash(),
                true, true, true, true,
                List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name())));
        return new UsernamePasswordAuthenticationToken(principal, null, principal.getAuthorities());
    }

    // A valid password change must replace the stored Argon2 hash so the old password no longer matches.
    @Test
    void changePassword_replacesHash_whenCurrentPasswordIsCorrect() throws Exception {
        User user = userRepository.save(new User("pwd1", "pwd1@example.com",
                passwordEncoder.encode("OldPass1"), Role.ARTIST));

        mockMvc.perform(post("/settings/password")
                        .param("currentPassword", "OldPass1")
                        .param("newPassword", "NewStrong2")
                        .param("confirmNewPassword", "NewStrong2")
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"));

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertTrue(passwordEncoder.matches("NewStrong2", reloaded.getPasswordHash()),
                "New password should verify against the freshly stored hash");
        assertFalse(passwordEncoder.matches("OldPass1", reloaded.getPasswordHash()),
                "Old password must no longer verify");
    }

    // Wrong current-password submission must leave the stored hash exactly as it was.
    @Test
    void changePassword_leavesHashIntact_whenCurrentPasswordIsWrong() throws Exception {
        User user = userRepository.save(new User("pwd2", "pwd2@example.com",
                passwordEncoder.encode("RealPass1"), Role.ARTIST));
        String originalHash = user.getPasswordHash();

        mockMvc.perform(post("/settings/password")
                        .param("currentPassword", "WrongPass1")
                        .param("newPassword", "NewStrong2")
                        .param("confirmNewPassword", "NewStrong2")
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"));

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertEquals(originalHash, reloaded.getPasswordHash(),
                "Password hash must not change when the current password is wrong");
    }

    // GET /settings must resolve, seed all the model attributes the template consumes, and render (200).
    // Note: model().attributeExists is misleadingly named — it asserts NON-NULL, so for
    // currentUserAvatarFilename (which is legitimately null for a fresh user with no avatar) we assert
    // the null value explicitly via the two-arg matcher, which does prove the ControllerAdvice ran.
    @Test
    void settingsGet_rendersWithAllModelAttributes() throws Exception {
        User user = userRepository.save(new User("settings1", "settings1@example.com",
                passwordEncoder.encode("Pass12345"), Role.ARTIST));

        mockMvc.perform(get("/settings").with(authentication(authFor(user))))
                .andExpect(status().isOk())
                .andExpect(view().name("settings"))
                .andExpect(model().attributeExists("currentUser"))
                .andExpect(model().attributeExists("settingsProfile"))
                .andExpect(model().attributeExists("passwordChangeRequest"))
                .andExpect(model().attribute("currentUserAvatarFilename", (Object) null));
    }

    // A validation-failing password change (wrong current password) must flash openPasswordModal=true so the
    // modal auto-reopens on the redirected /settings page with inline errors — without this flag the user
    // would land on a closed settings page and get zero feedback about why the update did not go through.
    @Test
    void passwordChange_onValidationFailure_flashesOpenPasswordModal() throws Exception {
        User user = userRepository.save(new User("modalfail", "modalfail@example.com",
                passwordEncoder.encode("RealPass1"), Role.ARTIST));

        mockMvc.perform(post("/settings/password")
                        .param("currentPassword", "WrongPass1")
                        .param("newPassword", "NewStrong2")
                        .param("confirmNewPassword", "NewStrong2")
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"))
                .andExpect(flash().attribute("openPasswordModal", true))
                // The BindingResult and a fresh (empty) DTO are flashed so the modal re-opens with inline errors and empty inputs.
                .andExpect(flash().attributeExists("passwordChangeRequest"))
                .andExpect(flash().attributeExists("org.springframework.validation.BindingResult.passwordChangeRequest"));
    }

    // On a successful change the modal must NOT auto-reopen; instead the green success banner is flashed
    // onto the closed settings page.
    @Test
    void passwordChange_onSuccess_flashesGreenBanner_notOpenPasswordModal() throws Exception {
        User user = userRepository.save(new User("modalok", "modalok@example.com",
                passwordEncoder.encode("OldPass1"), Role.ARTIST));

        mockMvc.perform(post("/settings/password")
                        .param("currentPassword", "OldPass1")
                        .param("newPassword", "NewStrong2")
                        .param("confirmNewPassword", "NewStrong2")
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"))
                .andExpect(flash().attribute("passwordChangeSuccess", Matchers.notNullValue()))
                .andExpect(flash().attribute("openPasswordModal", Matchers.nullValue()));
    }

    // A PNG upload must populate the user row AND be publicly retrievable via GET /avatar/{userId}.
    @Test
    void avatarUpload_populatesUserRow_andGetAvatarServesTheBytes() throws Exception {
        User user = userRepository.save(new User("avatar1", "avatar1@example.com",
                passwordEncoder.encode("Pass12345"), Role.ARTIST));

        MockMultipartFile file = new MockMultipartFile(
                "file", "profile.png", "image/png", MINIMAL_PNG);

        mockMvc.perform(multipart("/settings/avatar")
                        .file(file)
                        .with(authentication(authFor(user)))
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/settings"));

        User reloaded = userRepository.findById(user.getId()).orElseThrow();
        assertNotNull(reloaded.getAvatarStoredFilename(),
                "avatarStoredFilename should be populated after a successful upload");
        assertEquals("image/png", reloaded.getAvatarContentType(),
                "avatarContentType should be the Tika-detected MIME");

        // Public GET endpoint returns the stored bytes with hardened headers; no authentication required.
        mockMvc.perform(get("/avatar/" + user.getId()))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", "image/png"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(content().bytes(MINIMAL_PNG));
    }
}
