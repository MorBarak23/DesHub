package com.desHub.desHub.auth;

import com.desHub.desHub.user.Role;
import com.desHub.desHub.user.User;
import com.desHub.desHub.user.UserRepository;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/*
 * Verifies the "Remember me" persistent-login feature end to end: checking the
 * box on the login form must make Spring Security issue a long-lived (30-day)
 * remember-me cookie, while an unchecked login must not.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class RememberMeLoginTest {

    // 30 days in seconds; mirrors tokenValiditySeconds configured in SecurityConfig.
    private static final int THIRTY_DAYS_SECONDS = 30 * 24 * 60 * 60;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    // Logging in with remember-me checked must issue a remember-me cookie whose max-age is 30 days.
    @Test
    void loginWithRememberMe_issuesPersistentCookie() throws Exception {
        userRepository.save(new User("rememberuser", "remember@example.com",
                passwordEncoder.encode("StrongPass1"), Role.ARTIST));

        mockMvc.perform(post("/login")
                        .param("username", "rememberuser")
                        .param("password", "StrongPass1")
                        .param("remember-me", "on")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(cookie().exists("remember-me"))
                .andExpect(cookie().maxAge("remember-me", THIRTY_DAYS_SECONDS));
    }

    // Logging in WITHOUT remember-me must not issue the persistent cookie.
    @Test
    void loginWithoutRememberMe_issuesNoPersistentCookie() throws Exception {
        userRepository.save(new User("norememberuser", "noremember@example.com",
                passwordEncoder.encode("StrongPass1"), Role.ARTIST));

        mockMvc.perform(post("/login")
                        .param("username", "norememberuser")
                        .param("password", "StrongPass1")
                        .with(csrf()))
                .andExpect(status().is3xxRedirection())
                .andExpect(cookie().doesNotExist("remember-me"));
    }
}
