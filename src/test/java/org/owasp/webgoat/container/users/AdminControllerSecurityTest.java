package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.Locale;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.i18n.Language;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/** Negative security tests for GET /service/admin/users/{username}. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  private static final String ENDPOINT = "/service/admin/users/{username}";

  @Autowired private WebApplicationContext wac;
  @MockitoBean private Language language;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  private final WebGoatUser regularUser =
      new WebGoatUser("regularuser", "password", WebGoatUser.ROLE_USER);
  private final WebGoatUser adminUser =
      new WebGoatUser("adminuser", "password", WebGoatUser.ROLE_ADMIN);

  @BeforeEach
  void setUp() {
    when(language.getLocale()).thenReturn(Locale.getDefault());
    // springSecurity() makes the requests go through the real security rules
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  /** 1. AUTHENTICATION: someone who is not logged in must be rejected (401). */
  @Test
  void notLoggedIn_isRejectedWith401() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, "nosuchuser").header("X-Requested-With", "XMLHttpRequest"))
        .andExpect(status().isUnauthorized());
  }

  /** 2. AUTHORIZATION: a logged-in user without the admin role must be rejected (403). */
  @Test
  void regularUser_isForbiddenWith403() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, "nosuchuser").with(user(regularUser)))
        .andExpect(status().isForbidden());
  }

  /** 3. INPUT VALIDATION: a malicious-looking username must be rejected (400). */
  @Test
  void invalidUsername_isRejectedWith400() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, "admin' OR '1'='1").with(user(adminUser)))
        .andExpect(status().isBadRequest());
  }

  /** 4. ERROR HANDLING: an unknown user gives a clean 404, with no crash or internal details. */
  @Test
  void unknownUser_returnsClean404() throws Exception {
    mockMvc
        .perform(get(ENDPOINT, "nosuchuser").with(user(adminUser)))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("Exception"))));
  }
}