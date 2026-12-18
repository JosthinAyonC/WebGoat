/*
 * SPDX-FileCopyrightText: Copyright © 2026 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.container.users;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.owasp.webgoat.container.WebGoat;
import org.owasp.webgoat.container.i18n.Language;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.RequestPostProcessor;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

/**
 * Pruebas negativas de seguridad para los endpoints de administracion ({@code /service/admin/**}).
 *
 * <p>Cada prueba verifica que el sistema RECHAZA lo que debe rechazar:
 *
 * <ul>
 *   <li>Autenticacion: sin sesion, la peticion no llega al controlador.
 *   <li>Autorizacion: un usuario sin rol WEBGOAT_ADMIN no invoca funciones de administracion.
 *   <li>Validacion de entradas: valores maliciosos o invalidos no devuelven datos ni errores 500.
 *   <li>Manejo de errores: la respuesta de error no expone excepciones ni detalles internos.
 * </ul>
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.MOCK, classes = WebGoat.class)
@TestPropertySource(
    locations = {
      "classpath:/application-webgoat.properties",
      "classpath:/application-webgoat-test.properties"
    })
class AdminControllerSecurityTest {

  @Autowired private WebApplicationContext wac;
  @MockitoBean private Language language;
  @MockitoBean private ClientRegistrationRepository clientRegistrationRepository;

  private MockMvc mockMvc;

  @BeforeEach
  void setUp() {
    // springSecurity() aplica la cadena de filtros real de WebSecurityConfig.
    mockMvc = MockMvcBuilders.webAppContextSetup(wac).apply(springSecurity()).build();
  }

  private static RequestPostProcessor usuario(String rol) {
    WebGoatUser principal = new WebGoatUser("prueba-" + rol, "password", rol);
    return authentication(
        UsernamePasswordAuthenticationToken.authenticated(
            principal, "password", principal.getAuthorities()));
  }

  /** Autenticacion: una peticion sin sesion se rechaza y se redirige al login. */
  @Test
  void peticionSinAutenticarEsRechazada() throws Exception {
    mockMvc
        .perform(get("/service/admin/users"))
        .andExpect(status().is3xxRedirection());
  }

  /** Autorizacion: un usuario normal no puede listar usuarios (funcion de administracion). */
  @Test
  void usuarioSinRolAdminNoPuedeListarUsuarios() throws Exception {
    mockMvc
        .perform(get("/service/admin/users").with(usuario(WebGoatUser.ROLE_USER)))
        .andExpect(status().isForbidden());
  }

  /** Validacion de entradas: valores maliciosos o invalidos se rechazan y no devuelven datos. */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "' OR '1'='1",
        "<script>alert(1)</script>",
        "admin; DROP TABLE users",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
      })
  void usernameInvalidoEsRechazado(String username) throws Exception {
    mockMvc
        .perform(
            get("/service/admin/users/{username}", username)
                .with(usuario(WebGoatUser.ROLE_ADMIN)))
        // 400 si el firewall de Spring Security la bloquea antes del controlador, 404 si llega
        // al controlador y no coincide con ningun usuario. En ambos casos no se devuelven datos.
        .andExpect(status().is4xxClientError());
  }

  /** Manejo de errores: el error por usuario inexistente no expone la excepcion ni su mensaje. */
  @Test
  void errorNoExponeDetallesInternos() throws Exception {
    mockMvc
        .perform(
            post("/service/admin/users/{username}/reset-password", "usuario-inexistente")
                .with(usuario(WebGoatUser.ROLE_ADMIN)))
        .andExpect(status().isNotFound())
        .andExpect(content().string(not(containsString("UsernameNotFoundException"))))
        .andExpect(content().string(not(containsString("User not found"))));
  }
}
