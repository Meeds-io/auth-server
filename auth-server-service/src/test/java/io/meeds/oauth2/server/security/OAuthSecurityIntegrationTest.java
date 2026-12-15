/**
 * This file is part of the Meeds project (https://meeds.io/).
 *
 * Copyright (C) 2020 - 2026 Meeds Association contact@meeds.io
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 3 of the License, or (at your option) any later version.
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program; if not, write to the Free Software Foundation,
 * Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301, USA.
 */
package io.meeds.oauth2.server.security;

import static io.meeds.oauth2.server.configuration.OAuthSecurityConfiguration.CONSENT_URL;
import static io.meeds.oauth2.server.configuration.OAuthSecurityConfiguration.LOGIN_URL;
import static io.meeds.oauth2.server.configuration.OAuthSecurityConfiguration.REGISTER_URL;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_CREATED;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_USED;
import static io.meeds.oauth2.server.util.Utils.OFFLINE_ACCESS_SCOPE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.junit.Assert.assertNotNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.springframework.http.HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CONTENT_TYPE;
import static org.springframework.http.HttpHeaders.ORIGIN;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED_VALUE;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;

import org.apache.commons.lang3.StringUtils;
import org.gatein.wci.ServletContainer;
import org.gatein.wci.ServletContainerFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.RequestPostProcessor;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;

import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import org.exoplatform.container.ExoContainerContext;
import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.listener.Event;
import org.exoplatform.services.listener.Listener;
import org.exoplatform.services.listener.ListenerService;
import org.exoplatform.web.UserSessionGuard;

import io.meeds.commons.http.HostResolver;
import io.meeds.commons.http.SafeHttpFetcher;
import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.plugin.OAuthCimdClientConverter;
import io.meeds.oauth2.server.plugin.OAuthCimdClientResolver;
import io.meeds.oauth2.server.service.OAuthClientService;
import io.meeds.oauth2.server.service.OAuthSettingService;
import io.meeds.oauth2.server.service.OAuthTokenService;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;
import io.meeds.oauth2.server.util.Utils;
import io.meeds.oauth2.server.web.OAuthPortalPreAuthenticatedFilter;
import io.meeds.oauth2.server.web.OAuthSessionRevocationFilter;
import io.meeds.portal.security.model.SignInTime;
import io.meeds.portal.security.util.SignInTimeUtils;
import io.meeds.web.security.model.SessionRevocation;
import io.meeds.web.security.storage.SessionRevocationStorage;

import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;

@AutoConfigureMockMvc
@DisplayName("OAuth2 security integration suite")
class OAuthSecurityIntegrationTest extends OAuthServiceIntegrationTestSupport {

  private static final String               USERNAME                         = "root";

  private static final String               USERS_ROLE                       = "users";

  private static final String               NO_PASSWORD                      = "N/A";

  private static final String               ACCESS_TOKEN_PATH                = "$.access_token";

  private static final String               AS_METADATA_ENDPOINT             = "/.well-known/oauth-authorization-server";

  private static final String               OIDC_METADATA_ENDPOINT           = "/.well-known/openid-configuration";

  private static final String               AUTHORIZE_ENDPOINT               = "/oauth2/authorize";

  private static final String               TOKEN_ENDPOINT                   = "/oauth2/token";

  private static final String               INTROSPECTION_ENDPOINT           = "/oauth2/introspect";

  private static final String               JWKS_ENDPOINT                    = "/oauth2/jwks";

  private static final String               CLIENT_ORIGIN                    = "https://client.com";

  private static final String               REDIRECT_URI                     = CLIENT_ORIGIN + "/callback";

  private static final String               CODE_CHALLENGE_METHOD_PARAM      = "code_challenge_method";

  private static final String               CODE_CHALLENGE_PARAM             = "code_challenge";

  private static final String               STATE_PARAM                      = "state";

  private static final String               REDIRECT_URI_PARAM               = "redirect_uri";

  private static final String               CLIENT_ID_PARAM                  = "client_id";

  private static final String               RESPONSE_TYPE_PARAM              = "response_type";

  private static final String               SCOPE_PARAM                      = "scope";

  private static final String               TOKEN_ENDPOINT_AUTH_METHOD_PARAM = "token_endpoint_auth_method";

  private static final String               RESPONSE_TYPES_PARAM             = "response_types";

  private static final String               GRANT_TYPES_PARAM                = "grant_types";

  private static final String               REDIRECT_URIS_PARAM              = "redirect_uris";

  private static final String               CLIENT_NAME_PARAM                = "client_name";

  private static final String               RESOURCE_PARAM                   = "resource";

  private static final String               GRANT_TYPE_PARAM                 = "grant_type";

  private static final String               TOKEN_PARAM                      = "token";

  private static final String               CODE_VERIFIER_PARAM              = "code_verifier";

  private static final String               OPENID_AND_OFFLINE_ACCESS_PARAM  = "%s %s".formatted(OidcScopes.OPENID,
                                                                                                 OFFLINE_ACCESS_SCOPE);

  private static final String               REFRESH_TOKEN_PATH               = "refresh_token";

  private static final String               ERROR_PATH                       = "$.error";

  private static final String               TOKEN_TYPE_PATH                  = "$.token_type";

  private static final String               ACTIVE_PATH                      = "$.active";

  private static final String               CLIENT_ID_PATH                   = "$.client_id";

  private static final String               SCOPE_PATH                       = "$.scope";

  private static final String               CODE_VERIFIER                    = UUID.randomUUID().toString();

  private static final String               CLIENT_SECRET_VALUE              = "secret";

  private static final String               BEARER_VALUE                     = "Bearer";

  private static final String               INVALID_TOKEN_ERROR              = "invalid_token";

  private static final int                  DCR_LIMIT_REQUESTS               = 10;

  private static final String               TOKEN_EXCHANGE_GRANT             = AuthorizationGrantType.TOKEN_EXCHANGE.getValue();

  private static final String               SUBJECT_TOKEN_TYPE_VALUE         = "urn:ietf:params:oauth:token-type:access_token";

  private static final String               CLIENT_ASSERTION_TYPE_VALUE      = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

  private static final String               GRANT_TYPES_PATH                 = "$.grant_types";

  private static final String               CIMD_HOST                        = "client.example.org";

  private final ObjectMapper                objectMapper                     = new ObjectMapper();

  @Autowired
  private OAuthSettingService               oAuthSettingService;

  @Autowired
  private OAuthClientService                oAuthClientService;

  @Autowired
  private RegisteredClientRepository        registeredClientRepository;

  @Autowired
  private OAuthCimdClientConverter          cimdClientConverter;

  @Autowired
  private OAuthTokenService                 oAuthTokenService;

  @Autowired
  private OAuth2AuthorizationConsentService authorizationConsentService;

  @Autowired
  private OAuth2AuthorizationService        authorizationService;

  @Autowired
  private OAuthTokenDao                     tokenDao;

  @Autowired
  private ListenerService                   listenerService;

  @Autowired
  private PasswordEncoder                   passwordEncoder;

  @Autowired
  private List<SecurityFilterChain>         securityFilterChains;

  @Autowired
  private ApplicationContext                applicationContext;

  @Autowired
  private MockMvc                           mvc;

  @BeforeEach
  @Override
  protected void setUp() {
    begin();
    seedSecuritySettings();
  }

  @Test
  @DisplayName("DCR accepts valid public client registration")
  void dcrAcceptsValidPublicClientRegistration() throws Exception {
    MvcResult result = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                     .content(toJson(dcrRegistration(List.of(REDIRECT_URI),
                                                                                     List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))))
                          .andExpect(status().isCreated())
                          .andExpect(jsonPath(CLIENT_ID_PATH).isNotEmpty())
                          .andExpect(jsonPath("$.redirect_uris[0]").value(REDIRECT_URI))
                          .andExpect(jsonPath("$.token_endpoint_auth_method").value("none"))
                          .andReturn();
    JsonNode body = objectMapper.readTree(result.getResponse().getContentAsString());
    assertThat(oAuthClientService.getClient(body.path(CLIENT_ID_PARAM).asString(), true)).isNotNull();
  }

  @Test
  @DisplayName("DCR rejects invalid redirect URI")
  void dcrRejectsInvalidRedirectUri() throws Exception {
    String redirectUri = CLIENT_ORIGIN + ".evil.com/callback";
    mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                  .content(toJson(dcrRegistration(List.of(redirectUri),
                                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))))
       .andExpect(status().isUnauthorized())
       .andExpect(jsonPath(ERROR_PATH).value(INVALID_TOKEN_ERROR));
  }

  @Test
  @DisplayName("Authorization-server metadata exposes DCR and CIMD support")
  void metadataExposesRegistrationAndCimdSupport() throws Exception {
    mvc.perform(get(AS_METADATA_ENDPOINT))
       .andExpect(status().isOk())
       .andExpect(header().string(CONTENT_TYPE, containsString(APPLICATION_JSON.toString())))
       .andExpect(jsonPath("$.issuer").value(issuerUrl()))
       .andExpect(jsonPath("$.registration_endpoint").value(issuerUrl() + REGISTER_URL))
       .andExpect(jsonPath("$.client_id_metadata_document_supported").value(true))
       .andExpect(jsonPath("$.authorization_endpoint").value(issuerUrl() + AUTHORIZE_ENDPOINT))
       .andExpect(jsonPath("$.token_endpoint").value(issuerUrl() + TOKEN_ENDPOINT))
       .andExpect(jsonPath("$.jwks_uri").value(issuerUrl() + JWKS_ENDPOINT));
  }

  @Test
  @DisplayName("OIDC discovery metadata does not expose internal URLs")
  void oidcMetadataDoesNotExposeInternalUrls() throws Exception {
    MvcResult result = mvc.perform(get(OIDC_METADATA_ENDPOINT))
                          .andExpect(status().isOk())
                          .andReturn();
    JsonNode metadata = objectMapper.readTree(result.getResponse().getContentAsString());

    assertThat(metadata.path("issuer").asString()).isEqualTo(issuerUrl());
    assertThat(metadata.path("jwks_uri").asString()).startsWith(issuerUrl());
    assertThat(metadata.toString()).doesNotContain("localhost", "127.0.0.1", "0.0.0.0", "file:");
  }

  @Test
  @DisplayName("Authorization endpoint rejects redirect URI bypass matrix")
  void authorizationEndpointRejectsRedirectBypassMatrix() throws Exception {
    RegisteredClient client = publicClient("registered-client-%s".formatted(UUID.randomUUID()), REDIRECT_URI);
    oAuthClientService.createClient(client);

    List<String> bypassCandidates = List.of(CLIENT_ORIGIN + ".evil.com/callback",
                                            CLIENT_ORIGIN + "@evil.com/callback",
                                            CLIENT_ORIGIN + "/callback/../evil",
                                            CLIENT_ORIGIN + "/callback%2f..%2fevil",
                                            CLIENT_ORIGIN + ":444/callback",
                                            CLIENT_ORIGIN + "/callback#fragment");

    for (String redirectUri : bypassCandidates) {
      mvc.perform(get(AUTHORIZE_ENDPOINT).param(RESPONSE_TYPE_PARAM, "code")
                                         .param(CLIENT_ID_PARAM, client.getClientId())
                                         .param(REDIRECT_URI_PARAM, redirectUri)
                                         .param(SCOPE_PARAM, OidcScopes.OPENID)
                                         .param(STATE_PARAM, getRandomState())
                                         .param(CODE_CHALLENGE_PARAM, "abcdefghijklmnopqrstuvwxyz012345678901234567890123456789")
                                         .param(CODE_CHALLENGE_METHOD_PARAM, "S256"))
         .andExpect(status().isBadRequest())
         .andExpect(header().doesNotExist(HttpHeaders.LOCATION));
    }
  }

  @Test
  @DisplayName("CORS rejects origin prefix/suffix/default-port bypasses")
  void corsRejectsOriginBypassVariants() throws Exception {
    for (String origin : List.of(CLIENT_ORIGIN + ".evil.com",
                                 CLIENT_ORIGIN + ":443",
                                 CLIENT_ORIGIN + "/",
                                 // truncation of the allowed host: a bare prefix match on the
                                 // registered redirect URIs would let it through
                                 CLIENT_ORIGIN.substring(0, CLIENT_ORIGIN.length() - 1),
                                 "https://client")) {
      mvc.perform(options(TOKEN_ENDPOINT).header(ORIGIN, origin)
                                         .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST"))
         .andExpect(header().string(ACCESS_CONTROL_ALLOW_ORIGIN, not(origin)));
    }
  }

  @Test
  @DisplayName("Client Credentials Token Uses Default Client Audience")
  void clientCredentialsTokenUsesDefaultClientAudience() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("audience-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                    .param(SCOPE_PARAM, OidcScopes.OPENID)
                                    .param(RESOURCE_PARAM, "https://evil.example"))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("JWKS endpoint exposes signing keys with stable kid values")
  void jwksEndpointExposesSigningKeys() throws Exception {
    Map<String, Object> firstResponse = getJwks();
    List<String> firstKids = kids(firstResponse);

    assertThat(firstKids).isNotEmpty();

    Map<String, Object> secondResponse = getJwks();
    List<String> secondKids = kids(secondResponse);

    assertThat(secondKids).isNotEmpty();
    assertThat(secondKids).containsAnyElementsOf(firstKids);
    assertThat(secondKids).doesNotHaveDuplicates();
  }

  @Test
  @DisplayName("DCR rate limiter rejects request after configured boundary")
  void dcrRateLimiterRejectsAfterConfiguredBoundary() throws Exception {
    for (int i = 0; i < DCR_LIMIT_REQUESTS + 2; i++) {
      int index = i;
      String redirectUri = CLIENT_ORIGIN + "/callback/rate-%s".formatted(UUID.randomUUID());
      mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                    .content(toJson(dcrRegistration(List.of(redirectUri),
                                                                    List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))))
         .andExpect(result -> {
           if (index < DCR_LIMIT_REQUESTS) {
             assertThat(result.getResponse().getStatus()).isIn(201, 401);
           } else {
             assertThat(result.getResponse().getStatus()).isEqualTo(401);
           }
         })
         .andReturn();
    }

    String redirectUri = CLIENT_ORIGIN + "/callback/rate-overflow-%s".formatted(UUID.randomUUID());
    mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                  .content(toJson(dcrRegistration(List.of(redirectUri),
                                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))))
       .andExpect(status().isUnauthorized())
       .andExpect(jsonPath(ERROR_PATH).value(INVALID_TOKEN_ERROR));
  }

  @Test
  @DisplayName("DCR normalizes client_credentials request by adding authorization_code")
  void dcrNormalizesClientCredentialsRequestByAddingAuthorizationCode() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/client-credentials-" + UUID.randomUUID();

    mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                  .content(toJson(dcrRegistration(
                                                                  List.of(redirectUri),
                                                                  List.of(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())))))
       .andExpect(status().isCreated())
       .andExpect(jsonPath("$.grant_types").value(hasItem(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())))
       .andExpect(jsonPath("$.grant_types").value(hasItem(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())));
  }

  @Test
  @DisplayName("DCR rejects multiple redirect base URIs")
  void dcrRejectsMultipleRedirectBaseUris() throws Exception {
    mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                  .content(toJson(dcrRegistration(
                                                                  List.of(REDIRECT_URI, "https://other-client.com/callback"),
                                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))))
       .andExpect(status().isUnauthorized())
       .andExpect(jsonPath(ERROR_PATH).value(INVALID_TOKEN_ERROR));
  }

  @Test
  @DisplayName("DCR accepts empty scope and applies server defaults")
  void dcrAcceptsEmptyScopeAndAppliesDefaultScopes() throws Exception {
    Map<String, Object> request = dcrRegistration(List.of(REDIRECT_URI),
                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue()));
    request.remove(SCOPE_PARAM);

    mvc.perform(post(REGISTER_URL)
                                  .contentType(APPLICATION_JSON)
                                  .content(toJson(request)))
       .andExpect(status().isCreated())
       .andExpect(jsonPath(SCOPE_PATH).value(containsString(OidcScopes.OPENID)));
  }

  @Test
  @DisplayName("Metadata exposes none token endpoint auth method")
  void metadataExposesNoneTokenEndpointAuthMethod() throws Exception {
    mvc.perform(get(AS_METADATA_ENDPOINT))
       .andExpect(status().isOk())
       .andExpect(jsonPath("$.token_endpoint_auth_methods_supported").isArray())
       .andExpect(jsonPath("$.token_endpoint_auth_methods_supported").value(hasItem("none")));
  }

  @Test
  @DisplayName("Token endpoint rejects invalid client credentials")
  void tokenEndpointRejectsInvalidClientCredentials() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("bad-secret-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    mvc.perform(post(TOKEN_ENDPOINT)
                                    .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .header(AUTHORIZATION, basic(client.getClientId(), "wrong-secret"))
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                    .param(SCOPE_PARAM, OidcScopes.OPENID))
       .andExpect(status().isUnauthorized())
       .andExpect(jsonPath(ERROR_PATH).value("invalid_client"));
  }

  @Test
  @DisplayName("Token endpoint rejects unsupported grant type")
  void tokenEndpointRejectsUnsupportedGrantType() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("unsupported-grant-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    mvc.perform(post(TOKEN_ENDPOINT)
                                    .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                    .param(GRANT_TYPE_PARAM, "password")
                                    .param("username", USERNAME)
                                    .param("password", CLIENT_SECRET_VALUE))
       .andExpect(status().isBadRequest())
       .andExpect(jsonPath(ERROR_PATH).exists());
  }

  @Test
  @DisplayName("JWKS entries expose signing use, kid, kty and alg")
  void jwksEntriesExposeRequiredPublicKeyFields() throws Exception {
    Map<String, Object> jwks = getJwks();

    @SuppressWarnings("unchecked")
    List<Map<String, Object>> keys = (List<Map<String, Object>>) jwks.get("keys");

    assertThat(keys).isNotEmpty();
    keys.forEach(key -> {
      assertThat(key).containsKeys("kid", "kty", "alg", "use");
      assertThat(key.get("use")).isEqualTo("sig");
      assertThat(key.get("kty")).isEqualTo("RSA");
    });
  }

  @Test
  @DisplayName("Settings reject invalid allowed redirect URI prefix")
  void settingsRejectInvalidAllowedRedirectUriPrefix() {
    String redirectUri = CLIENT_ORIGIN + "@evil.com/callback";
    assertThatThrownBy(() -> oAuthSettingService.addAllowedRedirectUri(redirectUri)).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  @DisplayName("Client credentials access token is opaque")
  void clientCredentialsAccessTokenIsOpaque() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("opaque-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    MvcResult result = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                       .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                                       .param(GRANT_TYPE_PARAM,
                                                              AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                                       .param(SCOPE_PARAM, OidcScopes.OPENID))
                          .andExpect(status().isOk())
                          .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
                          .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE))
                          .andReturn();

    String accessToken = objectMapper.readTree(result.getResponse().getContentAsString())
                                     .path("access_token")
                                     .asString();

    assertThat(accessToken).isNotBlank();
    String[] parts = accessToken.split("\\.");
    assertThat(parts.length).isEqualTo(1);
  }

  @Test
  @DisplayName("Introspection returns active true for valid opaque access token")
  void introspectionReturnsActiveTrueForValidOpaqueAccessToken() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("introspect-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    String token = issueClientCredentialsToken(client);
    mvc.perform(post(INTROSPECTION_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                            .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                            .param(TOKEN_PARAM, token))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACTIVE_PATH).value(true))
       .andExpect(jsonPath(CLIENT_ID_PATH).value(client.getClientId()))
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE))
       .andExpect(jsonPath(SCOPE_PATH).value(containsString(OidcScopes.OPENID)))
       .andExpect(jsonPath("$.exp").exists())
       .andExpect(jsonPath("$.iat").exists());
  }

  @Test
  @DisplayName("Introspection returns active false for removed access token")
  void introspectionInactiveAfterTokenRemoval() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("introspect-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);

    String token = issueClientCredentialsToken(client);
    oAuthTokenService.deleteTokensByClient(client.getClientId());

    mvc.perform(post(INTROSPECTION_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                            .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                            .param(TOKEN_PARAM, token))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACTIVE_PATH).value(false));
  }

  @Test
  @DisplayName("Introspection endpoint is exposed")
  void introspectionEndpointIsExposed() throws Exception {
    mvc.perform(post(INTROSPECTION_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                            .param(TOKEN_PARAM, "dummy"))
       .andExpect(status().is3xxRedirection())
       .andExpect(header().string(HttpHeaders.LOCATION, containsString(LOGIN_URL)));
  }

  @Test
  @DisplayName("Introspection returns active false for unknown token")
  void introspectionReturnsActiveFalseForUnknownToken() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("introspect-invalid-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);
    mvc.perform(post(INTROSPECTION_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                            .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                            .param(TOKEN_PARAM, "unknown-" + UUID.randomUUID()))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACTIVE_PATH).value(false));
  }

  @Test
  @DisplayName("Introspection rejects invalid client authentication")
  void introspectionRejectsInvalidClientAuth() throws Exception {
    mvc.perform(post(INTROSPECTION_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                            .header(AUTHORIZATION, basic("bad", "bad"))
                                            .param(TOKEN_PARAM, "whatever"))
       .andExpect(status().isUnauthorized());
  }

  @Test
  @DisplayName("Public client completes authorization code flow with PKCE")
  void publicClientCompletesAuthorizationCodeFlowWithPkce() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/pkce-" + UUID.randomUUID();

    RegisteredClient client = publicClient("pkce-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);

    String codeChallenge = s256(CODE_VERIFIER);
    String state = getRandomState();

    grantConsent(client, USERNAME, OidcScopes.OPENID);

    MvcResult authorizeResult = mvc.perform(get(AUTHORIZE_ENDPOINT).with(oauthUser())
                                                                   .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                                   .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                                   .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                                   .queryParam(SCOPE_PARAM, OidcScopes.OPENID)
                                                                   .queryParam(STATE_PARAM, state)
                                                                   .queryParam(CODE_CHALLENGE_PARAM, codeChallenge)
                                                                   .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                                   .andExpect(status().is3xxRedirection())
                                   .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                                   .andReturn();

    String location = authorizeResult.getResponse().getHeader(HttpHeaders.LOCATION);
    Map<String, String> query = queryParams(location);

    assertThat(query.get(STATE_PARAM)).isEqualTo(state);

    assertThat(query).containsKey("code");
    String code = query.get("code");
    assertNotNull(code);

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                    .param("code", code)
                                    .param(REDIRECT_URI_PARAM, redirectUri)
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param(CODE_VERIFIER_PARAM, CODE_VERIFIER))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("Public client consent denial redirects with access_denied and no authorization code")
  void publicClientConsentDenialReturnsAccessDeniedWithoutAuthorizationCode() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/cancel-" + UUID.randomUUID();

    RegisteredClient client = publicClient("cancel-consent-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);

    String codeChallenge = s256(CODE_VERIFIER);
    String state = getRandomState();

    MockHttpSession session = new MockHttpSession();

    MvcResult consentRedirectResult = mvc.perform(get(AUTHORIZE_ENDPOINT).session(session)
                                                                         .with(oauthUser())
                                                                         .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                                         .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                                         .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                                         .queryParam(SCOPE_PARAM,
                                                                                     StringUtils.join(client.getScopes(), " "))
                                                                         .queryParam(STATE_PARAM, state)
                                                                         .queryParam(CODE_CHALLENGE_PARAM, codeChallenge)
                                                                         .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                                         .andExpect(status().is3xxRedirection())
                                         .andExpect(header().string(HttpHeaders.LOCATION, containsString(CONSENT_URL)))
                                         .andReturn();

    String consentLocation = consentRedirectResult.getResponse().getHeader(HttpHeaders.LOCATION);
    Map<String, String> consentQuery = queryParams(consentLocation);
    String consentState = consentQuery.get(STATE_PARAM);

    assertThat(consentState).isNotBlank();
    assertThat(consentState).isNotEqualTo(state);

    MvcResult cancelResult = mvc.perform(post(AUTHORIZE_ENDPOINT).session(session)
                                                                 .with(oauthUser())
                                                                 .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                                 .param(CLIENT_ID_PARAM, client.getClientId())
                                                                 .param(STATE_PARAM, consentState))
                                .andExpect(status().is3xxRedirection())
                                .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                                .andReturn();

    String location = cancelResult.getResponse().getHeader(HttpHeaders.LOCATION);
    Map<String, String> query = queryParams(location);

    assertThat(query.get("error")).isEqualTo("access_denied");
    assertThat(query.get(STATE_PARAM)).isEqualTo(state);
    assertThat(query).doesNotContainKey("code");
  }

  @Test
  @DisplayName("Public client authorization code exchange rejects invalid PKCE verifier")
  void publicClientAuthorizationCodeExchangeRejectsInvalidPkceVerifier() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/pkce-missing-" + UUID.randomUUID();

    RegisteredClient client = publicClient("pkce-missing-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);

    grantConsent(client, USERNAME, OidcScopes.OPENID);

    String codeChallenge = s256(CODE_VERIFIER);
    String state = getRandomState();

    MvcResult result = mvc.perform(get(AUTHORIZE_ENDPOINT).with(oauthUser())
                                                          .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                          .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                          .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                          .queryParam(SCOPE_PARAM, OidcScopes.OPENID)
                                                          .queryParam(STATE_PARAM, state)
                                                          .queryParam(CODE_CHALLENGE_PARAM, codeChallenge)
                                                          .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                          .andExpect(status().is3xxRedirection())
                          .andReturn();

    String code = queryParams(result.getResponse().getHeader(HttpHeaders.LOCATION)).get("code");

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                    .param(REDIRECT_URI_PARAM, redirectUri)
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param("code", code)
                                    .param(CODE_VERIFIER_PARAM, "invalid-verifier"))
       .andExpect(status().isBadRequest())
       .andExpect(jsonPath(ERROR_PATH).exists());
  }

  @Test
  @DisplayName("Mistral DCR confidential registration returns deterministic reusable client secret")
  void mistralDcrConfidentialRegistrationReturnsDeterministicReusableClientSecret() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/mistral-" + UUID.randomUUID();

    Map<String, Object> request = dcrRegistration(List.of(redirectUri),
                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                                          AuthorizationGrantType.CLIENT_CREDENTIALS.getValue()));

    request.put(TOKEN_ENDPOINT_AUTH_METHOD_PARAM, ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue());

    MvcResult firstResult = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                          .content(toJson(request)))
                               .andExpect(status().isCreated())
                               .andExpect(jsonPath(CLIENT_ID_PATH).isNotEmpty())
                               .andExpect(jsonPath("$.client_secret").isNotEmpty())
                               .andExpect(jsonPath("$.token_endpoint_auth_method").value(ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue()))
                               .andReturn();

    JsonNode firstBody = objectMapper.readTree(firstResult.getResponse().getContentAsString());
    String clientId = firstBody.path(CLIENT_ID_PARAM).asString();
    String clientSecret = firstBody.path("client_secret").asString();

    MvcResult secondResult = mvc.perform(post(REGISTER_URL)
                                                           .contentType(APPLICATION_JSON)
                                                           .content(toJson(request)))
                                .andExpect(status().isCreated())
                                .andExpect(jsonPath(CLIENT_ID_PATH).value(clientId))
                                .andExpect(jsonPath("$.client_secret").value(clientSecret))
                                .andReturn();

    JsonNode secondBody = objectMapper.readTree(secondResult.getResponse().getContentAsString());
    assertThat(secondBody.path("client_secret").asString()).isEqualTo(clientSecret);

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .header(AUTHORIZATION, basic(clientId, clientSecret))
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                    .param(SCOPE_PARAM, OidcScopes.OPENID))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("Public client can refresh access token with client_id and no client secret")
  void publicClientCanRefreshAccessTokenWithoutClientSecret() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/refresh-" + UUID.randomUUID();

    RegisteredClient client = RegisteredClient.withId("refresh-public-client-" + UUID.randomUUID())
                                              .clientId("refresh-public-client-" + UUID.randomUUID())
                                              .clientName("Refresh public client")
                                              .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                                              .redirectUri(redirectUri)
                                              .scope(OidcScopes.OPENID)
                                              .scope(OFFLINE_ACCESS_SCOPE)
                                              .clientSettings(ClientSettings.builder()
                                                                            .requireProofKey(true)
                                                                            .requireAuthorizationConsent(true)
                                                                            .build())
                                              .tokenSettings(TokenSettings.builder()
                                                                          .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                                                                          .accessTokenTimeToLive(Duration.ofMinutes(1))
                                                                          .refreshTokenTimeToLive(Duration.ofHours(1))
                                                                          .reuseRefreshTokens(false)
                                                                          .build())
                                              .build();

    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID, OFFLINE_ACCESS_SCOPE);

    String codeChallenge = s256(CODE_VERIFIER);
    String state = getRandomState();
    MockHttpSession session = new MockHttpSession();

    MvcResult consentRedirectResult = mvc.perform(get(AUTHORIZE_ENDPOINT).session(session)
                                                                         .with(oauthUser())
                                                                         .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                                         .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                                         .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                                         .queryParam(SCOPE_PARAM, OPENID_AND_OFFLINE_ACCESS_PARAM)
                                                                         .queryParam(STATE_PARAM, state)
                                                                         .queryParam(CODE_CHALLENGE_PARAM, codeChallenge)
                                                                         .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                                         .andExpect(status().is3xxRedirection())
                                         .andExpect(header().string(HttpHeaders.LOCATION, containsString(CONSENT_URL)))
                                         .andReturn();

    String consentLocation = consentRedirectResult.getResponse().getHeader(HttpHeaders.LOCATION);
    String consentState = queryParams(consentLocation).get(STATE_PARAM);

    MvcResult authorizeResult = mvc.perform(post(AUTHORIZE_ENDPOINT).session(session)
                                                                    .with(oauthUser())
                                                                    .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                                                    .param(STATE_PARAM, consentState)
                                                                    .param(SCOPE_PARAM, OidcScopes.OPENID)
                                                                    .param(SCOPE_PARAM, OFFLINE_ACCESS_SCOPE))
                                   .andExpect(status().is3xxRedirection())
                                   .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                                   .andReturn();
    String code = queryParams(authorizeResult.getResponse().getHeader(HttpHeaders.LOCATION)).get("code");
    assertThat(code).isNotBlank();

    MvcResult tokenResult = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                            .param(GRANT_TYPE_PARAM,
                                                                   AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                                            .param("code", code)
                                                            .param(REDIRECT_URI_PARAM, redirectUri)
                                                            .param(CLIENT_ID_PARAM, client.getClientId())
                                                            .param(CODE_VERIFIER_PARAM, CODE_VERIFIER))
                               .andExpect(status().isOk())
                               .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
                               .andExpect(jsonPath("$.refresh_token").exists())
                               .andReturn();

    JsonNode tokenBody = objectMapper.readTree(tokenResult.getResponse().getContentAsString());
    String refreshToken = tokenBody.path(REFRESH_TOKEN_PATH).asString();

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.REFRESH_TOKEN.getValue())
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param(REFRESH_TOKEN_PATH, refreshToken)
                                    .param(RESOURCE_PARAM, "http://localhost:8080/mcp-server/mcp"))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("A DCR registration that lists only the token-exchange grant, with the code response type or none, is accepted with the authorization code grant")
  void dcrRegistrationListingOnlyTokenExchangeIsAcceptedWithTheAuthorizationCodeGrant() throws Exception {
    for (boolean listResponseTypes : List.of(true, false)) {
      resetSelfRegistrationRate();
      Map<String, Object> request = dcrRegistration(List.of(CLIENT_ORIGIN + "/callback/exchange-only-" + UUID.randomUUID()),
                                                    List.of(TOKEN_EXCHANGE_GRANT));
      if (!listResponseTypes) {
        request.remove(RESPONSE_TYPES_PARAM);
      }

      MvcResult registration = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                             .content(toJson(request)))
                                  .andExpect(status().isCreated())
                                  .andExpect(jsonPath(GRANT_TYPES_PATH, hasItem(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())))
                                  .andExpect(jsonPath(GRANT_TYPES_PATH, not(hasItem(TOKEN_EXCHANGE_GRANT))))
                                  .andReturn();
      String clientId = objectMapper.readTree(registration.getResponse().getContentAsString()).path(CLIENT_ID_PARAM).asString();
      assertThat(oAuthClientService.getClient(clientId, true).getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE)
                                                                                           .doesNotContain(AuthorizationGrantType.TOKEN_EXCHANGE);
    }
  }

  @Test
  @DisplayName("A DCR registration that asks for neither the authorization code grant nor the code response type is refused with the same answer, whether or not it lists the token-exchange grant")
  void dcrRegistrationWithoutTheAuthorizationCodeGrantIsRefusedTheSameWay() throws Exception {
    for (String grant : List.of(TOKEN_EXCHANGE_GRANT, AuthorizationGrantType.REFRESH_TOKEN.getValue())) {
      resetSelfRegistrationRate();
      Map<String, Object> request = dcrRegistration(List.of(CLIENT_ORIGIN + "/callback/no-code-" + UUID.randomUUID()),
                                                    List.of(grant));
      request.put(RESPONSE_TYPES_PARAM, List.of("token"));

      mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                    .content(toJson(request)))
         .andExpect(status().isUnauthorized())
         .andExpect(content().string("{\"error\":\"%s\"}".formatted(INVALID_TOKEN_ERROR)));
    }
  }

  @Test
  @DisplayName("A DCR registration that lists the token-exchange grant is accepted without it, and the token-exchange request of the client is refused as an unsupported grant type")
  void dcrConfidentialRegistrationListingTokenExchangeIsAcceptedWithoutItAndItsRequestIsRefused() throws Exception {
    resetSelfRegistrationRate();
    Map<String, Object> request = dcrRegistration(List.of(CLIENT_ORIGIN + "/callback/exchange-basic-" + UUID.randomUUID()),
                                                  List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                                          AuthorizationGrantType.CLIENT_CREDENTIALS.getValue(),
                                                          TOKEN_EXCHANGE_GRANT));
    request.put(TOKEN_ENDPOINT_AUTH_METHOD_PARAM, ClientAuthenticationMethod.CLIENT_SECRET_BASIC.getValue());

    MvcResult registration = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                           .content(toJson(request)))
                                .andExpect(status().isCreated())
                                .andExpect(jsonPath("$.client_secret").isNotEmpty())
                                .andExpect(jsonPath(GRANT_TYPES_PATH, hasItem(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())))
                                .andExpect(jsonPath(GRANT_TYPES_PATH, not(hasItem(TOKEN_EXCHANGE_GRANT))))
                                .andReturn();
    JsonNode registered = objectMapper.readTree(registration.getResponse().getContentAsString());
    String clientId = registered.path(CLIENT_ID_PARAM).asString();
    String clientSecret = registered.path("client_secret").asString();
    assertThat(oAuthClientService.getClient(clientId, true).getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE,
                                                                                                   AuthorizationGrantType.CLIENT_CREDENTIALS)
                                                                                         .doesNotContain(AuthorizationGrantType.TOKEN_EXCHANGE);

    MvcResult subject = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                        .header(AUTHORIZATION, basic(clientId, clientSecret))
                                                        .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                                        .param(SCOPE_PARAM, OidcScopes.OPENID))
                           .andExpect(status().isOk())
                           .andReturn();
    String subjectToken = objectMapper.readTree(subject.getResponse().getContentAsString()).path("access_token").asString();

    mvc.perform(tokenExchangeRequest(subjectToken).header(AUTHORIZATION, basic(clientId, clientSecret)))
       .andExpect(status().isBadRequest())
       .andExpect(jsonPath(ERROR_PATH).value(OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE));
  }

  @Test
  @DisplayName("A DCR private_key_jwt registration that lists the token-exchange grant is accepted without it, and the token-exchange request of the client is refused as an unsupported grant type")
  void dcrPrivateKeyJwtRegistrationListingTokenExchangeIsAcceptedWithoutItAndItsRequestIsRefused() throws Exception {
    resetSelfRegistrationRate();
    RSAKey key = new RSAKeyGenerator(2048).keyID("exchange-key-" + UUID.randomUUID()).generate();
    try (StubServer jwksServer = new StubServer()) {
      String jwksUri = "http://127.0.0.1:%s/jwks.json".formatted(jwksServer.port());
      jwksServer.serve("/jwks.json", new JWKSet(key.toPublicJWK()).toString());
      Map<String, Object> request = dcrRegistration(List.of(CLIENT_ORIGIN + "/callback/exchange-jwt-" + UUID.randomUUID()),
                                                    List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                                            AuthorizationGrantType.CLIENT_CREDENTIALS.getValue(),
                                                            TOKEN_EXCHANGE_GRANT));
      request.put(TOKEN_ENDPOINT_AUTH_METHOD_PARAM, ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue());
      request.put("token_endpoint_auth_signing_alg", JWSAlgorithm.RS256.getName());
      request.put("jwks_uri", jwksUri);

      MvcResult registration = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                             .content(toJson(request)))
                                  .andExpect(status().isCreated())
                                  .andExpect(jsonPath("$.token_endpoint_auth_method").value(ClientAuthenticationMethod.PRIVATE_KEY_JWT.getValue()))
                                  .andExpect(jsonPath(GRANT_TYPES_PATH, hasItem(AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())))
                                  .andExpect(jsonPath(GRANT_TYPES_PATH, not(hasItem(TOKEN_EXCHANGE_GRANT))))
                                  .andReturn();
      String clientId = objectMapper.readTree(registration.getResponse().getContentAsString()).path(CLIENT_ID_PARAM).asString();
      RegisteredClient stored = oAuthClientService.getClient(clientId, true);
      assertThat(stored.getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE,
                                                               AuthorizationGrantType.CLIENT_CREDENTIALS)
                                                     .doesNotContain(AuthorizationGrantType.TOKEN_EXCHANGE);
      assertThat(stored.getClientSettings().getJwkSetUrl()).isEqualTo(jwksUri);

      MvcResult subject = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                          .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                                          .param(SCOPE_PARAM, OidcScopes.OPENID)
                                                          .param(CLIENT_ID_PARAM, clientId)
                                                          .param(OAuth2ParameterNames.CLIENT_ASSERTION_TYPE, CLIENT_ASSERTION_TYPE_VALUE)
                                                          .param(OAuth2ParameterNames.CLIENT_ASSERTION, clientAssertion(clientId, key)))
                             .andExpect(status().isOk())
                             .andReturn();
      String subjectToken = objectMapper.readTree(subject.getResponse().getContentAsString()).path("access_token").asString();

      mvc.perform(tokenExchangeRequest(subjectToken).param(CLIENT_ID_PARAM, clientId)
                                                    .param(OAuth2ParameterNames.CLIENT_ASSERTION_TYPE, CLIENT_ASSERTION_TYPE_VALUE)
                                                    .param(OAuth2ParameterNames.CLIENT_ASSERTION, clientAssertion(clientId, key)))
         .andExpect(status().isBadRequest())
         .andExpect(jsonPath(ERROR_PATH).value(OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE));
    }
  }

  @Test
  @DisplayName("A client stored with the token-exchange grant has its token-exchange request refused as an unsupported grant type")
  void clientStoredWithTheTokenExchangeGrantHasItsRequestRefused() throws Exception {
    RegisteredClient client = RegisteredClient.from(confidentialOpaqueClient("exchange-stored-client-" + UUID.randomUUID(),
                                                                             CLIENT_SECRET_VALUE))
                                              .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                                              .build();
    registeredClientRepository.save(client);
    assertThat(registeredClientRepository.findByClientId(client.getClientId()).getAuthorizationGrantTypes()).contains(AuthorizationGrantType.TOKEN_EXCHANGE);
    String subjectToken = issueClientCredentialsToken(client);

    mvc.perform(tokenExchangeRequest(subjectToken).header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE)))
       .andExpect(status().isBadRequest())
       .andExpect(jsonPath(ERROR_PATH).value(OAuth2ErrorCodes.UNSUPPORTED_GRANT_TYPE));
  }

  @Test
  @DisplayName("A CIMD document that lists the token-exchange grant registers its client without it")
  void cimdDocumentListingTokenExchangeRegistersItsClientWithoutIt() throws Exception {
    resetSelfRegistrationRate();
    try (StubServer documents = new StubServer()) {
      String clientId = "http://%s:%s/metadata-%s".formatted(CIMD_HOST, documents.port(), UUID.randomUUID());
      Map<String, Object> document = new LinkedHashMap<>();
      document.put(CLIENT_ID_PARAM, clientId);
      document.put(CLIENT_NAME_PARAM, "CIMD exchange client");
      document.put(REDIRECT_URIS_PARAM, List.of(CLIENT_ORIGIN + "/callback/exchange-cimd-" + UUID.randomUUID()));
      document.put(GRANT_TYPES_PARAM, List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                              AuthorizationGrantType.REFRESH_TOKEN.getValue(),
                                              TOKEN_EXCHANGE_GRANT));
      document.put(RESPONSE_TYPES_PARAM, List.of("code"));
      document.put(TOKEN_ENDPOINT_AUTH_METHOD_PARAM, ClientAuthenticationMethod.NONE.getValue());
      documents.serve(URI.create(clientId).getPath(), toJson(document));
      OAuthCimdClientResolver resolver = new OAuthCimdClientResolver();
      try (SafeHttpFetcher fetcher = new SafeHttpFetcher(Utils.urlFetchPolicy(Utils.CIMD_MAX_BYTES)
                                                              .allowedSchemes(Set.of("http"))
                                                              .allowedPorts(Set.of(documents.port()))
                                                              .resolver(cimdHostResolver())
                                                              .internalAddressesAllowed(true)
                                                              .build())) {
        ReflectionTestUtils.setField(resolver, "fetcher", fetcher);

        oAuthClientService.register(cimdClientConverter.convert(resolver.resolve(clientId), Set.of()));
      }

      assertThat(oAuthClientService.getClient(clientId, true).getAuthorizationGrantTypes()).contains(AuthorizationGrantType.AUTHORIZATION_CODE,
                                                                                                     AuthorizationGrantType.REFRESH_TOKEN)
                                                                                           .doesNotContain(AuthorizationGrantType.TOKEN_EXCHANGE);
    }
  }

  @Test
  @DisplayName("A DCR client that lists the token-exchange grant completes the authorization code flow with PKCE and refreshes its access token")
  void dcrClientListingTokenExchangeCompletesTheCodeFlowAndRefreshes() throws Exception {
    resetSelfRegistrationRate();
    String redirectUri = CLIENT_ORIGIN + "/callback/exchange-refresh-" + UUID.randomUUID();
    MvcResult registration = mvc.perform(post(REGISTER_URL).contentType(APPLICATION_JSON)
                                                           .content(toJson(dcrRegistration(List.of(redirectUri),
                                                                                           List.of(AuthorizationGrantType.AUTHORIZATION_CODE.getValue(),
                                                                                                   AuthorizationGrantType.REFRESH_TOKEN.getValue(),
                                                                                                   TOKEN_EXCHANGE_GRANT)))))
                                .andExpect(status().isCreated())
                                .andExpect(jsonPath(GRANT_TYPES_PATH, hasItem(AuthorizationGrantType.REFRESH_TOKEN.getValue())))
                                .andExpect(jsonPath(GRANT_TYPES_PATH, not(hasItem(TOKEN_EXCHANGE_GRANT))))
                                .andReturn();
    RegisteredClient client = oAuthClientService.getClient(objectMapper.readTree(registration.getResponse().getContentAsString())
                                                                       .path(CLIENT_ID_PARAM)
                                                                       .asString(),
                                                           true);

    String refreshToken = issueRefreshTokenWithTheCodeFlow(client, redirectUri);

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.REFRESH_TOKEN.getValue())
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param(REFRESH_TOKEN_PATH, refreshToken))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("The server metadata does not list the token-exchange grant")
  void metadataDoesNotListTheTokenExchangeGrant() throws Exception {
    for (String endpoint : List.of(AS_METADATA_ENDPOINT, OIDC_METADATA_ENDPOINT)) {
      mvc.perform(get(endpoint))
         .andExpect(status().isOk())
         .andExpect(jsonPath("$.grant_types_supported", hasItem(AuthorizationGrantType.REFRESH_TOKEN.getValue())))
         .andExpect(jsonPath("$.grant_types_supported", not(hasItem(TOKEN_EXCHANGE_GRANT))));
    }
  }

  @Test
  @DisplayName("A revoked authorization stays revoked and its refresh is refused as invalid_grant")
  void aRevokedAuthorizationStaysRevokedOnRefresh() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/refresh-revoked-" + UUID.randomUUID();
    RegisteredClient client = RegisteredClient.withId("refresh-revoked-client-" + UUID.randomUUID())
                                              .clientId("refresh-revoked-client-" + UUID.randomUUID())
                                              .clientName("Refresh revoked client")
                                              .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                                              .redirectUri(redirectUri)
                                              .scope(OidcScopes.OPENID)
                                              .scope(OFFLINE_ACCESS_SCOPE)
                                              .clientSettings(ClientSettings.builder()
                                                                            .requireProofKey(true)
                                                                            .requireAuthorizationConsent(true)
                                                                            .build())
                                              .tokenSettings(TokenSettings.builder()
                                                                          .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                                                                          .accessTokenTimeToLive(Duration.ofMinutes(1))
                                                                          .refreshTokenTimeToLive(Duration.ofHours(1))
                                                                          .reuseRefreshTokens(false)
                                                                          .build())
                                              .build();
    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID, OFFLINE_ACCESS_SCOPE);
    String refreshToken = issueRefreshTokenWithTheCodeFlow(client, redirectUri);
    String authorizationId = authorizationService.findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN).getId();
    assertThat(tokenDao.findById(authorizationId)).isPresent();

    // Revokes the authorization the refresh grant looks up, once
    AtomicBoolean revokeWhenRead = new AtomicBoolean(true);
    listenerService.addListener(TOKEN_USED, new Listener<OAuth2Authorization, Object>() {
      @Override
      public void onEvent(Event<OAuth2Authorization, Object> event) {
        if (revokeWhenRead.getAndSet(false)) {
          authorizationService.remove(event.getSource());
        }
      }
    });

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.REFRESH_TOKEN.getValue())
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param(REFRESH_TOKEN_PATH, refreshToken))
       .andExpect(status().isBadRequest())
       .andExpect(jsonPath(ERROR_PATH).value(OAuth2ErrorCodes.INVALID_GRANT))
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).doesNotExist());

    assertThat(revokeWhenRead).isFalse();
    assertThat(tokenDao.findById(authorizationId)).isEmpty();
  }

  @Test
  @DisplayName("The revocation of the sessions is checked in the authorization server chain only, before the user is identified")
  void revocationCheckPrecedesTheIdentificationOfTheUserInTheAuthorizationServerChain() {
    SecurityFilterChain chain = securityFilterChains.stream()
                                                    .filter(c -> c.matches(new MockHttpServletRequest("GET", AUTHORIZE_ENDPOINT)))
                                                    .findFirst()
                                                    .orElseThrow();
    List<Filter> filters = chain.getFilters();
    int revocationCheck = indexOf(filters, OAuthSessionRevocationFilter.class);
    int identification = indexOf(filters, OAuthPortalPreAuthenticatedFilter.class);

    assertThat(revocationCheck).isNotNegative();
    assertThat(revocationCheck).isLessThan(identification);
    // A filter bean is registered by Spring Boot on every request of the webapp
    assertThat(applicationContext.getBeansOfType(OAuthSessionRevocationFilter.class)).isEmpty();
  }

  @ParameterizedTest
  @ValueSource(strings = { "GET", "POST" })
  @DisplayName("A sign-in made before the revocation of its user's sessions is ended at the authorization endpoint and the browser is sent to the login page, whether it asks for a code or consents to one")
  void authorizationEndpointRefusesASessionSignedInBeforeTheRevocation(String method) throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/revoked-" + UUID.randomUUID();
    RegisteredClient client = publicClient("revoked-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    String username = "revoked-" + UUID.randomUUID();
    long revokedAt = revokeTheSessionsOf(username);
    MockHttpSession session = sessionSignedInAt(username, revokedAt - 1000);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest(method, client, redirectUri).with(remoteUser(username))
                                                                                      .session(session))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(LOGIN_URL)))
                            .andReturn();

      assertThat(session.isInvalid()).isTrue();
      assertThat(result.getResponse().getHeader(HttpHeaders.LOCATION)).doesNotContain("code=");
      assertThat(result.getResponse().getCookies()).anyMatch(cookie -> cookie.getMaxAge() == 0);
    } finally {
      forgetTheRevocations();
    }
  }

  @ParameterizedTest
  @ValueSource(booleans = { true, false })
  @DisplayName("A sign-in made after the revocation of its user's sessions, or of a user with no revocation, gets its authorization code")
  void authorizationEndpointServesASessionSignedInAfterTheRevocationOrWithNone(boolean revoked) throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/served-" + UUID.randomUUID();
    RegisteredClient client = publicClient("served-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID);
    long signedInAt = revoked ? revokeTheSessionsOf(USERNAME) + 1000 : System.currentTimeMillis() - 1000;
    MockHttpSession session = sessionSignedInAt(USERNAME, signedInAt);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(oauthUser())
                                                                                     .with(remoteUser(USERNAME))
                                                                                     .session(session))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                            .andReturn();

      assertThat(queryParams(result.getResponse().getHeader(HttpHeaders.LOCATION))).containsKey("code");
      assertThat(session.isInvalid()).isFalse();
    } finally {
      forgetTheRevocations();
    }
  }

  @Test
  @DisplayName("A sign-in with no session of its own, from a single sign-on whose sign-in is not remembered, is refused at the authorization endpoint while its user's sessions are revoked, and the browser is sent to the login page")
  void authorizationEndpointRefusesAnUnrememberedSingleSignOnWithNoSessionWhileTheSessionsAreRevoked() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/sessionless-" + UUID.randomUUID();
    RegisteredClient client = publicClient("sessionless-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    String username = "sessionless-" + UUID.randomUUID();
    revokeTheSessionsOf(username);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(remoteUser(username))
                                                                                     .cookie(new Cookie(UserSessionGuard.SINGLE_SIGN_ON_COOKIE,
                                                                                                        "single-sign-on-" + UUID.randomUUID())))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(LOGIN_URL)))
                            .andReturn();

      assertThat(result.getResponse().getHeader(HttpHeaders.LOCATION)).doesNotContain("code=");
      assertThat(result.getResponse().getCookies()).anyMatch(cookie -> cookie.getMaxAge() == 0);
    } finally {
      forgetTheRevocations();
    }
  }

  @Test
  @DisplayName("A sign-in with no session of its own and no single sign-on the container resolved counts as made now: it gets its authorization code while its user's sessions are revoked")
  void authorizationEndpointServesASignInMadeNowWithNoSessionWhileTheSessionsAreRevoked() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/sessionless-now-" + UUID.randomUUID();
    RegisteredClient client = publicClient("sessionless-now-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID);
    revokeTheSessionsOfAMomentAgo(USERNAME);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(oauthUser())
                                                                                     .with(remoteUser(USERNAME)))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                            .andReturn();

      assertThat(queryParams(result.getResponse().getHeader(HttpHeaders.LOCATION))).containsKey("code");
    } finally {
      forgetTheRevocations();
    }
  }

  @Test
  @DisplayName("A sign-in with no session of its own gets its authorization code when its user's sessions are not revoked")
  void authorizationEndpointServesASignInWithNoSessionWhenTheSessionsAreNotRevoked() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/sessionless-served-" + UUID.randomUUID();
    RegisteredClient client = publicClient("sessionless-served-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(oauthUser())
                                                                                     .with(remoteUser(USERNAME)))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                            .andReturn();

      assertThat(queryParams(result.getResponse().getHeader(HttpHeaders.LOCATION))).containsKey("code");
    } finally {
      forgetTheRevocations();
    }
  }

  /**
   * The user's sessions are revoked by the time the authorization endpoint has
   * answered (the revocation is stored when the authorization is stored, and no
   * event is broadcast here): the user's authorizations and consents are
   * deleted, and the code answered is refused.
   */
  @Test
  @DisplayName("The authorizations and consents of a user whose sessions are revoked once the authorization endpoint has answered are deleted, and its code is refused")
  void authorizationsOfAUserWhoseSessionsAreRevokedOnceTheEndpointHasAnsweredAreDeleted() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/revoked-after-answer-" + UUID.randomUUID();
    RegisteredClient client = publicClient("revoked-after-answer-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    grantConsent(client, USERNAME, OidcScopes.OPENID);
    MockHttpSession session = sessionSignedInAt(USERNAME, System.currentTimeMillis() - 1000);
    AtomicBoolean revokeWhenStored = new AtomicBoolean(true);
    listenerService.addListener(TOKEN_CREATED, new Listener<Object, OAuth2Authorization>() {
      @Override
      public void onEvent(Event<Object, OAuth2Authorization> event) {
        if (client.getId().equals(event.getData().getRegisteredClientId()) && revokeWhenStored.getAndSet(false)) {
          revokeTheSessionsOf(USERNAME);
        }
      }
    });

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(oauthUser())
                                                                                     .with(remoteUser(USERNAME))
                                                                                     .session(session))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                            .andReturn();

      String code = queryParams(result.getResponse().getHeader(HttpHeaders.LOCATION)).get("code");
      assertThat(code).isNotBlank();
      assertThat(revokeWhenStored).isFalse();
      assertThat(session.isInvalid()).isFalse();
      assertThat(tokenDao.findByPrincipalName(USERNAME)).noneMatch(token -> client.getId().equals(token.getRegisteredClientId()));
      assertThat(authorizationConsentService.findById(client.getId(), USERNAME)).isNull();
      mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                      .param(GRANT_TYPE_PARAM, AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                      .param("code", code)
                                      .param(REDIRECT_URI_PARAM, redirectUri)
                                      .param(CLIENT_ID_PARAM, client.getClientId())
                                      .param(CODE_VERIFIER_PARAM, CODE_VERIFIER))
         .andExpect(status().isBadRequest())
         .andExpect(jsonPath(ERROR_PATH).value(OAuth2ErrorCodes.INVALID_GRANT));
    } finally {
      forgetTheRevocations();
    }
  }

  /**
   * The id of the session a change kept counts only while a session of that id
   * is alive on the node. The served case, a live session of that id in another
   * webapp, is pinned in OAuthSessionRevocationFilterTest: the authenticated
   * request of this suite ({@link #oauthUser()}) is saved in a session of its
   * own, which a request with no session of its own does not have.
   */
  @Test
  @DisplayName("A sign-in with no session of its own, whose requested id is the one the change kept, is refused at the authorization endpoint when no session of that id is alive on the node, and the browser is sent to the login page")
  void authorizationEndpointRefusesTheKeptIdOfASignInWithNoSessionWhenNoSessionOfThatIdIsAlive() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/kept-id-ended-" + UUID.randomUUID();
    RegisteredClient client = publicClient("kept-id-ended-client-" + UUID.randomUUID(), redirectUri);
    oAuthClientService.createClient(client);
    String username = "kept-id-ended-" + UUID.randomUUID();
    String keptSessionId = "kept-session-" + UUID.randomUUID();
    String singleSignOnId = "single-sign-on-" + UUID.randomUUID();
    long revokedAt = revokeTheSessionsOf(username, keptSessionId);
    rememberTheSingleSignOn(singleSignOnId, username, revokedAt - 1000);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      MvcResult result = mvc.perform(authorizationRequest("GET", client, redirectUri).with(remoteUser(username))
                                                                                     .with(requestedSessionId(keptSessionId))
                                                                                     .cookie(new Cookie(UserSessionGuard.SINGLE_SIGN_ON_COOKIE,
                                                                                                        singleSignOnId)))
                            .andExpect(status().is3xxRedirection())
                            .andExpect(header().string(HttpHeaders.LOCATION, containsString(LOGIN_URL)))
                            .andReturn();

      assertThat(result.getResponse().getHeader(HttpHeaders.LOCATION)).doesNotContain("code=");
      assertThat(result.getResponse().getCookies()).anyMatch(cookie -> cookie.getMaxAge() == 0);
    } finally {
      forgetTheRevocations();
    }
  }

  @Test
  @DisplayName("The token endpoint is not subject to the revocation of the sessions: a client calling it is served whatever the session it carries")
  void tokenEndpointIgnoresTheRevocationOfTheSessions() throws Exception {
    RegisteredClient client = confidentialOpaqueClient("revoked-session-client-" + UUID.randomUUID(), CLIENT_SECRET_VALUE);
    registeredClientRepository.save(client);
    long revokedAt = revokeTheSessionsOf(USERNAME);
    MockHttpSession session = sessionSignedInAt(USERNAME, revokedAt - 1000);

    try (MockedStatic<ServletContainerFactory> servletContainer = noOtherSessionOfTheBrowser()) {
      mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                      .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                      .param(GRANT_TYPE_PARAM, AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                      .param(SCOPE_PARAM, OidcScopes.OPENID)
                                      .with(remoteUser(USERNAME))
                                      .session(session))
         .andExpect(status().isOk())
         .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists());

      assertThat(session.isInvalid()).isFalse();
    } finally {
      forgetTheRevocations();
    }
  }

  @Test
  @DisplayName("Confidential client can refresh access token with client secret")
  void confidentialClientCanRefreshAccessTokenWithClientSecret() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/confidential-refresh-" + UUID.randomUUID();
    String clientId = "confidential-refresh-client-" + UUID.randomUUID();

    RegisteredClient client = RegisteredClient.withId(clientId)
                                              .clientId(clientId)
                                              .clientSecret(passwordEncoder.encode(CLIENT_SECRET_VALUE)) // NOSONAR
                                              .clientName("Confidential refresh client")
                                              .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                                              .redirectUri(redirectUri)
                                              .scope(OidcScopes.OPENID)
                                              .scope("offline_access")
                                              .clientSettings(ClientSettings.builder()
                                                                            .requireAuthorizationConsent(true)
                                                                            .build())
                                              .tokenSettings(TokenSettings.builder()
                                                                          .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                                                                          .accessTokenTimeToLive(Duration.ofMinutes(1))
                                                                          .refreshTokenTimeToLive(Duration.ofHours(1))
                                                                          .reuseRefreshTokens(false)
                                                                          .build())
                                              .build();
    oAuthClientService.createClient(client);

    String codeChallenge = s256(CODE_VERIFIER);
    String state = getRandomState();

    MockHttpSession session = new MockHttpSession();
    MvcResult consentRedirectResult = mvc.perform(get(AUTHORIZE_ENDPOINT).session(session)
                                                                         .with(oauthUser())
                                                                         .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                                         .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                                         .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                                         .queryParam(SCOPE_PARAM, OPENID_AND_OFFLINE_ACCESS_PARAM)
                                                                         .queryParam(STATE_PARAM, state)
                                                                         .queryParam(CODE_CHALLENGE_PARAM, codeChallenge)
                                                                         .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                                         .andExpect(status().is3xxRedirection())
                                         .andExpect(header().string(HttpHeaders.LOCATION, containsString(CONSENT_URL)))
                                         .andReturn();

    String consentState = queryParams(consentRedirectResult.getResponse()
                                                           .getHeader(HttpHeaders.LOCATION)).get(STATE_PARAM);

    MvcResult authorizeResult = mvc.perform(post(AUTHORIZE_ENDPOINT).session(session)
                                                                    .with(oauthUser())
                                                                    .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                                                    .param(STATE_PARAM, consentState)
                                                                    .param(SCOPE_PARAM, OidcScopes.OPENID)
                                                                    .param(SCOPE_PARAM, OFFLINE_ACCESS_SCOPE))
                                   .andExpect(status().is3xxRedirection())
                                   .andExpect(header().string(HttpHeaders.LOCATION, containsString(redirectUri)))
                                   .andReturn();

    String code = queryParams(authorizeResult.getResponse()
                                             .getHeader(HttpHeaders.LOCATION)).get("code");
    assertThat(code).isNotBlank();

    MvcResult tokenResult = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                            .header(AUTHORIZATION,
                                                                    basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                                            .param(GRANT_TYPE_PARAM,
                                                                   AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                                            .param("code", code)
                                                            .param(REDIRECT_URI_PARAM, redirectUri)
                                                            .param(CODE_VERIFIER_PARAM, CODE_VERIFIER))
                               .andExpect(status().isOk())
                               .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
                               .andExpect(jsonPath("$.refresh_token").exists())
                               .andReturn();

    String refreshToken = objectMapper.readTree(tokenResult.getResponse().getContentAsString())
                                      .path(REFRESH_TOKEN_PATH)
                                      .asString();

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.REFRESH_TOKEN.getValue())
                                    .param(REFRESH_TOKEN_PATH, refreshToken))
       .andExpect(status().isOk())
       .andExpect(jsonPath(ACCESS_TOKEN_PATH).exists())
       .andExpect(jsonPath(TOKEN_TYPE_PATH).value(BEARER_VALUE));
  }

  @Test
  @DisplayName("Confidential client cannot use refresh token grant without client secret")
  void confidentialClientCannotRefreshWithoutClientSecret() throws Exception {
    String redirectUri = CLIENT_ORIGIN + "/callback/confidential-refresh-no-secret-" + UUID.randomUUID();
    String clientId = "confidential-refresh-no-secret-client-" + UUID.randomUUID();

    RegisteredClient client = RegisteredClient.withId(clientId)
                                              .clientId(clientId)
                                              .clientSecret(passwordEncoder.encode(CLIENT_SECRET_VALUE)) // NOSONAR
                                              .clientName("Confidential refresh no secret client")
                                              .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                                              .redirectUri(redirectUri)
                                              .scope(OidcScopes.OPENID)
                                              .scope("offline_access")
                                              .clientSettings(ClientSettings.builder()
                                                                            .requireAuthorizationConsent(true)
                                                                            .build())
                                              .tokenSettings(TokenSettings.builder()
                                                                          .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                                                                          .accessTokenTimeToLive(Duration.ofMinutes(1))
                                                                          .refreshTokenTimeToLive(Duration.ofHours(1))
                                                                          .reuseRefreshTokens(false)
                                                                          .build())
                                              .build();
    oAuthClientService.createClient(client);

    mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                    .param(GRANT_TYPE_PARAM, AuthorizationGrantType.REFRESH_TOKEN.getValue())
                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                    .param(REFRESH_TOKEN_PATH, "dummy-refresh-token-" + UUID.randomUUID()))
       .andExpect(status().is3xxRedirection());
  }

  private String issueRefreshTokenWithTheCodeFlow(RegisteredClient client, String redirectUri) throws Exception {
    MockHttpSession session = new MockHttpSession();
    MvcResult consentRedirectResult = mvc.perform(get(AUTHORIZE_ENDPOINT).session(session)
                                                                         .with(oauthUser())
                                                                         .queryParam(RESPONSE_TYPE_PARAM, "code")
                                                                         .queryParam(CLIENT_ID_PARAM, client.getClientId())
                                                                         .queryParam(REDIRECT_URI_PARAM, redirectUri)
                                                                         .queryParam(SCOPE_PARAM, OPENID_AND_OFFLINE_ACCESS_PARAM)
                                                                         .queryParam(STATE_PARAM, getRandomState())
                                                                         .queryParam(CODE_CHALLENGE_PARAM, s256(CODE_VERIFIER))
                                                                         .queryParam(CODE_CHALLENGE_METHOD_PARAM, "S256"))
                                         .andExpect(status().is3xxRedirection())
                                         .andExpect(header().string(HttpHeaders.LOCATION, containsString(CONSENT_URL)))
                                         .andReturn();
    String consentState = queryParams(consentRedirectResult.getResponse().getHeader(HttpHeaders.LOCATION)).get(STATE_PARAM);
    MvcResult authorizeResult = mvc.perform(post(AUTHORIZE_ENDPOINT).session(session)
                                                                    .with(oauthUser())
                                                                    .contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                                    .param(CLIENT_ID_PARAM, client.getClientId())
                                                                    .param(STATE_PARAM, consentState)
                                                                    .param(SCOPE_PARAM, OidcScopes.OPENID)
                                                                    .param(SCOPE_PARAM, OFFLINE_ACCESS_SCOPE))
                                   .andExpect(status().is3xxRedirection())
                                   .andReturn();
    String code = queryParams(authorizeResult.getResponse().getHeader(HttpHeaders.LOCATION)).get("code");
    MvcResult tokenResult = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                            .param(GRANT_TYPE_PARAM,
                                                                   AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
                                                            .param("code", code)
                                                            .param(REDIRECT_URI_PARAM, redirectUri)
                                                            .param(CLIENT_ID_PARAM, client.getClientId())
                                                            .param(CODE_VERIFIER_PARAM, CODE_VERIFIER))
                               .andExpect(status().isOk())
                               .andExpect(jsonPath("$.refresh_token").exists())
                               .andReturn();
    return objectMapper.readTree(tokenResult.getResponse().getContentAsString()).path(REFRESH_TOKEN_PATH).asString();
  }

  private String s256(String verifier) throws Exception { // NOSONAR
    byte[] digest = MessageDigest.getInstance("SHA-256")
                                 .digest(verifier.getBytes(StandardCharsets.US_ASCII));
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
  }

  private Map<String, String> queryParams(String location) {
    String query = URI.create(location).getRawQuery();
    return Arrays.stream(query.split("&"))
                 .map(pair -> pair.split("=", 2))
                 .collect(Collectors.toMap(pair -> urlDecode(pair[0]),
                                           pair -> pair.length > 1 ? urlDecode(pair[1]) : ""));
  }

  private String urlDecode(String value) {
    return URLDecoder.decode(value, StandardCharsets.UTF_8);
  }

  private void grantConsent(RegisteredClient client, String username, String... scopes) {
    OAuth2AuthorizationConsent.Builder consent =
                                               OAuth2AuthorizationConsent.withId(client.getId(), username);

    for (String scope : scopes) {
      consent.authority(new SimpleGrantedAuthority("SCOPE_" + scope));
    }

    authorizationConsentService.save(consent.build());
  }

  private void seedSecuritySettings() {
    oAuthSettingService.setAllowAllRedirectUris(false);
    oAuthSettingService.setAllowAllOrigins(false);
    addAllowedRedirectUriIfMissing(REDIRECT_URI);
    addAllowedOriginIfMissing(CLIENT_ORIGIN);
  }

  private void addAllowedRedirectUriIfMissing(String redirectUriPrefix) {
    if (!oAuthSettingService.getAllowedRedirectUris().contains(redirectUriPrefix)) {
      oAuthSettingService.addAllowedRedirectUri(redirectUriPrefix);
    }
  }

  private void addAllowedOriginIfMissing(String origin) {
    if (!oAuthSettingService.getAllowedOrigins().contains(origin)) {
      oAuthSettingService.addAllowedOrigin(origin);
    }
  }

  private String issuerUrl() {
    return oAuthSettingService.getIssuerUrl();
  }

  private RegisteredClient publicClient(String clientId, String redirectUri) {
    return RegisteredClient.withId(clientId)
                           .clientId(clientId)
                           .clientName("Test public client")
                           .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                           .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                           .redirectUri(redirectUri)
                           .scope(OidcScopes.OPENID)
                           .scope(OidcScopes.PROFILE)
                           .clientSettings(ClientSettings.builder()
                                                         .requireProofKey(true)
                                                         .requireAuthorizationConsent(true)
                                                         .build())
                           .tokenSettings(TokenSettings.builder()
                                                       .authorizationCodeTimeToLive(Duration.ofMinutes(5))
                                                       .accessTokenTimeToLive(Duration.ofMinutes(5))
                                                       .refreshTokenTimeToLive(Duration.ofHours(1))
                                                       .build())
                           .build();
  }

  private RegisteredClient confidentialOpaqueClient(String clientId, String secret) {
    return RegisteredClient.withId(clientId)
                           .clientId(clientId)
                           .clientSecret(passwordEncoder.encode(secret))
                           .clientName("Opaque token test client")
                           .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                           .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                           .scope(OidcScopes.OPENID)
                           .clientSettings(ClientSettings.builder().build())
                           .tokenSettings(TokenSettings.builder()
                                                       .accessTokenFormat(OAuth2TokenFormat.REFERENCE)
                                                       .accessTokenTimeToLive(Duration.ofMinutes(5))
                                                       .build())
                           .build();
  }

  private Map<String, Object> dcrRegistration(List<String> redirectUris, List<String> grantTypes) {
    Map<String, Object> request = new LinkedHashMap<>();
    request.put(CLIENT_NAME_PARAM, "security-suite-" + UUID.randomUUID());
    request.put(REDIRECT_URIS_PARAM, redirectUris);
    request.put(GRANT_TYPES_PARAM, grantTypes);
    request.put(RESPONSE_TYPES_PARAM, List.of("code"));
    request.put(SCOPE_PARAM, OPENID_AND_OFFLINE_ACCESS_PARAM);
    request.put(TOKEN_ENDPOINT_AUTH_METHOD_PARAM, "none");
    return request;
  }

  private Map<String, Object> getJwks() throws Exception {
    MvcResult result = mvc.perform(get(JWKS_ENDPOINT))
                          .andExpect(status().isOk())
                          .andReturn();
    return objectMapper.readValue(result.getResponse().getContentAsString(), new TypeReference<>() {
    });
  }

  @SuppressWarnings("unchecked")
  private List<String> kids(Map<String, Object> jwks) {
    return ((List<Map<String, Object>>) jwks.get("keys")).stream()
                                                         .map(key -> (String) key.get("kid"))
                                                         .filter(kid -> kid != null && !kid.isBlank())
                                                         .toList();
  }

  private String basic(String clientId, String clientSecret) {
    return "Basic " + Base64.getEncoder()
                            .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
  }

  private String toJson(Object value) {
    return objectMapper.writeValueAsString(value);
  }

  private String issueClientCredentialsToken(RegisteredClient client) throws Exception {
    MvcResult result = mvc.perform(post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                                                       .header(AUTHORIZATION, basic(client.getClientId(), CLIENT_SECRET_VALUE))
                                                       .param(GRANT_TYPE_PARAM,
                                                              AuthorizationGrantType.CLIENT_CREDENTIALS.getValue())
                                                       .param(SCOPE_PARAM, OidcScopes.OPENID))
                          .andExpect(status().isOk())
                          .andReturn();

    return objectMapper.readTree(result.getResponse().getContentAsString())
                       .path("access_token")
                       .asString();
  }

  private String getRandomState() {
    return "state-" + UUID.randomUUID();
  }

  private MockHttpServletRequestBuilder authorizationRequest(String method,
                                                             RegisteredClient client,
                                                             String redirectUri) throws Exception { // NOSONAR
    // The authorization request of a GET is its query, the consent of a POST is its form
    MockHttpServletRequestBuilder request = "POST".equals(method) ? post(AUTHORIZE_ENDPOINT) : get(AUTHORIZE_ENDPOINT);
    Map<String, String> parameters = Map.of(RESPONSE_TYPE_PARAM, "code",
                                            CLIENT_ID_PARAM, client.getClientId(),
                                            REDIRECT_URI_PARAM, redirectUri,
                                            SCOPE_PARAM, OidcScopes.OPENID,
                                            STATE_PARAM, getRandomState(),
                                            CODE_CHALLENGE_PARAM, s256(CODE_VERIFIER),
                                            CODE_CHALLENGE_METHOD_PARAM, "S256");
    parameters.forEach("POST".equals(method) ? request::param : request::queryParam);
    return request;
  }

  /**
   * The user the container identified for the browser, from its sign-in
   */
  private RequestPostProcessor remoteUser(String username) {
    return request -> {
      request.setRemoteUser(username);
      return request;
    };
  }

  private MockHttpSession sessionSignedInAt(String login, long signInTime) {
    MockHttpSession session = new MockHttpSession();
    SignInTimeUtils.recordSignIn(session, login, signInTime);
    return session;
  }

  private long revokeTheSessionsOf(String username) {
    return revokeTheSessionsOf(username, null);
  }

  /**
   * A revocation dated before the request that follows: a sign-in the container
   * makes with no session of its own counts from that request, refused when the
   * clock is not past the revocation
   */
  private void revokeTheSessionsOfAMomentAgo(String username) {
    long revokedAt = System.currentTimeMillis() - 1000;
    new SessionRevocationStorage(ExoContainerContext.getService(CacheService.class)).saveUserRevocation(username,
                                                                                                        new SessionRevocation(revokedAt,
                                                                                                                              null));
  }

  /**
   * @param keptSessionId the id of the session the change kept, null when none
   */
  private long revokeTheSessionsOf(String username, String keptSessionId) {
    long revokedAt = System.currentTimeMillis();
    new SessionRevocationStorage(ExoContainerContext.getService(CacheService.class)).saveUserRevocation(username,
                                                                                                        new SessionRevocation(revokedAt,
                                                                                                                              keptSessionId == null ? null
                                                                                                                                                    : SessionRevocationStorage.hashSessionId(keptSessionId)));
    return revokedAt;
  }

  private void rememberTheSingleSignOn(String singleSignOnId, String username, long signInTime) {
    new SessionRevocationStorage(ExoContainerContext.getService(CacheService.class)).saveSingleSignOnSignIn(SessionRevocationStorage.hashSingleSignOnId(singleSignOnId),
                                                                                                            new SignInTime(username,
                                                                                                                           signInTime));
  }

  /**
   * The session id the browser requests, when the request carries no session
   */
  private RequestPostProcessor requestedSessionId(String sessionId) {
    return request -> {
      request.setRequestedSessionId(sessionId);
      return request;
    };
  }

  private void forgetTheRevocations() {
    CacheService cacheService = ExoContainerContext.getService(CacheService.class);
    cacheService.getCacheInstance(SessionRevocationStorage.USERS_CACHE_NAME).clearCache();
    cacheService.getCacheInstance(SessionRevocationStorage.SINGLE_SIGN_ONS_CACHE_NAME).clearCache();
  }

  /**
   * The browser has no other session than the one of the request on the node
   */
  private MockedStatic<ServletContainerFactory> noOtherSessionOfTheBrowser() {
    MockedStatic<ServletContainerFactory> factory = mockStatic(ServletContainerFactory.class);
    factory.when(ServletContainerFactory::getServletContainer).thenReturn(mock(ServletContainer.class));
    return factory;
  }

  private int indexOf(List<Filter> filters, Class<? extends Filter> type) {
    for (int i = 0; i < filters.size(); i++) {
      if (type.isInstance(filters.get(i))) {
        return i;
      }
    }
    return -1;
  }

  private MockHttpServletRequestBuilder tokenExchangeRequest(String subjectToken) {
    return post(TOKEN_ENDPOINT).contentType(APPLICATION_FORM_URLENCODED_VALUE)
                               .param(GRANT_TYPE_PARAM, TOKEN_EXCHANGE_GRANT)
                               .param(OAuth2ParameterNames.SUBJECT_TOKEN, subjectToken)
                               .param(OAuth2ParameterNames.SUBJECT_TOKEN_TYPE, SUBJECT_TOKEN_TYPE_VALUE);
  }

  private String clientAssertion(String clientId, RSAKey key) throws Exception { // NOSONAR
    Instant now = Instant.now();
    SignedJWT assertion = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                                        new JWTClaimsSet.Builder().issuer(clientId)
                                                                  .subject(clientId)
                                                                  .audience(issuerUrl())
                                                                  .issueTime(Date.from(now))
                                                                  .expirationTime(Date.from(now.plusSeconds(60)))
                                                                  .jwtID(UUID.randomUUID().toString())
                                                                  .build());
    assertion.sign(new RSASSASigner(key));
    return assertion.serialize();
  }

  /**
   * The self-registration rate limit counts the registrations of the singleton
   * across every test sharing the Spring context
   */
  private void resetSelfRegistrationRate() {
    OAuthClientService clientServiceTarget = AopTestUtils.getTargetObject(oAuthClientService);
    ReflectionTestUtils.setField(clientServiceTarget, "lastRegisterCountInstant", null);
  }

  /**
   * Resolves the host of the CIMD documents to the loopback address, and
   * nothing else
   *
   * @return the resolver
   */
  private static HostResolver cimdHostResolver() {
    return host -> {
      if (!CIMD_HOST.equals(host)) {
        throw new UnknownHostException(host);
      }
      return new InetAddress[] { InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }) };
    };
  }

  /**
   * Serves documents over HTTP on the loopback address
   */
  private static final class StubServer implements AutoCloseable {

    private final HttpServer                server;

    private final Map<String, String>       documents = new ConcurrentHashMap<>();

    StubServer() throws IOException {
      server = HttpServer.create(new InetSocketAddress(InetAddress.getByAddress(new byte[] { 127, 0, 0, 1 }), 0), 0);
      server.createContext("/", exchange -> {
        String document = documents.get(exchange.getRequestURI().getPath());
        try (exchange) {
          if (document == null) {
            exchange.sendResponseHeaders(404, -1);
          } else {
            byte[] bytes = document.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add(CONTENT_TYPE, APPLICATION_JSON.toString());
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream output = exchange.getResponseBody()) {
              output.write(bytes);
            }
          }
        }
      });
      server.start();
    }

    int port() {
      return server.getAddress().getPort();
    }

    void serve(String path, String document) {
      documents.put(path, document);
    }

    @Override
    public void close() {
      server.stop(0);
    }

  }

  private RequestPostProcessor oauthUser() {
    List<GrantedAuthority> authorities = List.of(new SimpleGrantedAuthority("ROLE_" + USERS_ROLE),
                                                 FactorGrantedAuthority.withAuthority("FACTOR_PASSWORD")
                                                                       .issuedAt(Instant.now())
                                                                       .build());

    User principal = new User(USERNAME, NO_PASSWORD, authorities); // NOSONAR
    return authentication(new UsernamePasswordAuthenticationToken(principal,
                                                                  NO_PASSWORD,
                                                                  authorities));
  }

}
