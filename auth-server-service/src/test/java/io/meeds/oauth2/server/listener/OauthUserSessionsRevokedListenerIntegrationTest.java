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
package io.meeds.oauth2.server.listener;

import static io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.authorization;
import static io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.client;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import org.exoplatform.services.listener.ListenerService;

import io.meeds.oauth2.server.dao.OAuthConsentDao;
import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.service.OAuthLoginCaseRule;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;

/**
 * Runs the portal's sessions revoked event through the Spring context: the
 * listener the context scans and registers, the kernel's listener service and
 * the stores, on HSQLDB. The ignore-case queries of the principal name run on
 * HSQLDB here; the principal-name index does not serve them.
 */
@DisplayName("Revocation of the OAuth authorizations when the sessions of an account are ended")
class OauthUserSessionsRevokedListenerIntegrationTest extends OAuthServiceIntegrationTestSupport {

  private static final String               EVENT_NAME = "exo.portal.user.sessions.revoked";

  @Autowired
  private ListenerService                   listenerService;

  @Autowired
  private OAuth2AuthorizationService        authorizationService;

  @Autowired
  private OAuth2AuthorizationConsentService authorizationConsentService;

  @Autowired
  private RegisteredClientRepository        registeredClientRepository;

  @Autowired
  private OAuthTokenDao                     tokenDao;

  @Autowired
  private OAuthConsentDao                   consentDao;

  @Autowired
  private OAuthLoginCaseRule               loginCaseRule;

  @Test
  void eventRevokesTheTokensAndConsentsOfThatUserOnly() {
    String clientId = "revoke-client-" + UUID.randomUUID();
    RegisteredClient client = client(clientId);
    registeredClientRepository.save(client);
    String user = "revoked-" + UUID.randomUUID();
    String otherUser = "kept-" + UUID.randomUUID();
    OAuth2Authorization userAuthorization = authorization(client, user);
    OAuth2Authorization otherAuthorization = authorization(client, otherUser);
    authorizationService.save(userAuthorization);
    authorizationService.save(otherAuthorization);
    authorizationConsentService.save(OAuth2AuthorizationConsent.withId(client.getId(), user).scope(OidcScopes.OPENID).build());
    authorizationConsentService.save(OAuth2AuthorizationConsent.withId(client.getId(), otherUser)
                                                               .scope(OidcScopes.OPENID)
                                                               .build());
    assertThat(authorizationService.findById(userAuthorization.getId())).isNotNull();
    assertThat(authorizationConsentService.findById(client.getId(), user)).isNotNull();

    listenerService.broadcast(EVENT_NAME, user, null);

    assertThat(authorizationService.findById(userAuthorization.getId())).isNull();
    assertThat(authorizationConsentService.findById(client.getId(), user)).isNull();
    assertThat(authorizationService.findById(otherAuthorization.getId())).isNotNull();
    assertThat(authorizationConsentService.findById(client.getId(), otherUser)).isNotNull();
  }

  /**
   * The principal name of a token is the user id the request signed in with.
   * The organization store matches a login in any case by default, so the
   * authorizations of an account are matched ignoring case.
   */
  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The tokens and consents stored under another spelling of the login are revoked when the organization store matches logins in any case")
  void eventRevokesTheTokensAndConsentsStoredUnderAnotherSpellingOfTheLogin(String insensitive) {
    RegisteredClient client = client("revoke-spelling-client-" + UUID.randomUUID());
    registeredClientRepository.save(client);
    String suffix = UUID.randomUUID().toString();
    String storedLogin = "john-" + suffix;
    String typedLogin = "John-" + suffix;
    String otherUser = "johnny-" + suffix;
    OAuth2Authorization typedAuthorization = authorization(client, typedLogin);
    OAuth2Authorization storedAuthorization = authorization(client, storedLogin);
    OAuth2Authorization otherAuthorization = authorization(client, otherUser);
    saveAll(client, typedAuthorization, storedAuthorization, otherAuthorization);
    // Two principal names that differ by case: the derived query matches one of them, the ignore-case query both
    assertThat(tokenDao.findByPrincipalName(storedLogin)).extracting("id").containsExactly(storedAuthorization.getId());
    assertThat(consentDao.findByPrincipalName(storedLogin)).hasSize(1);
    assertThat(tokenDao.findByPrincipalNameIgnoreCase(storedLogin)).extracting("id")
                                                                   .containsExactlyInAnyOrder(typedAuthorization.getId(),
                                                                                              storedAuthorization.getId());
    assertThat(consentDao.findByPrincipalNameIgnoreCase(storedLogin)).hasSize(2);

    withLoginsMatchedInAnyCase(insensitive, () -> listenerService.broadcast(EVENT_NAME, storedLogin, null));

    assertThat(tokenDao.findById(typedAuthorization.getId())).isEmpty();
    assertThat(tokenDao.findById(storedAuthorization.getId())).isEmpty();
    assertThat(authorizationConsentService.findById(client.getId(), typedLogin)).isNull();
    assertThat(authorizationConsentService.findById(client.getId(), storedLogin)).isNull();
    // Another account whose login only contains the revoked one is left alone
    assertThat(tokenDao.findById(otherAuthorization.getId())).isPresent();
    assertThat(authorizationConsentService.findById(client.getId(), otherUser)).isNotNull();
  }

  /**
   * When the organization store does not match logins in any case, the
   * database's own comparison applies: on HSQLDB it tells {@code John} and
   * {@code john} apart.
   */
  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The database's own comparison applies when the organization store does not match logins in any case")
  void eventMatchesThePrincipalNameWithTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    RegisteredClient client = client("revoke-exact-client-" + UUID.randomUUID());
    registeredClientRepository.save(client);
    String suffix = UUID.randomUUID().toString();
    String storedLogin = "john-" + suffix;
    String otherAccount = "John-" + suffix;
    OAuth2Authorization storedAuthorization = authorization(client, storedLogin);
    OAuth2Authorization otherAuthorization = authorization(client, otherAccount);
    saveAll(client, storedAuthorization, otherAuthorization);

    withLoginsMatchedInAnyCase(insensitive, () -> listenerService.broadcast(EVENT_NAME, storedLogin, null));

    assertThat(tokenDao.findById(storedAuthorization.getId())).isEmpty();
    assertThat(authorizationConsentService.findById(client.getId(), storedLogin)).isNull();
    assertThat(tokenDao.findById(otherAuthorization.getId())).isPresent();
    assertThat(authorizationConsentService.findById(client.getId(), otherAccount)).isNotNull();
  }

  /**
   * The case rule is the organization store's property, true when none is set
   */
  @Test
  @DisplayName("Logins are matched in any case when the organization store's property is not set")
  void loginsAreMatchedInAnyCaseWhenThePropertyIsNotSet() {
    RegisteredClient client = client("revoke-default-client-" + UUID.randomUUID());
    registeredClientRepository.save(client);
    String suffix = UUID.randomUUID().toString();
    OAuth2Authorization typedAuthorization = authorization(client, "John-" + suffix);
    saveAll(client, typedAuthorization);

    listenerService.broadcast(EVENT_NAME, "john-" + suffix, null);

    assertThat(tokenDao.findById(typedAuthorization.getId())).isEmpty();
    assertThat(authorizationConsentService.findById(client.getId(), "John-" + suffix)).isNull();
  }

  /**
   * A revoked authorization stays revoked: a refreshed authorization saved
   * after the revocation is refused as {@code invalid_grant} and nothing is
   * stored.
   */
  @Test
  void refreshedAuthorizationSavedAfterTheRevocationIsRefused() {
    String clientId = "revoke-refresh-client-" + UUID.randomUUID();
    RegisteredClient client = client(clientId);
    registeredClientRepository.save(client);
    String user = "revoked-refresh-" + UUID.randomUUID();
    OAuth2Authorization request = authorizationCodeRequest(client, user);
    authorizationService.save(request);
    Instant now = Instant.now();
    OAuth2Authorization refreshable = OAuth2Authorization.from(request)
                                                              .accessToken(accessToken())
                                                              .refreshToken(new OAuth2RefreshToken("refresh-" + UUID.randomUUID(),
                                                                                                   now,
                                                                                                   now.plusSeconds(3600)))
                                                              .build();
    authorizationService.save(refreshable);
    assertThat(tokenDao.findById(refreshable.getId())).isPresent();

    listenerService.broadcast(EVENT_NAME, user, null);
    assertThat(tokenDao.findById(refreshable.getId())).isEmpty();

    OAuth2Authorization refreshed = OAuth2Authorization.from(refreshable)
                                                       .accessToken(accessToken())
                                                       .refreshToken(new OAuth2RefreshToken("refresh-" + UUID.randomUUID(),
                                                                                            now,
                                                                                            now.plusSeconds(3600)))
                                                       .build();
    assertThatThrownBy(() -> authorizationService.save(refreshed)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                         e -> assertThat(e.getError()
                                                                                                          .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    assertThat(tokenDao.findById(refreshable.getId())).isEmpty();
    assertThat(tokenDao.findByPrincipalName(user)).isEmpty();
    assertThat(authorizationService.findById(refreshable.getId())).isNull();
  }

  private static OAuth2Authorization authorizationCodeRequest(RegisteredClient client, String principalName) {
    Instant now = Instant.now();
    return OAuth2Authorization.withRegisteredClient(client)
                              .principalName(principalName)
                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                              .authorizedScopes(Set.of(OidcScopes.OPENID))
                              .token(new OAuth2AuthorizationCode("code-" + UUID.randomUUID(), now, now.plusSeconds(300)))
                              .build();
  }

  private static OAuth2AccessToken accessToken() {
    return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                                 "token-" + UUID.randomUUID(),
                                 Instant.now(),
                                 Instant.now().plusSeconds(300),
                                 Set.of(OidcScopes.OPENID));
  }

  private void saveAll(RegisteredClient client, OAuth2Authorization... authorizations) {
    OAuthGrantsTestFixtures.saveAll(authorizationService, authorizationConsentService, client, authorizations);
  }

  private void withLoginsMatchedInAnyCase(String value, Runnable action) {
    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, value, action);
  }

}
