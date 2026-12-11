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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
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
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import org.exoplatform.services.listener.ListenerService;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;

/**
 * Runs the portal's sessions revoked event through the Spring context: the
 * listener the context scans and registers, the kernel's listener service and
 * the stores, on HSQLDB.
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

  private static OAuth2Authorization authorization(RegisteredClient client, String principalName) {
    OAuth2AccessToken token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                                                    "token-" + UUID.randomUUID(),
                                                    Instant.now(),
                                                    Instant.now().plusSeconds(300),
                                                    Set.of(OidcScopes.OPENID));
    return OAuth2Authorization.withRegisteredClient(client)
                              .principalName(principalName)
                              .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                              .accessToken(token)
                              .build();
  }

  private static RegisteredClient client(String clientId) {
    return RegisteredClient.withId(clientId + "-id")
                           .clientId(clientId)
                           .clientName(clientId)
                           .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                           .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                           .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                           .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                           .redirectUri("https://client.com/callback")
                           .scope(OidcScopes.OPENID)
                           .clientSettings(ClientSettings.builder().build())
                           .build();
  }

}
