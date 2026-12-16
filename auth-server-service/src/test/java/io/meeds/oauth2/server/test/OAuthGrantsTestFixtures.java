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
package io.meeds.oauth2.server.test;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;

import io.meeds.oauth2.server.service.OAuthLoginCaseRule;

/**
 * Authorizations, consents and the organization store's case rule, for the
 * integration tests of what deletes the authorizations of an account.
 */
public final class OAuthGrantsTestFixtures {

  private OAuthGrantsTestFixtures() {
    // Utility class
  }

  public static RegisteredClient client(String clientId) {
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

  public static OAuth2Authorization authorization(RegisteredClient client, String principalName) {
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

  /**
   * Saves each authorization and a consent of its principal for the client
   */
  public static void saveAll(OAuth2AuthorizationService authorizationService,
                             OAuth2AuthorizationConsentService authorizationConsentService,
                             RegisteredClient client,
                             OAuth2Authorization... authorizations) {
    for (OAuth2Authorization authorization : authorizations) {
      authorizationService.save(authorization);
      authorizationConsentService.save(OAuth2AuthorizationConsent.withId(client.getId(), authorization.getPrincipalName())
                                                                 .scope(OidcScopes.OPENID)
                                                                 .build());
    }
  }

  /**
   * The grants of an account as stored, of the same login spelled in another
   * case and of another account whose login only contains it, for a client, and
   * the grants of the first two for another client: each an authorization and a
   * consent
   */
  public record Grants(RegisteredClient client,
                       RegisteredClient otherClient,
                       String storedLogin,
                       String typedLogin,
                       String otherLogin,
                       OAuth2Authorization stored,
                       OAuth2Authorization typed,
                       OAuth2Authorization other,
                       OAuth2Authorization storedOfOtherClient,
                       OAuth2Authorization typedOfOtherClient) {
  }

  public static Grants seedGrants(OAuth2AuthorizationService authorizationService,
                                  OAuth2AuthorizationConsentService authorizationConsentService,
                                  RegisteredClientRepository registeredClientRepository,
                                  String clientPrefix) {
    RegisteredClient client = client(clientPrefix + "-" + UUID.randomUUID());
    RegisteredClient otherClient = client(clientPrefix + "-other-" + UUID.randomUUID());
    registeredClientRepository.save(client);
    registeredClientRepository.save(otherClient);
    String suffix = UUID.randomUUID().toString();
    String storedLogin = "john-" + suffix;
    String typedLogin = "John-" + suffix;
    String otherLogin = "johnny-" + suffix;
    Grants grants = new Grants(client,
                               otherClient,
                               storedLogin,
                               typedLogin,
                               otherLogin,
                               authorization(client, storedLogin),
                               authorization(client, typedLogin),
                               authorization(client, otherLogin),
                               authorization(otherClient, storedLogin),
                               authorization(otherClient, typedLogin));
    saveAll(authorizationService, authorizationConsentService, client, grants.stored(), grants.typed(), grants.other());
    saveAll(authorizationService, authorizationConsentService, otherClient, grants.storedOfOtherClient(), grants.typedOfOtherClient());
    return grants;
  }

  /**
   * Runs the action with the value the rule reads the organization store's
   * property as, the singleton's field being restored afterwards
   */
  public static void withLoginsMatchedInAnyCase(OAuthLoginCaseRule loginCaseRule, String value, Runnable action) {
    OAuthLoginCaseRule target = AopTestUtils.getTargetObject(loginCaseRule);
    Object previous = ReflectionTestUtils.getField(target, "loginsMatchedInAnyCase");
    ReflectionTestUtils.setField(target, "loginsMatchedInAnyCase", value);
    try {
      action.run();
    } finally {
      ReflectionTestUtils.setField(target, "loginsMatchedInAnyCase", previous);
    }
  }

}
