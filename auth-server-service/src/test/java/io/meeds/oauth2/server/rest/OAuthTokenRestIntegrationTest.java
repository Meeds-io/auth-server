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
package io.meeds.oauth2.server.rest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import java.security.Principal;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.web.server.ResponseStatusException;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.model.OAuthAccessToken;
import io.meeds.oauth2.server.service.OAuthLoginCaseRule;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.Grants;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;

/**
 * Runs what a user does with their own tokens (listing them, deleting one by
 * its id) and what an administrator does (deleting the tokens of a user for one
 * client) through the REST endpoint the Spring context scans, with its method
 * security, the service and the stores, on HSQLDB. The ignore-case queries of
 * the principal name run on HSQLDB here; the principal-name index does not
 * serve them.
 */
@DisplayName("A user lists and deletes their OAuth tokens, an administrator deletes those of a user for one client")
class OAuthTokenRestIntegrationTest extends OAuthServiceIntegrationTestSupport {

  private static final String               ADMINISTRATORS_ROLE = "administrators";

  private static final String               USERS_ROLE          = "users";

  @Autowired
  private OAuthTokenRest                    tokenRest;

  @Autowired
  private OAuth2AuthorizationService        authorizationService;

  @Autowired
  private OAuth2AuthorizationConsentService authorizationConsentService;

  @Autowired
  private RegisteredClientRepository        registeredClientRepository;

  @Autowired
  private OAuthTokenDao                     tokenDao;

  @Autowired
  private OAuthLoginCaseRule                loginCaseRule;

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The tokens of a user for one client are deleted under any spelling of the login when the organization store matches logins in any case")
  void administratorDeletesTheTokensOfOneClientUnderAnySpellingOfTheLogin(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> deleteAsAdministrator(grants));

    assertThat(tokenDao.findById(grants.stored().getId())).isEmpty();
    assertThat(tokenDao.findById(grants.typed().getId())).isEmpty();
    assertThat(tokenDao.findById(grants.other().getId())).isPresent();
    assertTokensOfTheOtherClientKept(grants);
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The tokens of a user for one client are deleted with the database's own comparison when the organization store does not match logins in any case")
  void administratorDeletesTheTokensOfOneClientWithTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> deleteAsAdministrator(grants));

    assertThat(tokenDao.findById(grants.stored().getId())).isEmpty();
    // HSQLDB compares principal names as they are spelled
    assertThat(tokenDao.findById(grants.typed().getId())).isPresent();
    assertThat(tokenDao.findById(grants.other().getId())).isPresent();
    assertTokensOfTheOtherClientKept(grants);
  }

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The tokens of a user are listed under any spelling of the login when the organization store matches logins in any case")
  void userListsTheTokensUnderAnySpellingOfTheLogin(String insensitive) {
    Grants grants = seed();
    AtomicReference<List<OAuthAccessToken>> tokens = new AtomicReference<>();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> tokens.set(as(grants.storedLogin(),
                                                                           USERS_ROLE,
                                                                           tokenRest::getTokens)));

    assertThat(tokens.get()).extracting(OAuthAccessToken::id, OAuthAccessToken::username)
                            .containsExactlyInAnyOrder(tuple(grants.stored().getId(), grants.storedLogin()),
                                                       tuple(grants.typed().getId(), grants.typedLogin()),
                                                       tuple(grants.storedOfOtherClient().getId(), grants.storedLogin()),
                                                       tuple(grants.typedOfOtherClient().getId(), grants.typedLogin()));
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The tokens of a user are listed with the database's own comparison when the organization store does not match logins in any case")
  void userListsTheTokensWithTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    Grants grants = seed();
    AtomicReference<List<OAuthAccessToken>> tokens = new AtomicReference<>();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> tokens.set(as(grants.storedLogin(),
                                                                           USERS_ROLE,
                                                                           tokenRest::getTokens)));

    assertThat(tokens.get()).extracting(OAuthAccessToken::id, OAuthAccessToken::username)
                            .containsExactlyInAnyOrder(tuple(grants.stored().getId(), grants.storedLogin()),
                                                       tuple(grants.storedOfOtherClient().getId(), grants.storedLogin()));
  }

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("A user deletes a token stored under another spelling of the login when the organization store matches logins in any case, and no token of another account")
  void userDeletesATokenStoredUnderAnotherSpellingOfTheLogin(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> {
      as(grants.storedLogin(), USERS_ROLE, principal -> {
        tokenRest.deleteTokenById(principal, grants.typed().getId());
        return null;
      });
      assertThatThrownBy(() -> as(grants.storedLogin(), USERS_ROLE, principal -> {
        tokenRest.deleteTokenById(principal, grants.other().getId());
        return null;
      })).isInstanceOf(ResponseStatusException.class);
    });

    assertThat(tokenDao.findById(grants.typed().getId())).isEmpty();
    assertThat(tokenDao.findById(grants.other().getId())).isPresent();
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("A user cannot delete a token stored under another spelling of the login when the organization store does not match logins in any case")
  void userCannotDeleteATokenStoredUnderAnotherSpellingOfTheLoginWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> {
      as(grants.storedLogin(), USERS_ROLE, principal -> {
        tokenRest.deleteTokenById(principal, grants.stored().getId());
        return null;
      });
      assertThatThrownBy(() -> as(grants.storedLogin(), USERS_ROLE, principal -> {
        tokenRest.deleteTokenById(principal, grants.typed().getId());
        return null;
      })).isInstanceOf(ResponseStatusException.class);
    });

    assertThat(tokenDao.findById(grants.stored().getId())).isEmpty();
    assertThat(tokenDao.findById(grants.typed().getId())).isPresent();
  }

  private Grants seed() {
    return OAuthGrantsTestFixtures.seedGrants(authorizationService,
                                              authorizationConsentService,
                                              registeredClientRepository,
                                              "rest-token-client");
  }

  private void deleteAsAdministrator(Grants grants) {
    String clientId = Base64.getEncoder().encodeToString(grants.client().getId().getBytes());
    as("administrator", ADMINISTRATORS_ROLE, principal -> {
      tokenRest.deleteTokensByUserAndClient(grants.storedLogin(), clientId);
      return null;
    });
  }

  private <T> T as(String login, String role, Function<Principal, T> call) {
    Authentication authentication = new UsernamePasswordAuthenticationToken(login,
                                                                            "n/a",
                                                                            List.of(new SimpleGrantedAuthority(role)));
    SecurityContextHolder.getContext().setAuthentication(authentication);
    try {
      return call.apply(authentication);
    } finally {
      SecurityContextHolder.clearContext();
    }
  }

  private void assertTokensOfTheOtherClientKept(Grants grants) {
    assertThat(tokenDao.findById(grants.storedOfOtherClient().getId())).isPresent();
    assertThat(tokenDao.findById(grants.typedOfOtherClient().getId())).isPresent();
  }

}
