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

import static io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.authorization;
import static io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.client;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import java.security.Principal;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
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
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.model.OAuthConsent;
import io.meeds.oauth2.server.service.OAuthLoginCaseRule;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures.Grants;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;

/**
 * Runs what a user does with their own authorizations (listing them, deleting
 * all of them, deleting those of one client) through the REST endpoint the
 * Spring context scans, with its method security, the service and the stores,
 * on HSQLDB. The ignore-case queries of the principal name run on HSQLDB here;
 * the principal-name index does not serve them.
 */
@DisplayName("A user lists and deletes their own OAuth authorizations")
class OAuthConsentRestIntegrationTest extends OAuthServiceIntegrationTestSupport {

  private static final String               USERS_ROLE = "users";

  @Autowired
  private OAuthConsentRest                  consentRest;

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
  @DisplayName("The authorizations of a user are deleted under any spelling of the login when the organization store matches logins in any case")
  void userDeletesTheAuthorizationsUnderAnySpellingOfTheLogin(String insensitive) {
    RegisteredClient client = client("rest-client-" + UUID.randomUUID());
    registeredClientRepository.save(client);
    String suffix = UUID.randomUUID().toString();
    String storedLogin = "john-" + suffix;
    String typedLogin = "John-" + suffix;
    String otherLogin = "johnny-" + suffix;
    OAuth2Authorization storedAuthorization = authorization(client, storedLogin);
    OAuth2Authorization typedAuthorization = authorization(client, typedLogin);
    OAuth2Authorization otherAuthorization = authorization(client, otherLogin);
    OAuthGrantsTestFixtures.saveAll(authorizationService,
                                    authorizationConsentService,
                                    client,
                                    storedAuthorization,
                                    typedAuthorization,
                                    otherAuthorization);

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> asUser(storedLogin, principal -> {
                                                         consentRest.deleteConsentsByUser(principal);
                                                         return null;
                                                       }));

    assertThat(tokenDao.findById(storedAuthorization.getId())).isEmpty();
    assertThat(tokenDao.findById(typedAuthorization.getId())).isEmpty();
    assertThat(authorizationConsentService.findById(client.getId(), storedLogin)).isNull();
    assertThat(authorizationConsentService.findById(client.getId(), typedLogin)).isNull();
    assertThat(tokenDao.findById(otherAuthorization.getId())).isPresent();
    assertThat(authorizationConsentService.findById(client.getId(), otherLogin)).isNotNull();
  }

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The authorizations of a user for one client are deleted under any spelling of the login when the organization store matches logins in any case")
  void userDeletesTheAuthorizationsOfOneClientUnderAnySpellingOfTheLogin(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> deleteClientAsUser(grants));

    assertThat(tokenDao.findById(grants.stored().getId())).isEmpty();
    assertThat(tokenDao.findById(grants.typed().getId())).isEmpty();
    assertThat(authorizationConsentService.findById(grants.client().getId(), grants.storedLogin())).isNull();
    assertThat(authorizationConsentService.findById(grants.client().getId(), grants.typedLogin())).isNull();
    assertThat(tokenDao.findById(grants.other().getId())).isPresent();
    assertThat(authorizationConsentService.findById(grants.client().getId(), grants.otherLogin())).isNotNull();
    assertGrantsOfTheOtherClientKept(grants);
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The authorizations of a user for one client are deleted with the database's own comparison when the organization store does not match logins in any case")
  void userDeletesTheAuthorizationsOfOneClientWithTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    Grants grants = seed();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> deleteClientAsUser(grants));

    assertThat(tokenDao.findById(grants.stored().getId())).isEmpty();
    assertThat(authorizationConsentService.findById(grants.client().getId(), grants.storedLogin())).isNull();
    // HSQLDB compares principal names as they are spelled
    assertThat(tokenDao.findById(grants.typed().getId())).isPresent();
    assertThat(authorizationConsentService.findById(grants.client().getId(), grants.typedLogin())).isNotNull();
    assertThat(tokenDao.findById(grants.other().getId())).isPresent();
    assertGrantsOfTheOtherClientKept(grants);
  }

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The consents of a user are listed under any spelling of the login when the organization store matches logins in any case")
  void userListsTheConsentsUnderAnySpellingOfTheLogin(String insensitive) {
    Grants grants = seed();
    AtomicReference<List<OAuthConsent>> consents = new AtomicReference<>();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> consents.set(asUser(grants.storedLogin(), consentRest::getConsents)));

    assertThat(consents.get()).extracting(OAuthConsent::clientId, OAuthConsent::username)
                           .containsExactlyInAnyOrder(tuple(grants.client().getId(), grants.storedLogin()),
                                                      tuple(grants.client().getId(), grants.typedLogin()),
                                                      tuple(grants.otherClient().getId(), grants.storedLogin()),
                                                      tuple(grants.otherClient().getId(), grants.typedLogin()));
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The consents of a user are listed with the database's own comparison when the organization store does not match logins in any case")
  void userListsTheConsentsWithTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) {
    Grants grants = seed();
    AtomicReference<List<OAuthConsent>> consents = new AtomicReference<>();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule,
                                                       insensitive,
                                                       () -> consents.set(asUser(grants.storedLogin(), consentRest::getConsents)));

    assertThat(consents.get()).extracting(OAuthConsent::clientId, OAuthConsent::username)
                           .containsExactlyInAnyOrder(tuple(grants.client().getId(), grants.storedLogin()),
                                                      tuple(grants.otherClient().getId(), grants.storedLogin()));
  }

  private Grants seed() {
    return OAuthGrantsTestFixtures.seedGrants(authorizationService,
                                              authorizationConsentService,
                                              registeredClientRepository,
                                              "rest-client");
  }

  private void deleteClientAsUser(Grants grants) {
    String clientId = Base64.getEncoder().encodeToString(grants.client().getId().getBytes());
    asUser(grants.storedLogin(), principal -> {
      consentRest.deleteConsentByUserAndClient(principal, clientId);
      return null;
    });
  }

  private void assertGrantsOfTheOtherClientKept(Grants grants) {
    assertThat(tokenDao.findById(grants.storedOfOtherClient().getId())).isPresent();
    assertThat(tokenDao.findById(grants.typedOfOtherClient().getId())).isPresent();
    assertThat(authorizationConsentService.findById(grants.otherClient().getId(), grants.storedLogin())).isNotNull();
    assertThat(authorizationConsentService.findById(grants.otherClient().getId(), grants.typedLogin())).isNotNull();
  }

  private <T> T asUser(String login, Function<Principal, T> call) {
    Authentication authentication = new UsernamePasswordAuthenticationToken(login,
                                                                            "n/a",
                                                                            List.of(new SimpleGrantedAuthority(USERS_ROLE)));
    SecurityContextHolder.getContext().setAuthentication(authentication);
    try {
      return call.apply(authentication);
    } finally {
      SecurityContextHolder.clearContext();
    }
  }

}
