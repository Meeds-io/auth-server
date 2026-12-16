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
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import org.exoplatform.services.organization.User;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.service.OAuthLoginCaseRule;
import io.meeds.oauth2.server.test.OAuthGrantsTestFixtures;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;

/**
 * Runs the deletion and the disabling of an account through the listener the
 * Spring context scans, with the stores, on HSQLDB. The ignore-case queries of
 * the principal name run on HSQLDB here; the principal-name index does not
 * serve them.
 */
@DisplayName("Deletion of the OAuth authorizations of an account that is deleted or disabled")
class OauthUserAuthorizationCleanupListenerIntegrationTest extends OAuthServiceIntegrationTestSupport {

  @Autowired
  private OauthUserAuthorizationCleanupListener cleanupListener;

  @Autowired
  private OAuth2AuthorizationService            authorizationService;

  @Autowired
  private OAuth2AuthorizationConsentService     authorizationConsentService;

  @Autowired
  private RegisteredClientRepository            registeredClientRepository;

  @Autowired
  private OAuthTokenDao                         tokenDao;

  @Autowired
  private OAuthLoginCaseRule                   loginCaseRule;

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The authorizations of a deleted account are deleted under any spelling of its login when the organization store matches logins in any case")
  void postDeleteDeletesTheAuthorizationsUnderAnySpellingOfTheLogin(String insensitive) throws Exception {
    Accounts accounts = new Accounts();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> {
      try {
        cleanupListener.postDelete(user(accounts.storedLogin, true));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    });

    accounts.assertAccountDeletedAndOtherKept();
  }

  @ParameterizedTest
  @ValueSource(strings = { "true", "TRUE" })
  @DisplayName("The authorizations of a disabled account are deleted under any spelling of its login when the organization store matches logins in any case")
  void postSetEnabledDeletesTheAuthorizationsOfADisabledAccountUnderAnySpellingOfTheLogin(String insensitive) throws Exception {
    Accounts accounts = new Accounts();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> {
      try {
        cleanupListener.postSetEnabled(user(accounts.storedLogin, false));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    });

    accounts.assertAccountDeletedAndOtherKept();
  }

  @Test
  @DisplayName("The authorizations of an account that is enabled are kept")
  void postSetEnabledKeepsTheAuthorizationsOfAnEnabledAccount() throws Exception {
    Accounts accounts = new Accounts();

    cleanupListener.postSetEnabled(user(accounts.storedLogin, true));

    assertThat(tokenDao.findById(accounts.storedAuthorization.getId())).isPresent();
    assertThat(tokenDao.findById(accounts.typedAuthorization.getId())).isPresent();
    assertThat(tokenDao.findById(accounts.otherAuthorization.getId())).isPresent();
  }

  @ParameterizedTest
  @ValueSource(strings = { "false", "FALSE", "off" })
  @DisplayName("The database's own comparison applies when the organization store does not match logins in any case")
  void postDeleteUsesTheDatabaseComparisonWhenLoginsAreNotMatchedInAnyCase(String insensitive) throws Exception {
    Accounts accounts = new Accounts();

    OAuthGrantsTestFixtures.withLoginsMatchedInAnyCase(loginCaseRule, insensitive, () -> {
      try {
        cleanupListener.postDelete(user(accounts.storedLogin, true));
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    });

    assertThat(tokenDao.findById(accounts.storedAuthorization.getId())).isEmpty();
    assertThat(authorizationConsentService.findById(accounts.client.getId(), accounts.storedLogin)).isNull();
    // HSQLDB compares principal names as they are spelled
    assertThat(tokenDao.findById(accounts.typedAuthorization.getId())).isPresent();
    assertThat(authorizationConsentService.findById(accounts.client.getId(), accounts.typedLogin)).isNotNull();
  }

  private static User user(String login, boolean enabled) {
    User user = mock(User.class);
    when(user.getUserName()).thenReturn(login);
    when(user.isEnabled()).thenReturn(enabled);
    return user;
  }

  /**
   * An account as stored, the same login spelled in another case, and another
   * account whose login only contains it, each with an authorization and a
   * consent
   */
  private final class Accounts {

    private final RegisteredClient    client;

    private final String              storedLogin;

    private final String              typedLogin;

    private final String              otherLogin;

    private final OAuth2Authorization storedAuthorization;

    private final OAuth2Authorization typedAuthorization;

    private final OAuth2Authorization otherAuthorization;

    private Accounts() {
      client = client("cleanup-client-" + UUID.randomUUID());
      registeredClientRepository.save(client);
      String suffix = UUID.randomUUID().toString();
      storedLogin = "john-" + suffix;
      typedLogin = "John-" + suffix;
      otherLogin = "johnny-" + suffix;
      storedAuthorization = authorization(client, storedLogin);
      typedAuthorization = authorization(client, typedLogin);
      otherAuthorization = authorization(client, otherLogin);
      OAuthGrantsTestFixtures.saveAll(authorizationService,
                                      authorizationConsentService,
                                      client,
                                      storedAuthorization,
                                      typedAuthorization,
                                      otherAuthorization);
    }

    private void assertAccountDeletedAndOtherKept() {
      assertThat(tokenDao.findById(storedAuthorization.getId())).isEmpty();
      assertThat(tokenDao.findById(typedAuthorization.getId())).isEmpty();
      assertThat(authorizationConsentService.findById(client.getId(), storedLogin)).isNull();
      assertThat(authorizationConsentService.findById(client.getId(), typedLogin)).isNull();
      assertThat(tokenDao.findById(otherAuthorization.getId())).isPresent();
      assertThat(authorizationConsentService.findById(client.getId(), otherLogin)).isNotNull();
    }

  }

}
