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
package io.meeds.oauth2.server.storage;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.sql.Clob;
import java.sql.SQLException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.AdditionalAnswers;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.test.util.ReflectionTestUtils;

import org.exoplatform.services.listener.ListenerService;
import org.exoplatform.web.security.codec.CodecInitializer;

import io.meeds.commons.utils.StringEncryptedConverter;
import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.entity.OAuthTokenEntity;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;
import io.meeds.oauth2.server.util.EntityMapper;

import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;

/**
 * Saves authorizations through the Spring context on HSQLDB, as the
 * authorization server's flows do: a new authorization is inserted, one that
 * exists is updated, and an authorization that carries a refresh token is never
 * inserted, as it only exists as the update of a row a grant found.
 */
@DisplayName("OAuth authorization storage: insert, update, and a deleted authorization is never written again")
class OAuthTokenStorageIntegrationTest extends OAuthServiceIntegrationTestSupport {

  @Autowired
  private OAuth2AuthorizationService authorizationService;

  @Autowired
  private RegisteredClientRepository registeredClientRepository;

  @Autowired
  private OAuthTokenDao              dao;

  @Autowired
  private OAuthTokenCachedStorage    storage;

  @Autowired
  private CodecInitializer           codecInitializer;

  @Autowired
  private ListenerService            listenerService;

  @Autowired
  private EntityManagerFactory       entityManagerFactory;

  @Test
  @DisplayName("The first save of an authorization code request, which carries no refresh token, inserts it")
  void firstSaveOfAnAuthorizationCodeRequestInserts() {
    RegisteredClient client = registeredClient();
    OAuth2Authorization authorization = authorizationCodeRequest(client, "user-" + UUID.randomUUID());

    authorizationService.save(authorization);

    assertThat(dao.findById(authorization.getId())).isPresent();
    assertThat(authorizationService.findById(authorization.getId())).isNotNull();
  }

  @Test
  @DisplayName("The first save of a client credentials authorization, which carries no refresh token, inserts it")
  void firstSaveOfAClientCredentialsAuthorizationInserts() {
    RegisteredClient client = registeredClient();
    OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                                                           .principalName(client.getClientId())
                                                           .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                                                           .accessToken(accessToken())
                                                           .build();

    authorizationService.save(authorization);

    assertThat(dao.findById(authorization.getId())).isPresent();
  }

  @Test
  @DisplayName("The authorization code exchange adds the refresh token to the stored authorization")
  void authorizationCodeExchangeAddsTheRefreshTokenToTheStoredAuthorization() {
    RegisteredClient client = registeredClient();
    OAuth2Authorization request = authorizationCodeRequest(client, "user-" + UUID.randomUUID());
    authorizationService.save(request);
    OAuth2RefreshToken refreshToken = refreshToken();

    authorizationService.save(OAuth2Authorization.from(request)
                                                 .accessToken(accessToken())
                                                 .refreshToken(refreshToken)
                                                 .build());

    assertThat(dao.findById(request.getId())).get().extracting("refreshTokenHash").isNotNull();
    OAuth2Authorization stored = authorizationService.findByToken(refreshToken.getTokenValue(), OAuth2TokenType.REFRESH_TOKEN);
    assertThat(stored).isNotNull();
    assertThat(stored.getId()).isEqualTo(request.getId());
  }

  @Test
  @DisplayName("A refresh that rotates the refresh token updates the stored authorization")
  void refreshThatRotatesTheRefreshTokenUpdatesTheStoredAuthorization() {
    RegisteredClient client = registeredClient();
    OAuth2Authorization issued = storeRefreshedAuthorization(client, "user-" + UUID.randomUUID());
    OAuth2RefreshToken rotated = refreshToken();

    authorizationService.save(OAuth2Authorization.from(issued)
                                                 .accessToken(accessToken())
                                                 .refreshToken(rotated)
                                                 .build());

    OAuth2Authorization stored = authorizationService.findByToken(rotated.getTokenValue(), OAuth2TokenType.REFRESH_TOKEN);
    assertThat(stored).isNotNull();
    assertThat(stored.getId()).isEqualTo(issued.getId());
    assertThat(dao.findByPrincipalNameAndRegisteredClientId(issued.getPrincipalName(), client.getId())).hasSize(1);
  }

  @Test
  @DisplayName("A deleted authorization stays deleted when it is saved: the save is refused as invalid_grant")
  void aDeletedAuthorizationStaysDeletedWhenItIsSaved() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    OAuth2Authorization stored = storeRefreshedAuthorization(client, user);
    authorizationService.remove(stored);
    assertThat(dao.findById(stored.getId())).isEmpty();
    OAuth2Authorization refreshed = OAuth2Authorization.from(stored)
                                                       .accessToken(accessToken())
                                                       .refreshToken(refreshToken())
                                                       .build();

    assertThatThrownBy(() -> authorizationService.save(refreshed)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                         e -> assertThat(e.getError()
                                                                                                          .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    assertThat(dao.findById(stored.getId())).isEmpty();
    assertThat(dao.findByPrincipalNameAndRegisteredClientId(user, client.getId())).isEmpty();
    assertThat(authorizationService.findById(stored.getId())).isNull();
  }

  @Test
  @DisplayName("A deleted authorization a grant found stays deleted when the grant saves it with no refresh token: the save is refused as invalid_grant")
  void aDeletedAuthorizationAGrantFoundStaysDeletedWhenItIsSavedWithNoRefreshToken() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    OAuth2Authorization request = authorizationCodeRequest(client, user);
    authorizationService.save(request);
    OAuth2Authorization found = authorizationService.findByToken(codeOf(request), new OAuth2TokenType(OAuth2ParameterNames.CODE));
    assertThat(found).isNotNull();
    authorizationService.remove(found);
    OAuth2Authorization exchanged = OAuth2Authorization.from(found).accessToken(accessToken()).build();

    assertThatThrownBy(() -> authorizationService.save(exchanged)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                         e -> assertThat(e.getError()
                                                                                                          .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    assertThat(dao.findById(request.getId())).isEmpty();
    assertThat(dao.findByPrincipalNameAndRegisteredClientId(user, client.getId())).isEmpty();
  }

  @Test
  @DisplayName("A deleted authorization found by its state stays deleted when the consent step saves it with its authorization code")
  void aDeletedAuthorizationFoundByItsStateStaysDeletedWhenTheConsentStepSavesIt() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    String state = "state-" + UUID.randomUUID();
    OAuth2Authorization request = OAuth2Authorization.withRegisteredClient(client)
                                                     .principalName(user)
                                                     .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                                     .authorizedScopes(Set.of(OidcScopes.OPENID))
                                                     .attribute(OAuth2ParameterNames.STATE, state)
                                                     .build();
    authorizationService.save(request);
    OAuth2Authorization found = authorizationService.findByToken(state, new OAuth2TokenType(OAuth2ParameterNames.STATE));
    assertThat(found).isNotNull();
    authorizationService.remove(found);
    Instant now = Instant.now();
    OAuth2Authorization consented = OAuth2Authorization.from(found)
                                                       .token(new OAuth2AuthorizationCode("code-" + UUID.randomUUID(),
                                                                                          now,
                                                                                          now.plusSeconds(300)))
                                                       .attributes(attributes -> attributes.remove(OAuth2ParameterNames.STATE))
                                                       .build();

    assertThatThrownBy(() -> authorizationService.save(consented)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                         e -> assertThat(e.getError()
                                                                                                          .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    assertThat(dao.findById(request.getId())).isEmpty();
  }

  @Test
  @DisplayName("An authorization a grant found is updated with the tokens it adds, with no refresh token, and the stored row holds no mark of having been read")
  void anAuthorizationAGrantFoundIsUpdatedWithTheTokensItAdds() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    OAuth2Authorization request = authorizationCodeRequest(client, user);
    authorizationService.save(request);
    OAuth2Authorization found = authorizationService.findByToken(codeOf(request), new OAuth2TokenType(OAuth2ParameterNames.CODE));
    assertThat(found).isNotNull();

    authorizationService.save(OAuth2Authorization.from(found).accessToken(accessToken()).build());

    assertThat(dao.findByPrincipalNameAndRegisteredClientId(user, client.getId())).hasSize(1);
    OAuthTokenEntity row = dao.findById(request.getId()).orElseThrow();
    assertThat(row.getAccessTokenHash()).isNotNull();
    assertThat(row.getAttributes()).doesNotContainKey(EntityMapper.STORED_AUTHORIZATION_MARK);
  }

  @Test
  @DisplayName("An authorization carrying a refresh token that was never stored is refused and not inserted")
  void refreshedAuthorizationNeverStoredIsRefusedAndNotInserted() {
    RegisteredClient client = registeredClient();
    OAuth2Authorization authorization = refreshedAuthorization(client, "user-" + UUID.randomUUID());

    assertThatThrownBy(() -> authorizationService.save(authorization)).isInstanceOf(OAuth2AuthenticationException.class);

    assertThat(dao.findById(authorization.getId())).isEmpty();
  }

  @Test
  @DisplayName("A deleted authorization is never written again")
  void aDeletedAuthorizationIsNeverWrittenAgain() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    OAuth2Authorization stored = storeRefreshedAuthorization(client, user);
    OAuth2Authorization refreshed = OAuth2Authorization.from(stored)
                                                       .accessToken(accessToken())
                                                       .refreshToken(refreshToken())
                                                       .build();
    // Deletes the row, in its own transaction, when the save reads it
    OAuthTokenDao deletingDao = mock(OAuthTokenDao.class, AdditionalAnswers.delegatesTo(dao));
    doAnswer(invocation -> {
      Optional<OAuthTokenEntity> found = dao.findById(stored.getId());
      dao.deleteById(stored.getId());
      return found;
    }).when(deletingDao).findById(stored.getId());
    OAuthTokenCachedStorage storageOverDeletingDao = storageOver(deletingDao);

    assertThatThrownBy(() -> storageOverDeletingDao.save(refreshed)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                            e -> assertThat(e.getError()
                                                                                                             .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    verify(deletingDao).findById(stored.getId());
    verify(deletingDao).updateExisting(any(OAuthTokenEntity.class));
    verify(deletingDao, never()).save(any(OAuthTokenEntity.class));
    assertThat(dao.findById(stored.getId())).isEmpty();
    assertThat(dao.findByPrincipalNameAndRegisteredClientId(user, client.getId())).isEmpty();
  }

  @Test
  @DisplayName("The update of a refreshed authorization writes every column a save of the authorization writes, the empty ones included")
  void updateOfARefreshedAuthorizationWritesEveryColumn() {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    // A stored row that holds a value in the columns the refreshed authorization leaves empty,
    // and none in those it fills
    OAuth2Authorization request = authorizationCodeRequest(client, user);
    OAuthTokenEntity initialRow = EntityMapper.toEntity(OAuth2Authorization.from(request)
                                                                           .attribute(OAuth2ParameterNames.STATE, "state-" + UUID.randomUUID())
                                                                           .build(),
                                                        storage.getHmacKey());
    initialRow.setUserCodeValue("user-code-" + UUID.randomUUID());
    initialRow.setUserCodeHash("user-code-hash");
    initialRow.setUserCodeIssuedAt(Instant.now());
    initialRow.setUserCodeExpiresAt(Instant.now().plusSeconds(60));
    initialRow.setUserCodeMetadata(Map.of("metadata", "user"));
    initialRow.setDeviceCodeValue("device-code-" + UUID.randomUUID());
    initialRow.setDeviceCodeHash("device-code-hash");
    initialRow.setDeviceCodeIssuedAt(Instant.now());
    initialRow.setDeviceCodeExpiresAt(Instant.now().plusSeconds(60));
    initialRow.setDeviceCodeMetadata(Map.of("metadata", "device"));
    dao.save(initialRow);
    OAuth2Authorization refreshed = fullyRefreshedAuthorization(client, request.getId(), user);

    // What a save of the refreshed authorization writes, as the database holds it
    OAuthTokenEntity written = EntityMapper.toEntity(refreshed, storage.getHmacKey());
    written.setId("reference-" + UUID.randomUUID());
    dao.save(written);
    OAuthTokenEntity expected = dao.findById(written.getId()).orElseThrow();
    dao.deleteById(written.getId());

    authorizationService.save(refreshed);

    OAuthTokenEntity updated = dao.findById(request.getId()).orElseThrow();
    assertThat(updated).usingRecursiveComparison().ignoringFields("id").isEqualTo(expected);
    assertThat(updated.getOidcIdTokenValue()).isNotNull();
    assertThat(updated.getAuthorizationCodeValue()).isNull();
    assertThat(updated.getState()).isNull();
    assertThat(updated.getUserCodeValue()).isNull();
    assertThat(updated.getDeviceCodeValue()).isNull();
  }

  @Test
  @DisplayName("The update of a refreshed authorization stores its tokens encrypted, as a save does: the columns hold no plaintext")
  void updateOfARefreshedAuthorizationStoresItsTokensEncrypted() throws SQLException {
    RegisteredClient client = registeredClient();
    String user = "user-" + UUID.randomUUID();
    OAuth2Authorization request = authorizationCodeRequest(client, user);
    authorizationService.save(request);
    OAuth2Authorization refreshed = fullyRefreshedAuthorization(client, request.getId(), user);

    authorizationService.save(refreshed);

    assertStoredEncrypted("ACCESS_TOKEN_VALUE", request.getId(), refreshed.getAccessToken().getToken().getTokenValue());
    assertStoredEncrypted("REFRESH_TOKEN_VALUE", request.getId(), refreshed.getRefreshToken().getToken().getTokenValue());
    assertStoredEncrypted("OIDC_ID_TOKEN_VALUE",
                          request.getId(),
                          refreshed.getToken(OidcIdToken.class).getToken().getTokenValue());
  }

  /**
   * Reads the column as the database holds it, which the entity does not:
   * the converter of the entity falls back to the raw value when it cannot
   * decode it, so that a plaintext column reads back as the token.
   */
  private void assertStoredEncrypted(String column, String id, String tokenValue) throws SQLException {
    String stored;
    try (EntityManager entityManager = entityManagerFactory.createEntityManager()) {
      Object value = entityManager.createNativeQuery("SELECT " + column + " FROM AUTH_SERVER_AUTHORIZATION WHERE ID = :id")
                                  .setParameter("id", id)
                                  .getSingleResult();
      stored = value instanceof Clob clob ? clob.getSubString(1, (int) clob.length()) : (String) value;
    }

    assertThat(stored).as(column + " as stored").isNotBlank().isNotEqualTo(tokenValue);
    assertThat(new StringEncryptedConverter().convertToEntityAttribute(stored)).as(column + " decoded").isEqualTo(tokenValue);
  }

  private RegisteredClient registeredClient() {
    String clientId = "storage-client-" + UUID.randomUUID();
    RegisteredClient client = RegisteredClient.withId(clientId + "-id")
                                              .clientId(clientId)
                                              .clientName(clientId)
                                              .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                                              .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                                              .redirectUri("https://client.com/callback")
                                              .scope(OidcScopes.OPENID)
                                              .clientSettings(ClientSettings.builder().build())
                                              .build();
    registeredClientRepository.save(client);
    return client;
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

  /**
   * Stores an authorization the way the authorization code flow does: the
   * request first, then the exchange that adds the tokens.
   */
  private OAuth2Authorization storeRefreshedAuthorization(RegisteredClient client, String principalName) {
    OAuth2Authorization request = authorizationCodeRequest(client, principalName);
    authorizationService.save(request);
    OAuth2Authorization exchanged = OAuth2Authorization.from(request)
                                                       .accessToken(accessToken())
                                                       .refreshToken(refreshToken())
                                                       .build();
    authorizationService.save(exchanged);
    return exchanged;
  }

  private static String codeOf(OAuth2Authorization authorization) {
    return authorization.getToken(OAuth2AuthorizationCode.class).getToken().getTokenValue();
  }

  private static OAuth2Authorization refreshedAuthorization(RegisteredClient client, String principalName) {
    return OAuth2Authorization.from(authorizationCodeRequest(client, principalName))
                              .accessToken(accessToken())
                              .refreshToken(refreshToken())
                              .build();
  }

  private OAuthTokenCachedStorage storageOver(OAuthTokenDao tokenDao) {
    OAuthTokenCachedStorage tokenStorage = new OAuthTokenCachedStorage();
    ReflectionTestUtils.setField(tokenStorage, "dao", tokenDao);
    ReflectionTestUtils.setField(tokenStorage, "codecInitializer", codecInitializer);
    ReflectionTestUtils.setField(tokenStorage, "listenerService", listenerService);
    return tokenStorage;
  }

  /**
   * An authorization that holds every kind of token but the authorization
   * code, and no state
   */
  private static OAuth2Authorization fullyRefreshedAuthorization(RegisteredClient client, String id, String principalName) {
    Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    OAuth2AccessToken accessToken = accessToken();
    OidcIdToken idToken = OidcIdToken.withTokenValue("id-" + UUID.randomUUID())
                                     .issuer("https://auth.example.test")
                                     .subject(principalName)
                                     .issuedAt(now)
                                     .expiresAt(now.plusSeconds(300))
                                     .build();
    return OAuth2Authorization.withRegisteredClient(client)
                              .id(id)
                              .principalName(principalName)
                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                              .authorizedScopes(Set.of(OidcScopes.OPENID, OidcScopes.PROFILE))
                              .attribute("attribute", "value")
                              .token(accessToken,
                                     metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME,
                                                              Map.of("aud", "audience")))
                              .refreshToken(refreshToken())
                              .token(idToken,
                                     metadata -> metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME,
                                                              idToken.getClaims()))
                              .build();
  }

  private static OAuth2AccessToken accessToken() {
    Instant now = Instant.now();
    return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                                 "access-" + UUID.randomUUID(),
                                 now,
                                 now.plusSeconds(300),
                                 Set.of(OidcScopes.OPENID));
  }

  private static OAuth2RefreshToken refreshToken() {
    Instant now = Instant.now();
    return new OAuth2RefreshToken("refresh-" + UUID.randomUUID(), now, now.plusSeconds(3600));
  }

}
