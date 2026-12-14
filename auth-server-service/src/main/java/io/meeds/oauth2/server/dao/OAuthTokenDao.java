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
package io.meeds.oauth2.server.dao;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import io.meeds.oauth2.server.entity.OAuthTokenEntity;

public interface OAuthTokenDao extends JpaRepository<OAuthTokenEntity, String> {

  Optional<OAuthTokenEntity> findByStateHash(String state);

  Optional<OAuthTokenEntity> findByAuthorizationCodeHash(String token);

  Optional<OAuthTokenEntity> findByAccessTokenHash(String token);

  Optional<OAuthTokenEntity> findByRefreshTokenHash(String token);

  Optional<OAuthTokenEntity> findByOidcIdTokenHash(String token);

  Optional<OAuthTokenEntity> findByUserCodeHash(String token);

  Optional<OAuthTokenEntity> findByDeviceCodeHash(String token);

  @Query("""
      SELECT t from OAuthToken t
      WHERE t.stateHash = :hash
      OR t.authorizationCodeHash = :hash
      OR t.accessTokenHash = :hash
      OR t.refreshTokenHash = :hash
      OR t.oidcIdTokenHash = :hash
      OR t.userCodeHash = :hash
      OR t.deviceCodeHash = :hash
      """)
  Optional<OAuthTokenEntity> findByTokenHash(
                                             @Param("hash")
                                             String hash);

  List<OAuthTokenEntity> findByAccessTokenValueNotNullAndPrincipalNameAndRegisteredClientId(String userName, String clientId);

  List<OAuthTokenEntity> findByPrincipalNameAndRegisteredClientId(String userName, String clientId);

  List<OAuthTokenEntity> findByAccessTokenValueNotNullAndRegisteredClientId(String clientId);

  List<OAuthTokenEntity> findByRegisteredClientId(String clientId);

  List<OAuthTokenEntity> findByAccessTokenValueNotNullAndPrincipalName(String username);

  /**
   * The principal-name index does not serve this query: it runs only when a
   * user lists their tokens.
   *
   * @param username a login
   * @return the authorizations with an access token whose principal name is that
   *         login, ignoring case
   */
  @Query("""
      SELECT t FROM OAuthToken t
      WHERE t.accessTokenValue IS NOT NULL
      AND LOWER(t.principalName) = LOWER(:username)
      """)
  List<OAuthTokenEntity> findByAccessTokenValueNotNullAndPrincipalNameIgnoreCase(
                                                                                 @Param("username")
                                                                                 String username);

  List<OAuthTokenEntity> findByPrincipalName(String username);

  /**
   * The principal-name index does not serve this query: it runs only when the
   * authorizations of an account are deleted.
   *
   * @param username a login
   * @return the authorizations whose principal name is that login, ignoring case
   */
  @Query("""
      SELECT t FROM OAuthToken t
      WHERE LOWER(t.principalName) = LOWER(:username)
      """)
  List<OAuthTokenEntity> findByPrincipalNameIgnoreCase(
                                                       @Param("username")
                                                       String username);

  /**
   * The principal-name index does not serve this query: it runs only when the
   * authorizations of an account for a client are deleted.
   *
   * @param username a login
   * @param clientId the identifier of the registered client
   * @return the authorizations of that client whose principal name is that
   *         login, ignoring case
   */
  @Query("""
      SELECT t FROM OAuthToken t
      WHERE LOWER(t.principalName) = LOWER(:username)
      AND t.registeredClientId = :clientId
      """)
  List<OAuthTokenEntity> findByPrincipalNameIgnoreCaseAndRegisteredClientId(
                                                                            @Param("username")
                                                                            String username,
                                                                            @Param("clientId")
                                                                            String clientId);

  @Query("""
      SELECT t from OAuthToken t
      WHERE (t.authorizationCodeExpiresAt IS NULL OR t.authorizationCodeExpiresAt < :dateNow)
      AND (t.accessTokenExpiresAt IS NULL OR t.accessTokenExpiresAt < :dateNow)
      AND (t.refreshTokenExpiresAt IS NULL OR t.refreshTokenExpiresAt < :dateNow)
      AND (t.oidcIdTokenExpiresAt IS NULL OR t.oidcIdTokenExpiresAt < :dateNow)
      AND (t.userCodeExpiresAt IS NULL OR t.userCodeExpiresAt < :dateNow)
      AND (t.deviceCodeExpiresAt IS NULL OR t.deviceCodeExpiresAt < :dateNow)
      """)
  List<OAuthTokenEntity> findExpiredTokens(
                                           @Param("dateNow")
                                           Instant now);

  /**
   * Updates the row of an authorization, in one statement and one
   * transaction, and only if the row exists. Every column of the entity is
   * written, as a save of the entity does, the columns left empty included.
   *
   * @param entity the authorization to write, which {@code id} designates
   * @return the number of rows updated: 1, or 0 when there is no such row
   */
  @Transactional
  @Modifying
  @Query("""
      UPDATE OAuthToken t SET
      t.registeredClientId = :#{#entity.registeredClientId},
      t.principalName = :#{#entity.principalName},
      t.authorizationGrantType = :#{#entity.authorizationGrantType},
      t.authorizedScopes = :#{#entity.authorizedScopes},
      t.attributes = :#{#entity.attributes},
      t.state = :#{#entity.state},
      t.stateHash = :#{#entity.stateHash},
      t.authorizationCodeValue = :#{#entity.authorizationCodeValue},
      t.authorizationCodeHash = :#{#entity.authorizationCodeHash},
      t.authorizationCodeIssuedAt = :#{#entity.authorizationCodeIssuedAt},
      t.authorizationCodeExpiresAt = :#{#entity.authorizationCodeExpiresAt},
      t.authorizationCodeMetadata = :#{#entity.authorizationCodeMetadata},
      t.accessTokenValue = :#{#entity.accessTokenValue},
      t.accessTokenHash = :#{#entity.accessTokenHash},
      t.accessTokenIssuedAt = :#{#entity.accessTokenIssuedAt},
      t.accessTokenExpiresAt = :#{#entity.accessTokenExpiresAt},
      t.accessTokenType = :#{#entity.accessTokenType},
      t.accessTokenScopes = :#{#entity.accessTokenScopes},
      t.accessTokenMetadata = :#{#entity.accessTokenMetadata},
      t.accessTokenClaims = :#{#entity.accessTokenClaims},
      t.refreshTokenValue = :#{#entity.refreshTokenValue},
      t.refreshTokenHash = :#{#entity.refreshTokenHash},
      t.refreshTokenIssuedAt = :#{#entity.refreshTokenIssuedAt},
      t.refreshTokenExpiresAt = :#{#entity.refreshTokenExpiresAt},
      t.refreshTokenMetadata = :#{#entity.refreshTokenMetadata},
      t.oidcIdTokenValue = :#{#entity.oidcIdTokenValue},
      t.oidcIdTokenHash = :#{#entity.oidcIdTokenHash},
      t.oidcIdTokenIssuedAt = :#{#entity.oidcIdTokenIssuedAt},
      t.oidcIdTokenExpiresAt = :#{#entity.oidcIdTokenExpiresAt},
      t.oidcIdTokenMetadata = :#{#entity.oidcIdTokenMetadata},
      t.oidcIdTokenClaims = :#{#entity.oidcIdTokenClaims},
      t.userCodeValue = :#{#entity.userCodeValue},
      t.userCodeHash = :#{#entity.userCodeHash},
      t.userCodeIssuedAt = :#{#entity.userCodeIssuedAt},
      t.userCodeExpiresAt = :#{#entity.userCodeExpiresAt},
      t.userCodeMetadata = :#{#entity.userCodeMetadata},
      t.deviceCodeValue = :#{#entity.deviceCodeValue},
      t.deviceCodeHash = :#{#entity.deviceCodeHash},
      t.deviceCodeIssuedAt = :#{#entity.deviceCodeIssuedAt},
      t.deviceCodeExpiresAt = :#{#entity.deviceCodeExpiresAt},
      t.deviceCodeMetadata = :#{#entity.deviceCodeMetadata}
      WHERE t.id = :#{#entity.id}
      """)
  int updateExisting(
                     @Param("entity")
                     OAuthTokenEntity entity);

}
