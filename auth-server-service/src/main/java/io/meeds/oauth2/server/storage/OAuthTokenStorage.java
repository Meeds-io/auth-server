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

import static io.meeds.oauth2.server.util.EntityMapper.hashToken;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_USED;

import java.time.Instant;
import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.stereotype.Component;

import org.exoplatform.services.listener.ListenerService;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.entity.OAuthTokenEntity;
import io.meeds.oauth2.server.model.OAuthAccessToken;
import io.meeds.oauth2.server.util.EntityMapper;

@Component
public class OAuthTokenStorage implements OAuth2AuthorizationService {

  @Autowired
  private OAuthClientStorage      oAuthClientStorage;

  @Autowired
  private OAuthTokenCachedStorage cachedStorage;

  @Autowired
  private OAuthTokenDao           dao;

  @Autowired
  private ListenerService         listenerService;

  /**
   * Saves an authorization, see {@link OAuthTokenCachedStorage#save}. When the
   * save is refused, the cache is cleared before the refusal is thrown: the
   * refusal means the store does not hold the authorization, which a cached
   * entry may still hold.
   *
   * @param authorization {@link OAuth2Authorization} to save
   * @throws OAuth2AuthenticationException with the {@code invalid_grant} error
   *           when the save is refused
   */
  @Override
  public void save(OAuth2Authorization authorization) {
    try {
      cachedStorage.save(authorization);
    } catch (OAuth2AuthenticationException e) {
      cachedStorage.evictCache();
      throw e;
    }
  }

  @Override
  public void remove(OAuth2Authorization authorization) {
    cachedStorage.remove(authorization);
  }

  @Override
  public OAuth2Authorization findById(String id) {
    OAuth2Authorization oAuth2Authorization = cachedStorage.findById(id);
    if (oAuth2Authorization != null) {
      listenerService.broadcast(TOKEN_USED, oAuth2Authorization, null);
    }
    return oAuth2Authorization;
  }

  /**
   * Finds an authorization by one of its tokens. The lookup goes through the
   * cache by the hash of the token, which is deterministic (an encryption can be
   * randomized) and computed with the platform's key.
   *
   * @param token value of the token, null for none
   * @param tokenType type of the token, null to search every kind of token
   * @return the {@link OAuth2Authorization}, null when none exists
   */
  @Override
  public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
    if (token == null) {
      return null;
    }
    OAuth2Authorization oAuth2Authorization = cachedStorage.findByTokenHash(hashToken(token, cachedStorage.getHmacKey()),
                                                                           tokenType);
    if (oAuth2Authorization != null) {
      listenerService.broadcast(TOKEN_USED, oAuth2Authorization, null);
    }
    return oAuth2Authorization;
  }

  public List<OAuthAccessToken> findByUserAndClientId(String username, String clientId) {
    clientId = getClientId(clientId);
    return dao.findByAccessTokenValueNotNullAndPrincipalNameAndRegisteredClientId(username, clientId)
              .stream()
              .map(EntityMapper::toSimplifiedObject)
              .toList();
  }

  /**
   * @param username the login whose tokens are listed
   * @param ignoreCase true to match the principal name ignoring case, false to
   *          use the database's own comparison
   * @return the tokens of the login
   */
  public List<OAuthAccessToken> findByUser(String username, boolean ignoreCase) {
    List<OAuthTokenEntity> entities = ignoreCase ? dao.findByAccessTokenValueNotNullAndPrincipalNameIgnoreCase(username)
                                                 : dao.findByAccessTokenValueNotNullAndPrincipalName(username);
    return entities.stream()
                   .map(EntityMapper::toSimplifiedObject)
                   .toList();
  }

  public List<OAuthAccessToken> findByClientId(String clientId) {
    clientId = getClientId(clientId);
    return dao.findByAccessTokenValueNotNullAndRegisteredClientId(clientId)
              .stream()
              .map(EntityMapper::toSimplifiedObject)
              .toList();
  }

  /**
   * @param username the login whose authorizations for the client are deleted
   * @param clientId the identifier of the client
   * @param ignoreCase true to match the principal name ignoring case, false to
   *          use the database's own comparison
   */
  public void deleteByUserAndClientId(String username, String clientId, boolean ignoreCase) {
    try {
      clientId = getClientId(clientId);
      List<OAuthTokenEntity> entities = ignoreCase ? dao.findByPrincipalNameIgnoreCaseAndRegisteredClientId(username, clientId)
                                                   : dao.findByPrincipalNameAndRegisteredClientId(username, clientId);
      entities.stream()
              .map(EntityMapper::toObject)
              .forEach(this::remove);
    } finally {
      cachedStorage.evictCache();
    }
  }

  public void deleteByClientId(String clientId) {
    try {
      clientId = getClientId(clientId);
      dao.findByRegisteredClientId(clientId)
         .stream()
         .map(EntityMapper::toObject)
         .forEach(this::remove);
    } finally {
      cachedStorage.evictCache();
    }
  }

  /**
   * @param username the login whose authorizations are deleted
   * @param ignoreCase true to match the principal name ignoring case, false to
   *          use the database's own comparison
   */
  public void deleteByUser(String username, boolean ignoreCase) {
    try {
      List<OAuthTokenEntity> entities = ignoreCase ? dao.findByPrincipalNameIgnoreCase(username)
                                        : dao.findByPrincipalName(username);
      entities.stream()
              .map(EntityMapper::toObject)
              .forEach(this::remove);
    } finally {
      cachedStorage.evictCache();
    }
  }

  public int cleanExpiredTokens() {
    try {
      List<OAuthTokenEntity> expiredTokens = dao.findExpiredTokens(Instant.now());
      expiredTokens.stream()
                   .map(EntityMapper::toObject)
                   .forEach(this::remove);
      return expiredTokens.size();
    } finally {
      cachedStorage.evictCache();
    }
  }

  private String getClientId(String clientId) {
    RegisteredClient client = oAuthClientStorage.findByClientId(clientId);
    if (client != null) {
      return client.getClientId();
    } else {
      return clientId;
    }
  }

}
