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

import static io.meeds.oauth2.server.util.EntityMapper.STORED_AUTHORIZATION_MARK;
import static io.meeds.oauth2.server.util.EntityMapper.toEntity;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_CREATED;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_DELETED;
import static io.meeds.oauth2.server.util.OAuthEventType.TOKEN_UPDATED;

import java.util.Optional;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.stereotype.Component;

import org.exoplatform.services.listener.ListenerService;
import org.exoplatform.web.security.codec.CodecInitializer;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.entity.OAuthTokenEntity;
import io.meeds.oauth2.server.util.EntityMapper;

import lombok.SneakyThrows;
import lombok.extern.slf4j.Slf4j;

@Component
@Slf4j
public class OAuthTokenCachedStorage {

  public static final String CACHE_NAME = "oauth.tokens";

  @Autowired
  private OAuthTokenDao      dao;

  @Autowired
  private CodecInitializer   codecInitializer;

  @Autowired
  private ListenerService    listenerService;

  private String             hmacKey;

  /**
   * Saves an authorization: inserts it when it is new, updates it otherwise.
   * An authorization read from the store (a grant found it and adds its
   * tokens) or that carries a refresh token is only ever updated, in one
   * statement that writes nothing when the authorization does not exist: a new
   * authorization (authorization request, client credentials, device
   * authorization) is neither read from the store nor carries a refresh
   * token. A deleted or revoked authorization of either kind is never written
   * again: its save is refused.
   *
   * The cache is cleared once the save succeeded. A refused save throws before
   * that, so it clears nothing here: {@link OAuthTokenStorage#save} clears it
   * when the save is refused. The clear also drops the results of the loads of
   * the finders that are in flight on this node (see {@link #findById(String)}).
   *
   * @param authorization {@link OAuth2Authorization} to save
   * @throws OAuth2AuthenticationException with the {@code invalid_grant} error
   *           when the authorization was read from the store or carries a
   *           refresh token and does not exist
   */
  @CacheEvict(cacheNames = CACHE_NAME, allEntries = true)
  public void save(OAuth2Authorization authorization) { // NOSONAR
    OAuthTokenEntity existingEntity = dao.findById(authorization.getId())
                                         .orElse(null);
    OAuthTokenEntity entityToSave = toEntity(authorization, getHmacKey());
    if (isOfAStoredAuthorization(authorization)) {
      if (existingEntity == null || dao.updateExisting(entityToSave) != 1) {
        log.debug("Refused to save the authorization {}, which does not exist", authorization.getId());
        throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                                                                "The authorization is no longer valid",
                                                                null));
      }
      listenerService.broadcast(TOKEN_UPDATED,
                                EntityMapper.toObject(existingEntity),
                                EntityMapper.toObject(entityToSave));
    } else {
      OAuthTokenEntity savedEntity = dao.save(entityToSave);
      if (existingEntity == null) {
        listenerService.broadcast(TOKEN_CREATED,
                                  null,
                                  EntityMapper.toObject(savedEntity));
      } else {
        listenerService.broadcast(TOKEN_UPDATED,
                                  EntityMapper.toObject(existingEntity),
                                  EntityMapper.toObject(savedEntity));
      }
    }
  }

  @CacheEvict(cacheNames = CACHE_NAME, allEntries = true)
  public void remove(OAuth2Authorization authorization) {
    OAuth2Authorization existingOAuth2Authorization = findById(authorization.getId());
    if (existingOAuth2Authorization != null) {
      dao.deleteById(authorization.getId());
      listenerService.broadcast(TOKEN_DELETED, existingOAuth2Authorization, existingOAuth2Authorization);
    }
  }

  /**
   * Finds an authorization by its identifier, from the cache or else from the
   * store. The cache loads a missing entry once per key and drops a load that a
   * clear of the cache overtook ({@code sync}): a load that read the
   * authorization before it was deleted, and ends after the deletion cleared
   * the cache, does not put it back in the cache of this node. The cache keeps
   * no entry for an authorization that does not exist.
   * <p>
   * This is not absolute: a load already past its check when the cache is
   * cleared still writes its value, and so does a load that reads the row after
   * the clear when the deletion commits later; the cache's time to live bounds
   * both.
   *
   * @param id identifier of the authorization
   * @return the {@link OAuth2Authorization}, null when none exists
   */
  @Cacheable(cacheNames = CACHE_NAME, sync = true)
  public OAuth2Authorization findById(String id) {
    return dao.findById(id)
              .map(EntityMapper::toObject)
              .orElse(null);
  }

  /**
   * Finds an authorization by the hash of one of its tokens, from the cache or
   * else from the store. As {@link #findById(String)}, the cache loads a
   * missing entry once per key and drops a load that a clear of the cache
   * overtook ({@code sync}): a deleted authorization is not put back in the
   * cache of this node by a lookup that overlapped its deletion, within the
   * limits {@link #findById(String)} states. The key of the entry is the hash
   * of the token and its type, never the value of the token.
   *
   * @param tokenHash hash of the value of the token, as
   *          {@link EntityMapper#hashToken(String, String)} computes it with
   *          {@link #getHmacKey()}; a null hash finds nothing and reads
   *          nothing, since the store would read it as {@code IS NULL}
   * @param tokenType type of the token, null to search every kind of token
   * @return the {@link OAuth2Authorization}, null when none exists
   */
  @Cacheable(cacheNames = CACHE_NAME, key = "{#root.args[0], #root.args[1]}", sync = true)
  public OAuth2Authorization findByTokenHash(String tokenHash, OAuth2TokenType tokenType) {
    if (tokenHash == null) {
      return null;
    } else if (tokenType == null) {
      return dao.findByTokenHash(tokenHash)
                .map(EntityMapper::toObject)
                .orElse(null);
    } else {
      Optional<OAuthTokenEntity> entityOptional = switch (tokenType.getValue()) {
      case OAuth2ParameterNames.STATE -> dao.findByStateHash(tokenHash);
      case OAuth2ParameterNames.CODE -> dao.findByAuthorizationCodeHash(tokenHash);
      case OAuth2ParameterNames.ACCESS_TOKEN -> dao.findByAccessTokenHash(tokenHash);
      case OAuth2ParameterNames.REFRESH_TOKEN -> dao.findByRefreshTokenHash(tokenHash);
      case OidcParameterNames.ID_TOKEN -> dao.findByOidcIdTokenHash(tokenHash);
      case OAuth2ParameterNames.USER_CODE -> dao.findByUserCodeHash(tokenHash);
      case OAuth2ParameterNames.DEVICE_CODE -> dao.findByDeviceCodeHash(tokenHash);
      default -> Optional.empty();
      };
      return entityOptional.map(EntityMapper::toObject)
                           .orElse(null);
    }
  }

  @CacheEvict(cacheNames = CACHE_NAME, allEntries = true)
  public void evictCache() {
    log.debug("Evict all Cache Entries {}", CACHE_NAME);
  }

  @SneakyThrows
  public String getHmacKey() {
    if (hmacKey == null) {
      hmacKey = codecInitializer.getCodec().encode("platform-based-key-to-hash-v1");
    }
    return hmacKey;
  }

  /**
   * @param authorization the authorization to save
   * @return true when the authorization was read from the store, or carries a
   *         refresh token, which a new authorization never does
   */
  private static boolean isOfAStoredAuthorization(OAuth2Authorization authorization) {
    return authorization.getRefreshToken() != null
           || authorization.getAttribute(STORED_AUTHORIZATION_MARK) != null;
  }
}
