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
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.nullable;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.Serializable;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.test.util.ReflectionTestUtils;

import org.exoplatform.commons.cache.future.FutureCache;
import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.cache.CachedObjectSelector;
import org.exoplatform.services.cache.ExoCache;
import org.exoplatform.services.cache.ObjectCacheInfo;
import org.exoplatform.services.cache.concurrent.ConcurrentFIFOExoCache;
import org.exoplatform.services.listener.ListenerService;
import org.exoplatform.web.security.codec.AbstractCodec;
import org.exoplatform.web.security.codec.CodecInitializer;

import io.meeds.oauth2.server.dao.OAuthTokenDao;
import io.meeds.oauth2.server.entity.OAuthTokenEntity;
import io.meeds.oauth2.server.util.EntityMapper;
import io.meeds.spring.kernel.KernelCacheManagerAdapter;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxyUtil;
import ch.qos.logback.core.read.ListAppender;

/**
 * The caches are not active in the integration test context. The eviction a
 * save makes of the cached authorizations is pinned on its declaration, and the
 * other behaviours run the storages under {@code @EnableCaching} with the
 * platform's cache manager over a Kernel cache, as the platform wires them.
 * Only the store is replaced, by a mock DAO over one row, which answers a
 * lookup by the hash of a token only when it is the hash the row stores.
 */
@DisplayName("Cache of the OAuth authorizations")
class OAuthTokenCachedStorageCacheTest {

  private static final String                    HMAC_KEY      = "hmac-key";

  private static final long                      TIMEOUT_SECONDS = 10;

  private final AtomicReference<OAuthTokenEntity> store         = new AtomicReference<>();

  private volatile LoadInFlight                  heldLoad;

  private ConcurrentFIFOExoCache<Serializable, Object> kernelCache;

  private ListAppender<ILoggingEvent>            futureCacheLog;

  private Logger                                 futureCacheLogger;

  private Level                                  futureCacheLogLevel;

  private OAuthTokenDao                          dao;

  private OAuthTokenCachedStorage                cachedStorage;

  private OAuthTokenStorage                      tokenStorage;

  private AnnotationConfigApplicationContext     context;

  @BeforeEach
  void startContext() throws Exception {
    dao = mock(OAuthTokenDao.class);
    CacheService cacheService = mock(CacheService.class);
    when(cacheService.getAllCacheInstances()).thenReturn(new ArrayList<>());
    kernelCache = new ConcurrentFIFOExoCache<>(OAuthTokenCachedStorage.CACHE_NAME, 100);
    when(cacheService.getCacheInstance(OAuthTokenCachedStorage.CACHE_NAME)).thenAnswer(invocation -> kernelCache);
    when(dao.findById(anyString())).thenAnswer(invocation -> readRow());
    when(dao.findByAccessTokenHash(anyString())).thenAnswer(invocation -> readRow(OAuthTokenEntity::getAccessTokenHash,
                                                                                  invocation.getArgument(0)));
    doAnswer(invocation -> {
      store.set(null);
      return null;
    }).when(dao).deleteById(anyString());
    AbstractCodec codec = mock(AbstractCodec.class);
    when(codec.encode(anyString())).thenReturn(HMAC_KEY);
    CodecInitializer codecInitializer = mock(CodecInitializer.class);
    when(codecInitializer.getCodec()).thenReturn(codec);

    context = new AnnotationConfigApplicationContext();
    context.register(CachingConfiguration.class);
    context.registerBean("cacheManager", CacheManager.class, () -> new KernelCacheManagerAdapter(cacheService, new StandardEnvironment()));
    context.registerBean(OAuthTokenDao.class, () -> dao);
    context.registerBean(CodecInitializer.class, () -> codecInitializer);
    ListenerService listenerService = mock(ListenerService.class);
    context.registerBean(ListenerService.class, () -> listenerService);
    context.registerBean(OAuthTokenCachedStorage.class);
    context.refresh();
    // The bean the platform's cache aspect proxies
    cachedStorage = context.getBean(OAuthTokenCachedStorage.class);
    tokenStorage = new OAuthTokenStorage();
    ReflectionTestUtils.setField(tokenStorage, "oAuthClientStorage", mock(OAuthClientStorage.class));
    ReflectionTestUtils.setField(tokenStorage, "cachedStorage", cachedStorage);
    ReflectionTestUtils.setField(tokenStorage, "dao", dao);
    ReflectionTestUtils.setField(tokenStorage, "listenerService", listenerService);
    captureTheCacheReports();
  }

  private void captureTheCacheReports() {
    futureCacheLogger = (Logger) LoggerFactory.getLogger(FutureCache.class);
    futureCacheLogLevel = futureCacheLogger.getLevel();
    futureCacheLogger.setLevel(Level.DEBUG);
    // The debug lines stay in the appender of the test
    futureCacheLogger.setAdditive(false);
    futureCacheLog = new ListAppender<>();
    futureCacheLog.start();
    futureCacheLogger.addAppender(futureCacheLog);
  }

  @AfterEach
  void stopContext() {
    futureCacheLogger.detachAppender(futureCacheLog);
    futureCacheLogger.setAdditive(true);
    futureCacheLogger.setLevel(futureCacheLogLevel);
    context.close();
  }

  @Test
  @DisplayName("A save evicts every cached authorization")
  void saveEvictsEveryCachedAuthorization() throws Exception {
    CacheEvict eviction = OAuthTokenCachedStorage.class.getMethod("save", OAuth2Authorization.class)
                                                       .getAnnotation(CacheEvict.class);

    assertThat(eviction).isNotNull();
    assertThat(eviction.cacheNames()).containsExactly(OAuthTokenCachedStorage.CACHE_NAME);
    assertThat(eviction.allEntries()).isTrue();
  }

  @Test
  @DisplayName("A lookup by token that read an authorization before its deletion does not cache it once the deletion cleared the cache")
  void lookupByTokenInFlightDuringADeletionIsNotCached() throws Exception {
    OAuth2Authorization authorization = storedAuthorization();
    String token = authorization.getAccessToken().getToken().getTokenValue();
    LoadInFlight load = new LoadInFlight();
    heldLoad = load;

    CompletableFuture<OAuth2Authorization> lookup = CompletableFuture.supplyAsync(() -> tokenStorage.findByToken(token,
                                                                                                                 OAuth2TokenType.ACCESS_TOKEN));
    load.awaitRead();
    cachedStorage.remove(authorization);
    load.release();

    assertThat(lookup.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)).isNotNull();
    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.ACCESS_TOKEN)).isNull();
    verify(dao, times(2)).findByAccessTokenHash(hashOf(token));
  }

  @Test
  @DisplayName("A lookup by token that finds nothing leaves the value of the token out of the keys of the cache and of its report of the lookups that found no value")
  void lookupByTokenThatFindsNothingIsReportedByTheHash() {
    storedAuthorization();
    String token = "unknown-" + UUID.randomUUID();

    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.ACCESS_TOKEN)).isNull();

    assertThat(cacheReports()).noneMatch(report -> report.contains(token));
    // The report names the key of the lookup that found no value: the capture sees what the cache reports
    assertThat(cacheReports()).anyMatch(report -> report.contains(hashOf(token)));
    assertThat(cachedKeys()).isEmpty();
  }

  @Test
  @DisplayName("A lookup by token that finds an authorization keys the cache by the hash of the token, never by its value")
  void lookupByTokenThatFindsAnAuthorizationIsKeyedByTheHash() {
    OAuth2Authorization authorization = storedAuthorization();
    String token = authorization.getAccessToken().getToken().getTokenValue();

    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.ACCESS_TOKEN)).isNotNull();
    // The second lookup is served by the entry the first one cached
    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.ACCESS_TOKEN)).isNotNull();

    verify(dao, times(1)).findByAccessTokenHash(hashOf(token));
    assertThat(cachedKeys()).hasSize(1)
                            .allSatisfy(key -> assertThat(key.toString()).contains(hashOf(token))
                                                                         .doesNotContain(token));
    assertThat(cacheReports()).noneMatch(report -> report.contains(token));
  }

  @Test
  @DisplayName("The cache keeps the entries of a token value looked up as two token types apart")
  void lookupsOfATokenValueAsTwoTokenTypesAreKeyedApart() {
    OAuth2Authorization authorization = storedAuthorization();
    String token = authorization.getAccessToken().getToken().getTokenValue();

    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.ACCESS_TOKEN)).isNotNull();
    assertThat(tokenStorage.findByToken(token, OAuth2TokenType.REFRESH_TOKEN)).isNull();

    verify(dao, times(1)).findByRefreshTokenHash(hashOf(token));
  }

  @Test
  @DisplayName("A lookup without a token finds nothing and neither reads the store nor reaches the cache")
  void lookupWithoutATokenFindsNothing() {
    storedAuthorization();

    assertThat(tokenStorage.findByToken(null, OAuth2TokenType.ACCESS_TOKEN)).isNull();

    verify(dao, never()).findByAccessTokenHash(nullable(String.class));
    // The cache reports a lookup that found no value: this one did not reach it
    assertThat(cacheReports()).isEmpty();
  }

  @Test
  @DisplayName("A cached lookup without a hash finds nothing and reads the store for no token type")
  void cachedLookupWithoutAHashFindsNothing() {
    storedAuthorization();

    assertThat(cachedStorage.findByTokenHash(null, OAuth2TokenType.ACCESS_TOKEN)).isNull();
    assertThat(cachedStorage.findByTokenHash(null, null)).isNull();

    verify(dao, never()).findByAccessTokenHash(nullable(String.class));
    verify(dao, never()).findByTokenHash(nullable(String.class));
  }

  @Test
  @DisplayName("A lookup by identifier that read an authorization before its deletion does not cache it once the deletion cleared the cache")
  void lookupByIdInFlightDuringADeletionIsNotCached() throws Exception {
    OAuth2Authorization authorization = storedAuthorization();
    LoadInFlight load = new LoadInFlight();
    heldLoad = load;

    CompletableFuture<OAuth2Authorization> lookup = CompletableFuture.supplyAsync(() -> cachedStorage.findById(authorization.getId()));
    load.awaitRead();
    cachedStorage.remove(authorization);
    load.release();

    assertThat(lookup.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)).isNotNull();
    assertThat(cachedStorage.findById(authorization.getId())).isNull();
    // The load in flight, the read of the deletion, then the lookup that found none
    verify(dao, times(3)).findById(authorization.getId());
  }

  @Test
  @DisplayName("An authorization that exists is served from the cache until the cache is cleared")
  void authorizationThatExistsIsCached() {
    OAuth2Authorization authorization = storedAuthorization();

    assertThat(cachedStorage.findById(authorization.getId())).isNotNull();
    assertThat(cachedStorage.findById(authorization.getId())).isNotNull();
    verify(dao, times(1)).findById(authorization.getId());

    cachedStorage.evictCache();
    assertThat(cachedStorage.findById(authorization.getId())).isNotNull();
    verify(dao, times(2)).findById(authorization.getId());
  }

  @Test
  @DisplayName("A refused save clears the cache, so a cached authorization the store no longer holds is not served")
  void refusedSaveClearsTheCache() {
    OAuth2Authorization authorization = storedAuthorization();
    OAuth2Authorization cached = tokenStorage.findById(authorization.getId());
    assertThat(cached).isNotNull();
    assertThat(tokenStorage.findById(authorization.getId())).isNotNull();
    verify(dao, times(1)).findById(authorization.getId());
    // The row is deleted without the cache being told
    store.set(null);
    OAuth2Authorization refreshed = OAuth2Authorization.from(cached)
                                                       .refreshToken(new OAuth2RefreshToken("refresh-" + UUID.randomUUID(),
                                                                                           Instant.now(),
                                                                                           Instant.now().plusSeconds(3600)))
                                                       .build();

    assertThatThrownBy(() -> tokenStorage.save(refreshed)).isInstanceOfSatisfying(OAuth2AuthenticationException.class,
                                                                                  e -> assertThat(e.getError()
                                                                                                   .getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_GRANT));

    assertThat(tokenStorage.findById(authorization.getId())).isNull();
    // The lookup that cached it, the read of the refused save, then the lookup after the refusal
    verify(dao, times(3)).findById(authorization.getId());
  }

  /**
   * Stores the row of an authorization that holds an access token, as a
   * finished authorization code exchange does
   */
  private OAuth2Authorization storedAuthorization() {
    String clientId = "cache-client-" + UUID.randomUUID();
    RegisteredClient client = RegisteredClient.withId(clientId + "-id")
                                              .clientId(clientId)
                                              .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                              .redirectUri("https://client.com/callback")
                                              .build();
    Instant now = Instant.now();
    OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(client)
                                                           .principalName("user-" + UUID.randomUUID())
                                                           .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                                           .authorizedScopes(Set.of(OidcScopes.OPENID))
                                                           .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                                                                                              "access-" + UUID.randomUUID(),
                                                                                              now,
                                                                                              now.plusSeconds(300),
                                                                                              Set.of(OidcScopes.OPENID)))
                                                           .build();
    store.set(EntityMapper.toEntity(authorization, HMAC_KEY));
    return authorization;
  }

  /**
   * Reads the row of the store, which a held load keeps waiting for after the
   * read
   */
  private Optional<OAuthTokenEntity> readRow() throws InterruptedException {
    Optional<OAuthTokenEntity> row = Optional.ofNullable(store.get());
    LoadInFlight load = heldLoad;
    if (load != null) {
      load.holdFirstRead();
    }
    return row;
  }

  /**
   * Reads the row of the store when the hash is the one the row stores, as the
   * store's own lookup by the hash of a token does
   */
  private Optional<OAuthTokenEntity> readRow(Function<OAuthTokenEntity, String> storedHash, String hash) throws InterruptedException {
    return readRow().filter(row -> hash != null && hash.equals(storedHash.apply(row)));
  }

  /**
   * @param token value of a token
   * @return the hash the store keeps for that value, computed with the key of
   *         the platform
   */
  private static String hashOf(String token) {
    return EntityMapper.hashToken(token, HMAC_KEY);
  }

  /**
   * @return the keys of the entries of the Kernel cache
   */
  private List<Serializable> cachedKeys() {
    List<Serializable> keys = new ArrayList<>();
    try {
      kernelCache.select(new CachedObjectSelector<Serializable, Object>() {
        @Override
        public boolean select(Serializable key, ObjectCacheInfo<?> info) {
          keys.add(key);
          return false;
        }

        @Override
        public void onSelect(ExoCache<? extends Serializable, ?> cache, Serializable key, ObjectCacheInfo<?> info) {
          // Nothing is selected
        }
      });
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
    return keys;
  }

  /**
   * @return what the cache's miss report logs at debug level: the message and
   *         the stack trace of each event
   */
  private List<String> cacheReports() {
    return futureCacheLog.list.stream()
                              .map(event -> event.getFormattedMessage()
                                            + (event.getThrowableProxy() == null ? "" :
                                                                                 ThrowableProxyUtil.asString(event.getThrowableProxy())))
                              .toList();
  }

  /**
   * A read of the store that is held once it has read its row, so that the
   * test deletes the row while the lookup that made the read is still running
   */
  private static class LoadInFlight {

    private final CountDownLatch read    = new CountDownLatch(1);

    private final CountDownLatch release = new CountDownLatch(1);

    private final AtomicInteger  reads   = new AtomicInteger();

    void holdFirstRead() throws InterruptedException {
      if (reads.incrementAndGet() == 1) {
        read.countDown();
        assertThat(release.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)).isTrue();
      }
    }

    void awaitRead() throws InterruptedException {
      assertThat(read.await(TIMEOUT_SECONDS, TimeUnit.SECONDS)).isTrue();
    }

    void release() {
      release.countDown();
    }

  }

  @Configuration
  @EnableCaching
  static class CachingConfiguration {
  }

}
