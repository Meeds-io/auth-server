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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.cache.CacheManager;
import org.springframework.cache.annotation.EnableCaching;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;

import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.cache.concurrent.ConcurrentFIFOExoCache;
import org.exoplatform.services.listener.ListenerService;

import io.meeds.oauth2.server.dao.OAuthConsentDao;
import io.meeds.oauth2.server.entity.OAuthConsentEntity;
import io.meeds.oauth2.server.util.EntityMapper;
import io.meeds.spring.kernel.KernelCacheManagerAdapter;

/**
 * The caches are not active in the integration test context, so the consent
 * cache is exercised under {@code @EnableCaching} with the platform's cache
 * manager over a Kernel cache, as the platform wires it. Only the store is
 * replaced, by a mock DAO over one row.
 */
@DisplayName("Cache of the OAuth consents")
class OAuthConsentCachedStorageCacheTest {

  private static final long                        TIMEOUT_SECONDS = 10;

  private final AtomicReference<OAuthConsentEntity> store           = new AtomicReference<>();

  private volatile LoadInFlight                    heldLoad;

  private OAuthConsentDao                          dao;

  private OAuthConsentCachedStorage                cachedStorage;

  private AnnotationConfigApplicationContext       context;

  @BeforeEach
  void startContext() {
    dao = mock(OAuthConsentDao.class);
    CacheService cacheService = mock(CacheService.class);
    when(cacheService.getAllCacheInstances()).thenReturn(new ArrayList<>());
    ConcurrentFIFOExoCache<Serializable, Object> kernelCache = new ConcurrentFIFOExoCache<>(OAuthConsentCachedStorage.CACHE_NAME, 100);
    when(cacheService.getCacheInstance(OAuthConsentCachedStorage.CACHE_NAME)).thenAnswer(invocation -> kernelCache);
    when(dao.findByPrincipalNameAndRegisteredClientId(anyString(), anyString())).thenAnswer(invocation -> readRow());
    doAnswer(invocation -> {
      store.set(null);
      return null;
    }).when(dao).delete(any(OAuthConsentEntity.class));

    context = new AnnotationConfigApplicationContext();
    context.register(CachingConfiguration.class);
    context.registerBean("cacheManager", CacheManager.class, () -> new KernelCacheManagerAdapter(cacheService, new StandardEnvironment()));
    context.registerBean(OAuthConsentDao.class, () -> dao);
    context.registerBean(ListenerService.class, () -> mock(ListenerService.class));
    // A singleton is not autowired: the client storage's own dependencies stay unset
    context.getBeanFactory().registerSingleton("oAuthClientStorage", mock(OAuthClientStorage.class));
    context.registerBean(OAuthConsentCachedStorage.class);
    context.refresh();
    // The bean the platform's cache aspect proxies
    cachedStorage = context.getBean(OAuthConsentCachedStorage.class);
  }

  @AfterEach
  void stopContext() {
    context.close();
  }

  @Test
  @DisplayName("A lookup that read a consent before its deletion does not cache it once the deletion cleared the cache")
  void lookupInFlightDuringADeletionIsNotCached() throws Exception {
    OAuth2AuthorizationConsent consent = storedConsent();
    LoadInFlight load = new LoadInFlight();
    heldLoad = load;

    CompletableFuture<OAuth2AuthorizationConsent> lookup =
                                                         CompletableFuture.supplyAsync(() -> cachedStorage.findById(consent.getRegisteredClientId(),
                                                                                                                    consent.getPrincipalName()));
    load.awaitRead();
    cachedStorage.remove(consent);
    load.release();

    assertThat(lookup.get(TIMEOUT_SECONDS, TimeUnit.SECONDS)).isNotNull();
    assertThat(cachedStorage.findById(consent.getRegisteredClientId(), consent.getPrincipalName())).isNull();
    // The load in flight, the read of the deletion, then the lookup that found none
    verify(dao, times(3)).findByPrincipalNameAndRegisteredClientId(consent.getPrincipalName(), consent.getRegisteredClientId());
  }

  @Test
  @DisplayName("A consent that exists is served from the cache until the cache is cleared")
  void consentThatExistsIsCached() {
    OAuth2AuthorizationConsent consent = storedConsent();

    assertThat(cachedStorage.findById(consent.getRegisteredClientId(), consent.getPrincipalName())).isNotNull();
    assertThat(cachedStorage.findById(consent.getRegisteredClientId(), consent.getPrincipalName())).isNotNull();
    verify(dao, times(1)).findByPrincipalNameAndRegisteredClientId(consent.getPrincipalName(), consent.getRegisteredClientId());

    cachedStorage.evictCache();
    assertThat(cachedStorage.findById(consent.getRegisteredClientId(), consent.getPrincipalName())).isNotNull();
    verify(dao, times(2)).findByPrincipalNameAndRegisteredClientId(consent.getPrincipalName(), consent.getRegisteredClientId());
  }

  /**
   * Stores the row of a consent
   */
  private OAuth2AuthorizationConsent storedConsent() {
    OAuth2AuthorizationConsent consent = OAuth2AuthorizationConsent.withId("consent-client-" + UUID.randomUUID(),
                                                                           "user-" + UUID.randomUUID())
                                                                   .authority(new SimpleGrantedAuthority("SCOPE_openid"))
                                                                   .build();
    OAuthConsentEntity entity = new OAuthConsentEntity();
    EntityMapper.toEntity(consent, entity);
    store.set(entity);
    return consent;
  }

  /**
   * Reads the row of the store, which a held load keeps waiting for after the
   * read
   */
  private Optional<OAuthConsentEntity> readRow() throws InterruptedException {
    Optional<OAuthConsentEntity> row = Optional.ofNullable(store.get());
    LoadInFlight load = heldLoad;
    if (load != null) {
      load.holdFirstRead();
    }
    return row;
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
