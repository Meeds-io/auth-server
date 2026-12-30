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
package io.meeds.oauth2.server.configuration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.AdditionalAnswers.delegatesTo;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.when;

import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import jakarta.persistence.EntityTransaction;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.stubbing.Answer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.test.util.ReflectionTestUtils;

import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import org.exoplatform.commons.api.settings.SettingService;
import org.exoplatform.commons.api.settings.SettingValue;
import org.exoplatform.commons.api.settings.data.Context;
import org.exoplatform.commons.api.settings.data.Scope;
import org.exoplatform.commons.persistence.impl.EntityManagerService;
import org.exoplatform.container.ExoContainerContext;
import org.exoplatform.container.component.RequestLifeCycle;
import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.cache.concurrent.ConcurrentFIFOExoCache;
import org.exoplatform.settings.cache.CacheSettingServiceImpl;
import org.exoplatform.settings.jpa.JPASettingServiceImpl;
import org.exoplatform.web.security.codec.AbstractCodec;
import org.exoplatform.web.security.codec.CodecInitializer;

import io.meeds.oauth2.server.model.OAuthJwkSet;
import io.meeds.oauth2.server.model.OAuthJwkSet.OAuthJwkEntry;
import io.meeds.oauth2.server.model.OAuthJwkStoredKeys;
import io.meeds.oauth2.server.service.OAuthJwkService;
import io.meeds.oauth2.server.test.OAuthServiceIntegrationTestSupport;
import io.meeds.social.util.JsonUtils;

/**
 * Two servers of a cluster, each with its own key service and settings cache,
 * over the settings store they share. Assertions compare key ids only: no key
 * reaches a report.
 */
@DisplayName("Signing keys of two servers sharing one store")
class OAuthJwkClusterTest extends OAuthServiceIntegrationTestSupport {

  private static final Context        CONTEXT  = Context.GLOBAL.id("meeds.oauth2.jwks");

  private static final Scope          SCOPE    = Scope.GLOBAL.id("jwks");

  private static final Instant        START    = Instant.parse("2026-01-01T00:00:00Z");

  private static final Duration       ROTATION = Duration.ofDays(30);

  private static final Instant        NEXT_DUE = START.plus(Duration.ofDays(29)).plusSeconds(1);

  private final OAuthJwtConfiguration configuration = new OAuthJwtConfiguration();

  @Autowired
  private SettingService              settingService;

  @Autowired
  private CodecInitializer            codecInitializer;

  private Server                      first;

  private Server                      second;

  @Override
  protected void setUp() {
    settingService.remove(CONTEXT, SCOPE, "jwks-v1");
    settingService.remove(CONTEXT, SCOPE, "jwks-v2");
    first = new Server(ROTATION);
    second = new Server(ROTATION);
  }

  @Test
  void serversStartingTogetherKeepOneKey() throws Exception {
    List<String> keptBySecond = new ArrayList<>();
    onceBeforeFirstKeyIsStored(first, () -> keptBySecond.addAll(onAnotherRequest(second::kids)));

    List<String> keys = first.kids();

    assertThat(keys).hasSize(1).isEqualTo(keptBySecond).isEqualTo(storedKids());
    assertTokensCrossVerify(keys.get(0));

    // The clock of the server that did not create the key is behind
    first.clock.now = START.minusSeconds(60);
    assertThat(first.kids()).isEqualTo(keys);
  }

  @Test
  void theNextKeyIsPublishedByBothServersBeforeItSigns() throws Exception {
    String key1 = first.kids().get(0);
    assertThat(second.kids()).containsExactly(key1);
    assertTokensCrossVerify(key1);

    at(START.plus(Duration.ofDays(29)).minusSeconds(60));
    assertThat(first.kids()).containsExactly(key1);

    at(START.plus(Duration.ofDays(29)).plusSeconds(1));
    List<String> keys = second.kids();
    assertThat(keys).hasSize(2).startsWith(key1);
    assertThat(first.kids()).isEqualTo(keys);
    String key2 = keys.get(1);
    assertTokensCrossVerify(key1);
    assertEarlierVersionSignsWith(key1);

    String stored = storedText();
    at(START.plus(ROTATION).plusSeconds(10));
    assertThat(first.kids()).containsExactly(key2, key1);
    assertThat(second.kids()).containsExactly(key2, key1);
    assertThat(storedText().equals(stored)).as("the activation writes nothing").isTrue();
    assertTokensCrossVerify(key2);

    at(START.plus(Duration.ofDays(59)).plusSeconds(2));
    keys = first.kids();
    assertThat(keys).hasSize(3).startsWith(key2).endsWith(key1);
    String key3 = keys.get(1);
    assertThat(second.kids()).isEqualTo(keys);
    assertEarlierVersionSignsWith(key2);

    at(START.plus(ROTATION.multipliedBy(2)).minusSeconds(1));
    assertThat(first.kids()).contains(key1);

    at(START.plus(ROTATION.multipliedBy(2)).plusSeconds(10));
    assertThat(second.kids()).containsExactly(key3, key2);
    assertThat(first.kids()).containsExactly(key3, key2);
    assertThat(storedKids()).containsExactly(key3, key2);
    assertTokensCrossVerify(key3);
  }

  /**
   * No call was made when the next key was due: at the end of the rotation, an
   * hour before and after two rotations, and long after.
   */
  @ParameterizedTest
  @ValueSource(strings = { "P30D", "P59DT23H", "P60DT1H", "P90D" })
  void aLateFirstCallKeepsTheOldKeyOneRotationAfterItsSuccessorSigns(String silence) throws Exception {
    String key1 = first.kids().get(0);
    assertThat(second.kids()).containsExactly(key1);

    Instant lateCall = START.plus(Duration.parse(silence));
    at(lateCall);
    List<String> keys = second.kids();
    assertThat(keys).hasSize(2).startsWith(key1);
    String key2 = keys.get(1);
    assertThat(first.kids()).isEqualTo(keys);
    assertTokensCrossVerify(key1);

    // The next key is published a day before it signs
    Instant change = lateCall.plus(Duration.ofDays(1));
    at(change.minusSeconds(1));
    assertThat(first.kids()).containsExactly(key1, key2);
    assertTokensCrossVerify(key1);
    String lastTokenOfKey1 = sign(first);

    at(change.plusSeconds(10));
    assertThat(first.kids()).containsExactly(key2, key1);
    assertTokensCrossVerify(key2);
    assertThat(kidVerifiedBy(second, lastTokenOfKey1)).isEqualTo(key1);

    at(change.plus(ROTATION).minusSeconds(1));
    assertThat(second.kids()).startsWith(key2).contains(key1);
    assertThat(kidVerifiedBy(first, lastTokenOfKey1)).isEqualTo(key1);

    at(change.plus(ROTATION).plusSeconds(10));
    assertThat(first.kids()).startsWith(key2).doesNotContain(key1);
    assertThat(storedKids()).startsWith(key2).doesNotContain(key1);
  }

  @Test
  void twoServersCreatingTheNextKeyTogetherLoseNone() throws Exception {
    String key1 = first.kids().get(0);
    assertThat(second.kids()).containsExactly(key1);
    at(START.plus(Duration.ofDays(29)).plusSeconds(1));
    List<String> keptBySecond = new ArrayList<>();
    List<Boolean> answers = new ArrayList<>();
    AtomicBoolean meanwhile = new AtomicBoolean(true);
    doAnswer(invocation -> {
      if (meanwhile.getAndSet(false)) {
        keptBySecond.addAll(onAnotherRequest(second::kids));
      }
      boolean replaced = (boolean) first.settings.answer(invocation);
      answers.add(replaced);
      return replaced;
    }).when(first.store).replace(any(), any(), any(), any(), any());
    List<String> keys = first.kids();

    assertThat(answers).containsExactly(false);
    assertThat(keys).hasSize(2).startsWith(key1).isEqualTo(keptBySecond).isEqualTo(storedKids());
    assertThat(second.kids()).isEqualTo(keys);
    assertTokensCrossVerify(key1);
    at(START.plus(ROTATION).plusSeconds(10));
    assertTokensCrossVerify(keys.get(1));
  }

  @Test
  void bothServersMigrateTheKeyOfThePreviousFormatToOneList() throws Exception {
    String previousKid = "sig-" + UUID.randomUUID();
    settingService.set(CONTEXT,
                       SCOPE,
                       "jwks-v1",
                       SettingValue.create(codecInitializer.getCodec().encode(newKeyPair(previousKid))));
    List<String> keptBySecond = new ArrayList<>();
    onceBeforeFirstKeyIsStored(first, () -> keptBySecond.addAll(onAnotherRequest(second::kids)));

    List<String> keys = first.kids();

    assertThat(keys).hasSize(2).startsWith(previousKid).isEqualTo(keptBySecond).isEqualTo(storedKids());
    assertTokensCrossVerify(previousKid);
    at(START.plus(Duration.ofDays(1)).plusSeconds(10));
    assertThat(first.kids()).startsWith(keys.get(1), previousKid);
    assertTokensCrossVerify(keys.get(1));
  }

  @Test
  void aFailedReadNeverCreatesAKey() {
    List<String> keys = first.kids();
    doReturn(null).when(second.store).get(any(), any(), any());

    assertThat(second.kids()).isEqualTo(keys);

    doThrow(new IllegalStateException("The store can't be read")).when(second.store).getFromStore(any(), any(), any());
    assertThatThrownBy(second::kids).isInstanceOf(IllegalStateException.class);
    assertThat(calls(second.store, "setIfAbsent") + calls(second.store, "replace") + calls(second.store, "set")).isZero();
  }

  @Test
  void aListThatCannotBeWrittenIsUsedAsStored() {
    List<String> keys = first.kids();
    at(NEXT_DUE);
    doReturn(false).when(first.store).replace(any(), any(), any(), any(), any());

    assertThat(first.kids()).isEqualTo(keys);
    assertThat(calls(first.store, "replace")).isEqualTo(3);

    at(NEXT_DUE.plusSeconds(59));
    assertThat(first.kids()).isEqualTo(keys);
    assertThat(calls(first.store, "replace")).isEqualTo(3);

    at(NEXT_DUE.plusSeconds(61));
    assertThat(first.kids()).isEqualTo(keys);
    assertThat(calls(first.store, "replace")).isEqualTo(6);
  }

  @Test
  void aFailedWriteLeavesTheStoredKeyInUseAndIsTriedAgainAMinuteLater() throws Exception {
    AbstractCodec codec = countingCodec(first);
    String key1 = first.kids().get(0);
    at(NEXT_DUE);
    for (Server server : List.of(first, second)) {
      doThrow(new IllegalStateException("The store refuses writes")).when(server.store)
                                                                    .replace(any(), any(), any(), any(), any());
    }

    assertThat(kidVerifiedBy(second, sign(first))).isEqualTo(key1);
    long keyLists = calls(codec, "encode");

    at(NEXT_DUE.plusSeconds(59));
    assertThat(kidVerifiedBy(second, sign(first))).isEqualTo(key1);
    assertThat(calls(first.store, "replace")).isEqualTo(1);
    // A list is encoded each time one is computed, with its new key
    assertThat(calls(codec, "encode")).isEqualTo(keyLists);

    doAnswer(first.settings).when(first.store).replace(any(), any(), any(), any(), any());
    at(NEXT_DUE.plusSeconds(61));
    assertThat(first.kids()).hasSize(2).startsWith(key1).isEqualTo(storedKids());
  }

  @Test
  void aCallWaitingForAWriteWhichFailsDoesNotTryIt() throws Exception {
    List<String> keys = first.kids();
    at(NEXT_DUE);
    FutureTask<List<String>> waitingCall = new FutureTask<>(inARequest(first::kids));
    Thread waiting = new Thread(waitingCall);
    doAnswer(invocation -> {
      if (waiting.getState() == Thread.State.NEW) {
        waiting.start();
        awaitBlockedBeforeWriting(waiting);
      }
      throw new IllegalStateException("The store refuses writes");
    }).when(first.store).replace(any(), any(), any(), any(), any());

    assertThat(first.kids()).isEqualTo(keys);
    assertThat(waitingCall.get(60, TimeUnit.SECONDS)).isEqualTo(keys);
    assertThat(calls(first.store, "replace")).isEqualTo(1);
  }

  @Test
  void aFirstKeyWhichCannotBeStoredFailsTheCallAndTheNextOneTriesAtOnce() throws Exception {
    doThrow(new IllegalStateException("The store refuses writes")).when(first.store)
                                                                  .setIfAbsent(any(), any(), any(), any());
    assertThatThrownBy(first::kids).isInstanceOf(IllegalStateException.class);

    doAnswer(first.settings).when(first.store).setIfAbsent(any(), any(), any(), any());
    assertThat(first.kids()).hasSize(1).isEqualTo(storedKids());
  }

  @Test
  void aListRemovedRightAfterAFailedWriteIsReplacedAtOnce() throws Exception {
    String key1 = first.kids().get(0);
    at(NEXT_DUE);
    doThrow(new IllegalStateException("The store refuses writes")).when(first.store)
                                                                  .replace(any(), any(), any(), any(), any());
    assertThat(first.kids()).containsExactly(key1);

    first.store.remove(CONTEXT, SCOPE, "jwks-v2");
    assertThat(first.kids()).hasSize(1).doesNotContain(key1).isEqualTo(storedKids());
  }

  @Test
  void aCallInsideATransactionUsesTheStoredKeys() throws Exception {
    List<String> keys = first.kids();
    at(NEXT_DUE);
    EntityTransaction transaction = ExoContainerContext.getService(EntityManagerService.class)
                                                       .getEntityManager()
                                                       .getTransaction();
    transaction.begin();
    try {
      assertThat(first.kids()).isEqualTo(keys);
    } finally {
      transaction.rollback();
    }
    assertThat(calls(first.store, "replace")).isEqualTo(1);
    assertThat(storedKids()).isEqualTo(keys);
  }

  @Test
  void theStoredKeysShowNoneOfThemWhenPrinted() {
    OAuthJwkStoredKeys storedKeys = new OAuthJwkStoredKeys("dummy stored text",
                                                           Map.of(new OAuthJwkEntry("dummy key pair", START),
                                                                  new JWKSet(List.of())));

    assertThat(storedKeys.toString()).doesNotContain("dummy");
  }

  @Test
  void anUnchangedListIsDecodedOnce() throws Exception {
    AbstractCodec codec = countingCodec(first);

    first.kids();
    first.kids();
    first.kids();

    assertThat(calls(codec, "decode")).isEqualTo(1);
  }

  @Test
  void aRotationShorterThanTwoDaysPublishesTheNextKeyHalfARotationAhead() {
    Server server = new Server(Duration.ofHours(1));
    String key1 = server.kids().get(0);

    server.clock.now = START.plus(Duration.ofMinutes(10));
    assertThat(server.kids()).containsExactly(key1);

    server.clock.now = START.plus(Duration.ofMinutes(40));
    List<String> keys = server.kids();
    assertThat(keys).hasSize(2).startsWith(key1);

    server.clock.now = START.plus(Duration.ofMinutes(71));
    assertThat(server.kids()).startsWith(keys.get(1), key1);
  }

  /** Gives the server a codec whose calls can be counted. */
  private AbstractCodec countingCodec(Server server) throws Exception {
    AbstractCodec codec = mock(AbstractCodec.class, delegatesTo(codecInitializer.getCodec()));
    CodecInitializer counting = mock(CodecInitializer.class);
    when(counting.getCodec()).thenReturn(codec);
    ReflectionTestUtils.setField(server.service, "codecInitializer", counting);
    return codec;
  }

  /** Until the thread waits for the lock of the write under way. */
  private void awaitBlockedBeforeWriting(Thread thread) throws InterruptedException {
    long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
    while (thread.getState() != Thread.State.BLOCKED
           || Arrays.stream(thread.getStackTrace()).limit(1).noneMatch(f -> "storeKeys".equals(f.getMethodName()))) {
      assertThat(System.nanoTime()).isLessThan(deadline);
      Thread.sleep(10);
    }
  }

  /** Counted rather than verified: a failed verification prints the arguments. */
  private static long calls(Object mock, String method) {
    return mockingDetails(mock).getInvocations()
                               .stream()
                               .filter(i -> i.getMethod().getName().equals(method))
                               .count();
  }

  private void at(Instant instant) {
    first.clock.now = instant;
    second.clock.now = instant;
  }

  /** A settings cache of its own over the shared store, as a node has. */
  private SettingService cachedSettingService() {
    CacheService cacheService = mock(CacheService.class);
    when(cacheService.getCacheInstance(anyString())).thenReturn(new ConcurrentFIFOExoCache<>("commons.SettingService", 10));
    return new CacheSettingServiceImpl(ExoContainerContext.getService(JPASettingServiceImpl.class), cacheService);
  }

  private void onceBeforeFirstKeyIsStored(Server server, Callable<Object> meanwhile) {
    AtomicBoolean pending = new AtomicBoolean(true);
    doAnswer(invocation -> {
      if (pending.getAndSet(false)) {
        meanwhile.call();
      }
      return server.settings.answer(invocation);
    }).when(server.store).setIfAbsent(any(), any(), any(), any());
  }

  /** Runs on another thread, with its own request and persistence context. */
  private <T> T onAnotherRequest(Callable<T> callable) throws Exception {
    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      return executor.submit(inARequest(callable)).get(60, TimeUnit.SECONDS);
    } finally {
      executor.shutdownNow();
    }
  }

  private <T> Callable<T> inARequest(Callable<T> callable) {
    return () -> {
      ExoContainerContext.setCurrentContainer(getContainer());
      RequestLifeCycle.begin(getContainer());
      try {
        return callable.call();
      } finally {
        RequestLifeCycle.end();
        ExoContainerContext.setCurrentContainer(null);
      }
    };
  }

  private void assertTokensCrossVerify(String signingKid) {
    assertThat(kidVerifiedBy(second, sign(first))).isEqualTo(signingKid);
    assertThat(kidVerifiedBy(first, sign(second))).isEqualTo(signingKid);
  }

  /** Signs an identity token with the encoder of the application. */
  private String sign(Server signer) {
    Instant now = Instant.now();
    return configuration.jwtEncoder(configuration.jwkSource(signer.service))
                        .encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(),
                                                          JwtClaimsSet.builder()
                                                                      .subject("demo")
                                                                      .issuedAt(now)
                                                                      .expiresAt(now.plusSeconds(300))
                                                                      .build()))
                        .getTokenValue();
  }

  /** Fails unless the keys published by the checker verify the token. */
  private Object kidVerifiedBy(Server checker, String token) {
    return configuration.jwtDecoder(configuration.jwkSource(checker.service)).decode(token).getHeaders().get("kid");
  }

  /**
   * The earlier version creates a key when none is younger than the rotation,
   * and signs with the first stored key still published.
   */
  private void assertEarlierVersionSignsWith(String kid) throws Exception {
    Instant now = first.clock.now;
    List<OAuthJwkEntry> published = storedEntries().stream()
                                                   .filter(k -> k.getActivatedAt()
                                                                 .isAfter(now.minus(ROTATION.multipliedBy(2))))
                                                   .toList();
    assertThat(published.stream().anyMatch(k -> k.getActivatedAt().isAfter(now.minus(ROTATION)))).isTrue();
    assertThat(kid(published.get(0))).isEqualTo(kid);
  }

  private String storedText() throws Exception {
    return onAnotherRequest(() -> settingService.getFromStore(CONTEXT, SCOPE, "jwks-v2").getValue().toString());
  }

  private List<OAuthJwkEntry> storedEntries() throws Exception {
    String text = codecInitializer.getCodec().decode(storedText());
    return JsonUtils.fromJsonString(text, OAuthJwkSet.class).getEntries();
  }

  private List<String> storedKids() throws Exception {
    return storedEntries().stream().map(this::kid).toList();
  }

  private String kid(OAuthJwkEntry entry) {
    try {
      return JWKSet.parse(entry.getKeyPairJson()).getKeys().get(0).getKeyID();
    } catch (java.text.ParseException e) {
      throw new IllegalStateException("A stored key can't be read");
    }
  }

  private String newKeyPair(String kid) throws Exception {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(2048);
    java.security.KeyPair keyPair = generator.generateKeyPair();
    return new JWKSet(new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).privateKey((RSAPrivateKey) keyPair.getPrivate())
                                                                          .keyUse(KeyUse.SIGNATURE)
                                                                          .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                                                                          .keyID(kid)
                                                                          .build()).toString(false);
  }

  private static class TestClock extends Clock {
    private Instant now = START;

    @Override
    public Instant instant() {
      return now;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }
  }

  private class Server {
    private final OAuthJwkService service  = new OAuthJwkService();

    private final Answer<Object>  settings = delegatesTo(cachedSettingService());

    private final SettingService  store    = mock(SettingService.class, settings);

    private final TestClock       clock    = new TestClock();

    private Server(Duration rotation) {
      ReflectionTestUtils.setField(service, "settingService", store);
      ReflectionTestUtils.setField(service, "codecInitializer", codecInitializer);
      ReflectionTestUtils.setField(service, "keySize", 2048);
      ReflectionTestUtils.setField(service, "authorizationCodeTimeToLiveDuration", Duration.ofMinutes(15));
      ReflectionTestUtils.setField(service, "accessTokenTimeToLiveDuration", Duration.ofHours(1));
      ReflectionTestUtils.setField(service, "refreshTokenTimeToLiveDuration", rotation);
      ReflectionTestUtils.setField(service, "clock", clock);
    }

    private List<String> kids() {
      return service.getJwkSet().getKeys().stream().map(JWK::getKeyID).toList();
    }
  }
}
