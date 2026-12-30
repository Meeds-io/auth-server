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
package io.meeds.oauth2.server.service;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import org.exoplatform.commons.api.settings.SettingService;
import org.exoplatform.commons.api.settings.SettingValue;
import org.exoplatform.commons.api.settings.data.Context;
import org.exoplatform.commons.api.settings.data.Scope;
import org.exoplatform.services.log.ExoLogger;
import org.exoplatform.services.log.Log;
import org.exoplatform.web.security.codec.CodecInitializer;

import io.meeds.oauth2.server.model.OAuthJwkSet;
import io.meeds.oauth2.server.model.OAuthJwkSet.OAuthJwkEntry;
import io.meeds.oauth2.server.model.OAuthJwkStoredKeys;
import io.meeds.social.util.JsonUtils;

import lombok.SneakyThrows;
import lombok.Synchronized;

/**
 * The keys that sign the tokens, kept in one setting that all the servers of a
 * cluster share. A key is published before it signs, each server reads the list
 * at each call, and a list is written only over the one it was decided from.
 */
@Component
public class OAuthJwkService {

  private static final Log                          LOG                  = ExoLogger.getLogger(OAuthJwkService.class);

  private static final Context                      JWKS_CONTEXT         = Context.GLOBAL.id("meeds.oauth2.jwks");

  private static final Scope                        JWKS_SCOPE           = Scope.GLOBAL.id("jwks");

  private static final String                       JWKS_KEY_V1          = "jwks-v1";

  private static final String                       JWKS_KEY_V2          = "jwks-v2";

  /** How long the next key is published before it signs. */
  private static final Duration                     KEY_PUBLICATION_LEAD = Duration.ofDays(1);

  /** How many times a write is tried over a list written meanwhile. */
  private static final int                          STORE_ATTEMPTS       = 3;

  /** How long after a failed write the next one is tried. */
  private static final Duration                     WRITE_RETRY_DELAY    = Duration.ofMinutes(1);

  @Autowired
  private SettingService                            settingService;

  @Autowired
  private CodecInitializer                          codecInitializer;

  @Value("${meeds.oauth2.jwks.key-size:3072}")
  private int                                       keySize;

  @Value("#{T(java.time.Duration).parse('${meeds.oauth.public-client.token.authorization-code-time-to-live}')}")
  private Duration                                  authorizationCodeTimeToLiveDuration;

  @Value("#{T(java.time.Duration).parse('${meeds.oauth.public-client.token.access-token-time-to-live}')}")
  private Duration                                  accessTokenTimeToLiveDuration;

  @Value("#{T(java.time.Duration).parse('${meeds.oauth.public-client.token.refresh-token-time-to-live}')}")
  private Duration                                  refreshTokenTimeToLiveDuration;

  /** The last list read, so that an unchanged one is not parsed again. */
  private final AtomicReference<OAuthJwkStoredKeys> parsedKeys           = new AtomicReference<>();

  private Clock                                     clock                = Clock.systemUTC();

  /** Until when no write is tried, after a failed one. */
  private volatile Instant                          nextWriteTime        = Instant.MIN;

  private Duration                                  jwksRotationDuration;

  /**
   * When the list can't be written, the caller gets the stored keys, and the call
   * fails only when none is stored.
   *
   * @return the published keys: the signing one first, then the next one, then
   *         the older ones
   */
  public JWKSet getJwkSet() {
    OAuthJwkStoredKeys storedKeys = readKeys(false);
    Instant readTime = clock.instant();
    if (isWriteNeeded(storedKeys, readTime) && !isWriteDelayed(storedKeys, readTime)) {
      storedKeys = storeKeys();
    }
    return toJwkSet(storedKeys, clock.instant());
  }

  public Duration getRotationDuration() {
    if (jwksRotationDuration == null) {
      jwksRotationDuration = List.of(authorizationCodeTimeToLiveDuration,
                                     accessTokenTimeToLiveDuration,
                                     refreshTokenTimeToLiveDuration)
                                 .stream()
                                 .max(Duration::compareTo)
                                 .orElse(refreshTokenTimeToLiveDuration);
    }
    return jwksRotationDuration;
  }

  @Synchronized
  private OAuthJwkStoredKeys storeKeys() {
    OAuthJwkStoredKeys storedKeys = readKeys(false);
    for (int attempt = 0; attempt < STORE_ATTEMPTS; attempt++) {
      Instant now = clock.instant();
      // Tested here too for the calls which waited for a write which failed
      if (!isWriteNeeded(storedKeys, now) || isWriteDelayed(storedKeys, now)) {
        return storedKeys;
      }
      OAuthJwkStoredKeys newKeys = computeKeys(storedKeys, now);
      try {
        if (saveKeys(storedKeys.storedText(), newKeys.storedText())) {
          return newKeys;
        }
      } catch (RuntimeException e) {
        if (storedKeys.keys().isEmpty()) {
          throw e;
        }
        LOG.warn("The signing keys couldn't be stored, the stored ones are used until the next attempt", e);
        nextWriteTime = clock.instant().plus(WRITE_RETRY_DELAY);
        return storedKeys;
      }
      // Another server wrote the list: decide again on the one it kept
      storedKeys = readKeys(true);
    }
    LOG.warn("The signing keys couldn't be stored after {} attempts, the stored ones are used until the next one",
             STORE_ATTEMPTS);
    nextWriteTime = clock.instant().plus(WRITE_RETRY_DELAY);
    return storedKeys;
  }

  /** A failed write isn't tried again at once, unless no key is stored. */
  private boolean isWriteDelayed(OAuthJwkStoredKeys storedKeys, Instant now) {
    return !storedKeys.keys().isEmpty() && now.isBefore(nextWriteTime);
  }

  private boolean isWriteNeeded(OAuthJwkStoredKeys storedKeys, Instant now) {
    List<OAuthJwkEntry> published = getPublishedEntries(storedKeys, now);
    return storedKeys.storedText() == null
           || published.size() != storedKeys.keys().size()
           || isNextKeyDue(published, now);
  }

  private boolean isNextKeyDue(List<OAuthJwkEntry> published, Instant now) {
    if (published.isEmpty()) {
      return true;
    } else if (published.stream().anyMatch(k -> k.getActivatedAt().isAfter(now))) {
      return false;
    }
    Instant rotationEnd = getSigningEntry(published, now).getActivatedAt().plus(getRotationDuration());
    return !now.isBefore(rotationEnd.minus(getPublicationLead()));
  }

  /**
   * Drops the keys whose publication ended and adds the next one when it is due.
   */
  private OAuthJwkStoredKeys computeKeys(OAuthJwkStoredKeys storedKeys, Instant now) {
    Map<OAuthJwkEntry, JWKSet> keys = new LinkedHashMap<>();
    List<OAuthJwkEntry> published = getPublishedEntries(storedKeys, now);
    published.forEach(k -> keys.put(k, storedKeys.keys().get(k)));
    if (isNextKeyDue(published, now)) {
      // With no key yet, the new one signs at once
      Instant activatedAt = now;
      if (!published.isEmpty()) {
        Instant rotationEnd = getSigningEntry(published, now).getActivatedAt().plus(getRotationDuration());
        Instant earliest = now.plus(getPublicationLead());
        activatedAt = rotationEnd.isAfter(earliest) ? rotationEnd : earliest;
      }
      JWKSet keyPair = generateKeyPair();
      keys.put(new OAuthJwkEntry(keyPair.toString(false), activatedAt), keyPair);
    }
    // A server which signs with the first stored key has to find the current one
    return new OAuthJwkStoredKeys(encodeKeys(sortEntries(List.copyOf(keys.keySet()), now)), keys);
  }

  private JWKSet toJwkSet(OAuthJwkStoredKeys storedKeys, Instant now) {
    return new JWKSet(sortEntries(getPublishedEntries(storedKeys, now), now).stream()
                                                                           .map(storedKeys.keys()::get)
                                                                           .flatMap(k -> k.getKeys().stream())
                                                                           .toList());
  }

  /**
   * A key is published while a token it signed may still be valid: until one
   * rotation after the key which follows it started to sign. The one that no key
   * follows stays, so the signing key is always published, however late the
   * next one was created.
   *
   * @return the published entries, the oldest activation first
   */
  private List<OAuthJwkEntry> getPublishedEntries(OAuthJwkStoredKeys storedKeys, Instant now) {
    List<OAuthJwkEntry> entries = storedKeys.keys()
                                            .keySet()
                                            .stream()
                                            .sorted(Comparator.comparing(OAuthJwkEntry::getActivatedAt))
                                            .toList();
    return IntStream.range(0, entries.size())
                    .filter(i -> i == entries.size() - 1
                                 || now.isBefore(entries.get(i + 1).getActivatedAt().plus(getRotationDuration())))
                    .mapToObj(entries::get)
                    .toList();
  }

  /** The signing key first, then the next one, then the older ones. */
  private List<OAuthJwkEntry> sortEntries(List<OAuthJwkEntry> entries, Instant now) {
    if (entries.isEmpty()) {
      return entries;
    }
    OAuthJwkEntry signingEntry = getSigningEntry(entries, now);
    Comparator<OAuthJwkEntry> byRank = Comparator.comparingInt(k -> {
      if (k.equals(signingEntry)) {
        return 0;
      }
      return k.getActivatedAt().isAfter(now) ? 1 : 2;
    });
    return entries.stream()
                  .sorted(byRank.thenComparing(OAuthJwkEntry::getActivatedAt, Comparator.reverseOrder()))
                  .toList();
  }

  /**
   * The newest active key. None is active when the server which created the
   * only key has a clock ahead of this one: the first to become active then.
   */
  private OAuthJwkEntry getSigningEntry(List<OAuthJwkEntry> entries, Instant now) {
    Comparator<OAuthJwkEntry> byActivation = Comparator.comparing(OAuthJwkEntry::getActivatedAt);
    return entries.stream()
                  .filter(k -> !k.getActivatedAt().isAfter(now))
                  .max(byActivation)
                  .orElseGet(() -> entries.stream().min(byActivation).orElseThrow());
  }

  /** A day, shorter when the keys rotate faster than every two days. */
  private Duration getPublicationLead() {
    Duration halfRotation = getRotationDuration().dividedBy(2);
    return KEY_PUBLICATION_LEAD.compareTo(halfRotation) < 0 ? KEY_PUBLICATION_LEAD : halfRotation;
  }

  /**
   * @param fromStore whether to read the database rather than the settings cache
   */
  private OAuthJwkStoredKeys readKeys(boolean fromStore) {
    String storedText = readSetting(JWKS_KEY_V2, fromStore);
    if (storedText != null) {
      return parseKeys(storedText);
    }
    String previousText = readSetting(JWKS_KEY_V1, fromStore);
    if (previousText == null) {
      return new OAuthJwkStoredKeys(null, Map.of());
    }
    // Smooth Migration: the one key of the previous format, its rotation over
    OAuthJwkEntry entry = new OAuthJwkEntry(decode(previousText),
                                            clock.instant().minus(getRotationDuration()).minusSeconds(1));
    return new OAuthJwkStoredKeys(null, Map.of(entry, parseKeyPair(entry)));
  }

  private String readSetting(String key, boolean fromStore) {
    SettingValue<?> settingValue = fromStore ? null : settingService.get(JWKS_CONTEXT, JWKS_SCOPE, key);
    if (settingValue == null || settingValue.getValue() == null) {
      // get answers a failed read with null: only the store tells that no key is kept
      settingValue = settingService.getFromStore(JWKS_CONTEXT, JWKS_SCOPE, key);
    }
    return settingValue == null || settingValue.getValue() == null ? null : settingValue.getValue().toString();
  }

  private OAuthJwkStoredKeys parseKeys(String storedText) {
    OAuthJwkStoredKeys storedKeys = parsedKeys.get();
    if (storedKeys == null || !storedText.equals(storedKeys.storedText())) {
      Map<OAuthJwkEntry, JWKSet> keys = new LinkedHashMap<>();
      JsonUtils.fromJsonString(decode(storedText), OAuthJwkSet.class)
               .getEntries()
               .forEach(k -> keys.put(k, parseKeyPair(k)));
      storedKeys = new OAuthJwkStoredKeys(storedText, keys);
      parsedKeys.set(storedKeys);
    }
    return storedKeys;
  }

  /**
   * @return false when the stored value is not the expected one anymore
   */
  private boolean saveKeys(String expectedText, String text) {
    SettingValue<String> value = SettingValue.create(text);
    if (expectedText == null) {
      return settingService.setIfAbsent(JWKS_CONTEXT, JWKS_SCOPE, JWKS_KEY_V2, value);
    }
    return settingService.replace(JWKS_CONTEXT, JWKS_SCOPE, JWKS_KEY_V2, SettingValue.create(expectedText), value);
  }

  @SneakyThrows
  private String encodeKeys(List<OAuthJwkEntry> keys) {
    return codecInitializer.getCodec().encode(JsonUtils.toJsonString(new OAuthJwkSet(keys)));
  }

  @SneakyThrows
  private String decode(String text) {
    return codecInitializer.getCodec().decode(text);
  }

  @SneakyThrows
  private JWKSet generateKeyPair() {
    KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
    generator.initialize(keySize);
    KeyPair keyPair = generator.generateKeyPair();
    RSAKey.Builder rsaKeyBuilder = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic());
    RSAKey rsaKey = rsaKeyBuilder.privateKey((RSAPrivateKey) keyPair.getPrivate())
                                 .keyUse(KeyUse.SIGNATURE)
                                 .algorithm(com.nimbusds.jose.JWSAlgorithm.RS256)
                                 .keyID("sig-" + UUID.randomUUID())
                                 .build();
    return new JWKSet(rsaKey);
  }

  @SneakyThrows
  private JWKSet parseKeyPair(OAuthJwkEntry entry) {
    return JWKSet.parse(entry.getKeyPairJson());
  }
}
