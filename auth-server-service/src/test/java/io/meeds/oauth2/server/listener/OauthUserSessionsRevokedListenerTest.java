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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;

import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.springframework.test.util.ReflectionTestUtils;

import org.exoplatform.container.ExoContainerContext;
import org.exoplatform.services.listener.Event;
import org.exoplatform.services.listener.ListenerService;

import io.meeds.oauth2.server.service.OAuthConsentService;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import jakarta.annotation.PostConstruct;

/**
 * Pins the revocation of an account's OAuth authorizations when the portal
 * ends its other sessions. The event goes through a real
 * {@link ListenerService}, so the registration and the event name are the
 * ones the portal's broadcast meets; the event name is written out here, never
 * read from the constant the listener uses, so a changed name fails.
 */
class OauthUserSessionsRevokedListenerTest {

  private static final String              EVENT_NAME = "exo.portal.user.sessions.revoked";

  private OAuthConsentService              consentService;

  private ListenerService                  listenerService;

  private OauthUserSessionsRevokedListener listener;

  private ListAppender<ILoggingEvent>      logAppender;

  private Logger                           listenerLogger;

  @BeforeEach
  void setUp() {
    consentService = mock(OAuthConsentService.class);
    listenerService = new ListenerService(mock(ExoContainerContext.class));
    listener = new OauthUserSessionsRevokedListener();
    ReflectionTestUtils.setField(listener, "oAuthConsentService", consentService);
    ReflectionTestUtils.setField(listener, "listenerService", listenerService);
    listener.init();

    listenerLogger = (Logger) LoggerFactory.getLogger(OauthUserSessionsRevokedListener.class);
    logAppender = new ListAppender<>();
    logAppender.start();
    listenerLogger.addAppender(logAppender);
  }

  @AfterEach
  void tearDown() {
    listenerLogger.detachAppender(logAppender);
  }

  @Test
  @DisplayName("The sessions revoked event of a user deletes that user's tokens and consents")
  void eventWithAUsernameDeletesTheUserAuthorizations() {
    listenerService.broadcast(EVENT_NAME, "john", null);

    verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
  }

  @Test
  @DisplayName("Only the sessions revoked event is listened to")
  void otherEventsDeleteNothing() {
    listenerService.broadcast("exo.portal.user.sessions.revoke", "john", null);
    listenerService.broadcast("exo.portal.user.sessions.revoked.other", "john", null);
    listenerService.broadcast("oauth.clients.deleted", "john", null);

    verifyNoInteractions(consentService);
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = { " ", "\t", " \n " })
  @DisplayName("A blank or missing username deletes nothing")
  void blankUsernameDeletesNothing(String username) {
    listenerService.broadcast(EVENT_NAME, username, null);

    verifyNoInteractions(consentService);
  }

  @Test
  @DisplayName("A failed deletion is logged with the user, rethrown to the listener service and contained by it")
  void failedDeletionIsLoggedWithTheUserAndRethrown() {
    IllegalStateException failure = new IllegalStateException("store down");
    doThrow(failure).when(consentService).deleteConsentsByUser("john");

    Event<String, Object> event = new Event<>(EVENT_NAME, "john", null);
    IllegalStateException thrown = assertThrows(IllegalStateException.class, () -> listener.onEvent(event));
    assertSame(failure, thrown);

    List<ILoggingEvent> errors = logAppender.list.stream().filter(e -> e.getLevel() == Level.ERROR).toList();
    assertEquals(1, errors.size());
    assertTrue(errors.get(0).getFormattedMessage().contains("john"), errors.get(0).getFormattedMessage());
    assertSame(failure, ((ThrowableProxy) errors.get(0).getThrowableProxy()).getThrowable());

    // The broadcaster (the portal's password or email change) never sees it
    assertDoesNotThrow(() -> listenerService.broadcast(EVENT_NAME, "john", null));
  }

  /**
   * Pins the annotation wiring: {@code init()} is called by hand above, so
   * only these assertions fail when the framework does not call it or does
   * not scan the bean.
   */
  @Test
  @DisplayName("The listener is a scanned component registered from a @PostConstruct")
  void listenerIsWiredByAnnotations() throws NoSuchMethodException {
    assertTrue(OauthUserSessionsRevokedListener.class.isAnnotationPresent(Component.class));
    assertTrue(OauthUserSessionsRevokedListener.class.getMethod("init").isAnnotationPresent(PostConstruct.class));
  }

}
