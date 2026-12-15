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
package io.meeds.oauth2.server.web;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.withSettings;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import org.gatein.wci.ServletContainer;
import org.gatein.wci.ServletContainerFactory;
import org.gatein.wci.ServletContainerVisitor;
import org.gatein.wci.WebApp;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.MockedStatic;
import org.slf4j.LoggerFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import org.exoplatform.container.PortalContainer;
import org.exoplatform.container.component.ComponentRequestLifecycle;
import org.exoplatform.container.component.RequestLifeCycle;
import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.cache.ExoCache;
import org.exoplatform.services.cache.concurrent.ConcurrentFIFOExoCache;
import org.exoplatform.services.organization.OrganizationService;
import org.exoplatform.services.organization.User;
import org.exoplatform.services.organization.UserHandler;
import org.exoplatform.services.organization.UserStatus;
import org.exoplatform.services.security.ConversationRegistry;
import org.exoplatform.services.security.ConversationState;
import org.exoplatform.services.security.Identity;
import org.exoplatform.services.security.StateKey;
import org.exoplatform.web.CacheUserProfileFilter;
import org.exoplatform.web.UserSessionGuard;

import io.meeds.oauth2.server.service.OAuthConsentService;
import io.meeds.portal.security.util.SignInTimeUtils;
import io.meeds.web.security.model.SessionRevocation;
import io.meeds.web.security.model.SingleSignOnSignIn;
import io.meeds.web.security.storage.SessionRevocationStorage;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.ThrowableProxy;
import ch.qos.logback.core.read.ListAppender;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpSession;

/**
 * Pins the revocation of an account's sessions at the authorization endpoint.
 * The portal's guard decides, over the revocation cache and the session of the
 * browser, and runs for real, with or without a session of this webapp; the
 * filter ends the sign-in it refuses and lets the request go on signed out.
 */
@DisplayName("Revocation of an account's sessions at the authorization endpoint")
class OAuthSessionRevocationFilterTest {

  private static final long                     CHANGED_AT         = 1_700_000_000_000L;

  private static final String                   AUTHORIZE          = "/oauth2/authorize";

  private static final String                   BROWSER_SESSION_ID = "browser-session";

  private static final String                   SINGLE_SIGN_ON_ID  = "single-sign-on";

  private static final String                   NO_SESSION_OF_THE_KEPT_ID          = "no session of that id";

  private static final String                   INVALIDATED_SESSION_OF_THE_KEPT_ID = "an invalidated session of that id";

  private static final String                   IDLE_SESSION_OF_THE_KEPT_ID        = "a session of that id past its maximum inactive interval";

  private ExoCache<String, SessionRevocation>   usersCache;

  private ExoCache<String, SingleSignOnSignIn>  singleSignOnsCache;

  private ConversationRegistry                  conversationRegistry;

  private UserHandler                           userHandler;

  private OAuthConsentService                   consentService;

  private CacheService                          cacheService;

  private ServletContainer                      servletContainer;

  private List<WebApp>                          webApps;

  private FilterChain                           chain;

  private MockedStatic<PortalContainer>         portalContainer;

  private MockedStatic<ServletContainerFactory> servletContainerFactory;

  private OAuthSessionRevocationFilter          filter;

  @BeforeEach
  @SuppressWarnings({ "unchecked", "rawtypes" })
  void setUp() {
    usersCache = new ConcurrentFIFOExoCache<>(SessionRevocationStorage.USERS_CACHE_NAME, 100);
    cacheService = mock(CacheService.class);
    when(cacheService.getCacheInstance(SessionRevocationStorage.USERS_CACHE_NAME)).thenReturn((ExoCache) usersCache);
    singleSignOnsCache = new ConcurrentFIFOExoCache<>(SessionRevocationStorage.SINGLE_SIGN_ONS_CACHE_NAME, 100);
    when(cacheService.getCacheInstance(SessionRevocationStorage.SINGLE_SIGN_ONS_CACHE_NAME)).thenReturn((ExoCache) singleSignOnsCache);
    conversationRegistry = mock(ConversationRegistry.class);
    chain = mock(FilterChain.class);
    portalContainer = mockStatic(PortalContainer.class);
    portalContainer.when(PortalContainer::getCurrentPortalContainerName).thenReturn("portal");
    portalContainer.when(PortalContainer::getCurrentRestContextName).thenReturn("rest");
    servletContainer = mock(ServletContainer.class);
    webApps = new ArrayList<>();
    doAnswer(invocation -> {
      ServletContainerVisitor visitor = invocation.getArgument(0);
      webApps.forEach(visitor::accept);
      return null;
    }).when(servletContainer).visit(any(ServletContainerVisitor.class));
    servletContainerFactory = mockStatic(ServletContainerFactory.class);
    servletContainerFactory.when(ServletContainerFactory::getServletContainer).thenReturn(servletContainer);
    userHandler = mock(UserHandler.class);
    consentService = mock(OAuthConsentService.class);
    filter = filterOver(mock(OrganizationService.class));
  }

  private OAuthSessionRevocationFilter filterOver(OrganizationService organizationService) {
    when(organizationService.getUserHandler()).thenReturn(userHandler);
    return new OAuthSessionRevocationFilter(PathPatternRequestMatcher.withDefaults().matcher(AUTHORIZE),
                                            consentService,
                                            conversationRegistry,
                                            cacheService,
                                            organizationService);
  }

  @AfterEach
  void tearDown() {
    SecurityContextHolder.clearContext();
    portalContainer.close();
    servletContainerFactory.close();
  }

  @ParameterizedTest
  @ValueSource(strings = { "GET", "POST" })
  @DisplayName("A session signed in before the revocation is ended and the request goes on signed out, whether it asks for a code or consents to one")
  void sessionSignedInBeforeTheRevocationIsEndedAndTheRequestGoesOnSignedOut(String method) throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request(method, AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("john", "n/a", "ROLE_USERS"));
    AtomicReference<String> remoteUserOnTheChain = new AtomicReference<>("not called");
    AtomicReference<HttpSession> sessionOnTheChain = new AtomicReference<>(session);
    AtomicReference<Object> authenticationOnTheChain = new AtomicReference<>("not called");
    doAnswer(invocation -> {
      remoteUserOnTheChain.set(request.getRemoteUser());
      sessionOnTheChain.set(request.getSession(false));
      authenticationOnTheChain.set(SecurityContextHolder.getContext().getAuthentication());
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    assertTrue(session.isInvalid());
    verify(conversationRegistry).unregister(any(StateKey.class), eq(false));
    verify(chain).doFilter(request, response);
    // The chain served an anonymous request: it stored no authorization of the user
    verifyNoInteractions(consentService);
    assertNull(remoteUserOnTheChain.get());
    assertNull(sessionOnTheChain.get());
    assertNull(authenticationOnTheChain.get());
    // The filter answers nothing itself: the chain answers an anonymous request
    assertEquals(200, response.getStatus());
    assertNull(response.getRedirectedUrl());
    assertNull(response.getErrorMessage());
    Cookie[] cookies = response.getCookies();
    assertEquals(1, cookies.length);
    assertEquals(0, cookies[0].getMaxAge());
  }

  @Test
  @DisplayName("A page navigation of the portal webapp is not redirected: the chain answers it")
  void pageNavigationIsNotRedirected() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", "/portal" + AUTHORIZE, "john", session);
    request.setContextPath("/portal");
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertTrue(session.isInvalid());
    verify(chain).doFilter(request, response);
    assertEquals(200, response.getStatus());
    assertNull(response.getRedirectedUrl());
  }

  @Test
  @DisplayName("A session signed in after the revocation is served as it is")
  void sessionSignedInAfterTheRevocationIsServed() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT + 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
  }

  @Test
  @DisplayName("A user with no revocation is served at the cost of a cache read")
  void userWithNoRevocationIsServed() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
    verify(servletContainer, never()).visit(any(ServletContainerVisitor.class));
  }

  @Test
  @DisplayName("The revocation is read under the login as stored, which the remote user may spell otherwise")
  void revocationIsReadUnderTheStoredLogin() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    ConversationState state = stateOf("John", "john");
    when(conversationRegistry.getState(any(StateKey.class))).thenReturn(state);

    filter.doFilter(request("GET", AUTHORIZE, "John", session), new MockHttpServletResponse(), chain);

    assertTrue(session.isInvalid());
    verifyNoInteractions(userHandler);
  }

  /**
   * The decision is taken a second time once the chain has answered: the
   * authorizations of an account whose sign-in the decision refuses by then
   * are deleted, and the request is served as it is.
   */
  @Test
  @DisplayName("The authorizations of an account whose sessions are revoked once the chain has answered are deleted, and the request is served as it is")
  void authorizationsAreDeletedWhenTheSessionsAreRevokedOnceTheChainHasAnswered() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    doAnswer(invocation -> {
      revoke("john");
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    InOrder inOrder = inOrder(chain, consentService);
    inOrder.verify(chain).doFilter(request, response);
    inOrder.verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
    // The request is served: nothing of it is ended
    assertFalse(session.isInvalid());
    assertEquals("john", request.getRemoteUser());
    assertEquals(0, response.getCookies().length);
  }

  @Test
  @DisplayName("A failure of the deletion once the chain has answered is logged with the user it concerned, then rethrown")
  void failureOfTheDeletionOnceTheChainHasAnsweredIsLoggedWithTheUser() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    doAnswer(invocation -> {
      revoke("john");
      return null;
    }).when(chain).doFilter(request, response);
    IllegalStateException failure = new IllegalStateException("the authorizations cannot be deleted");
    doThrow(failure).when(consentService).deleteConsentsByUser("john");
    Logger filterLogger = (Logger) LoggerFactory.getLogger(OAuthSessionRevocationFilter.class);
    ListAppender<ILoggingEvent> logAppender = new ListAppender<>();
    logAppender.start();
    filterLogger.addAppender(logAppender);

    try {
      IllegalStateException thrown = assertThrows(IllegalStateException.class,
                                                  () -> filter.doFilter(request, response, chain));
      assertSame(failure, thrown);
    } finally {
      filterLogger.detachAppender(logAppender);
    }

    List<ILoggingEvent> errors = logAppender.list.stream().filter(e -> e.getLevel() == Level.ERROR).toList();
    assertEquals(1, errors.size());
    assertTrue(errors.get(0).getFormattedMessage().contains("john"));
    assertSame(failure, ((ThrowableProxy) errors.get(0).getThrowableProxy()).getThrowable());
  }

  @Test
  @DisplayName("The authorizations deleted after the chain are those of the login as stored, which the remote user may spell otherwise")
  void authorizationsAreDeletedUnderTheStoredLogin() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    ConversationState state = stateOf("John", "john");
    when(conversationRegistry.getState(any(StateKey.class))).thenReturn(state);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "John", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    doAnswer(invocation -> {
      revoke("john");
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
  }

  @Test
  @DisplayName("No authorization is deleted when the sessions are not revoked once the chain has answered")
  void noAuthorizationIsDeletedWhenTheSessionsAreNotRevokedOnceTheChainHasAnswered() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
  }

  @Test
  @DisplayName("No authorization is deleted when the sessions revoked once the chain has answered are another user's")
  void noAuthorizationIsDeletedWhenTheRevokedSessionsAreAnotherUsers() throws Exception {
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    doAnswer(invocation -> {
      revoke("mary");
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = UserSessionGuard.UNRESOLVED_SINGLE_SIGN_ON)
  @DisplayName("The authorizations of an account are deleted when a revocation of its sessions is stored while the chain answers a sign-in with no session of its own and no single sign-on the container resolved")
  void authorizationsAreDeletedWhenARevocationIsStoredDuringTheRequestOfASignInWithNoSession(String singleSignOnCookieValue) throws Exception {
    MockHttpServletRequest request = containerSignInWithNoSession(singleSignOnCookieValue);
    MockHttpServletResponse response = new MockHttpServletResponse();
    storeARevocationDuringTheChain("john", request, response);

    filter.doFilter(request, response, chain);

    verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    assertEquals(0, response.getCookies().length);
    // The decision on the request alone dates that sign-in after the revocation
    assertFalse(UserSessionGuard.isSignInRevoked(request, "john", cacheService));
  }

  @Test
  @DisplayName("The authorizations deleted when a revocation is stored during the request of a sign-in with no session of its own are those of the login as stored")
  void authorizationsAreDeletedUnderTheStoredLoginWhenARevocationIsStoredDuringTheRequest() throws Exception {
    User user = userStoredAs("john");
    when(userHandler.findUserByName("John", UserStatus.ANY)).thenReturn(user);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "John", null);
    MockHttpServletResponse response = new MockHttpServletResponse();
    storeARevocationDuringTheChain("john", request, response);

    filter.doFilter(request, response, chain);

    verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
  }

  @Test
  @DisplayName("The authorizations of an account are deleted when a revocation of its sessions that keeps the session of the request is stored while the chain answers")
  void authorizationsAreDeletedWhenARevocationKeepingTheSessionOfTheRequestIsStoredDuringTheRequest() throws Exception {
    MockHttpSession session = sessionSignedInAt(BROWSER_SESSION_ID, "john", System.currentTimeMillis() - 60_000L);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();
    storeARevocationDuringTheChain("john", BROWSER_SESSION_ID, request, response);

    filter.doFilter(request, response, chain);

    verify(consentService).deleteConsentsByUser("john");
    verifyNoMoreInteractions(consentService);
    // The session is the kept one: it is served as it is
    assertFalse(session.isInvalid());
    assertEquals("john", request.getRemoteUser());
    assertEquals(0, response.getCookies().length);
    assertFalse(UserSessionGuard.isSignInRevoked(request, "john", cacheService));
  }

  @Test
  @DisplayName("No authorization is deleted when a revocation of another user's sessions is stored during the request of a sign-in with no session of its own")
  void noAuthorizationIsDeletedWhenTheRevocationStoredDuringTheRequestIsAnotherUsers() throws Exception {
    MockHttpServletRequest request = containerSignInWithNoSession(null);
    MockHttpServletResponse response = new MockHttpServletResponse();
    storeARevocationDuringTheChain("mary", request, response);

    filter.doFilter(request, response, chain);

    verify(chain).doFilter(request, response);
    verifyNoInteractions(consentService);
  }

  @Test
  @DisplayName("No authorization is deleted when the revocation held is dated before the request and the sign-in follows it")
  void noAuthorizationIsDeletedWhenTheRevocationHeldIsDatedBeforeTheRequestAndTheSignInFollowsIt() throws Exception {
    long now = System.currentTimeMillis();
    usersCache.put("john", new SessionRevocation(now - 60_000L, null));
    MockHttpSession session = sessionSignedInAt("john", now - 30_000L);
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
  }

  @Test
  @DisplayName("The user as stored is read when the session holds no conversation, or one that does not carry it, and the conversation of the session is left as it is")
  void storedLoginIsReadWhenTheSessionConversationDoesNotCarryIt() throws Exception {
    revoke("john");
    User user = userStoredAs("john");
    when(userHandler.findUserByName("John", UserStatus.ANY)).thenReturn(user);
    ConversationState conversationOfTheSession = new ConversationState(new Identity("John"));
    for (ConversationState registered : new ConversationState[] { null, conversationOfTheSession,
                                                                  stateOf("mary", "mary") }) {
      when(conversationRegistry.getState(any(StateKey.class))).thenReturn(registered);
      MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);

      filter.doFilter(request("GET", AUTHORIZE, "John", session), new MockHttpServletResponse(), chain);

      assertTrue(session.isInvalid());
    }
    assertNull(conversationOfTheSession.getAttribute(CacheUserProfileFilter.USER_PROFILE));
  }

  @Test
  @DisplayName("A user that cannot be found is checked under the login the container gives")
  void userThatCannotBeFoundIsCheckedUnderTheRemoteUser() throws Exception {
    revoke("John");
    MockHttpSession session = sessionSignedInAt("John", CHANGED_AT - 1);
    when(userHandler.findUserByName("John", UserStatus.ANY)).thenReturn(null);

    filter.doFilter(request("GET", AUTHORIZE, "John", session), new MockHttpServletResponse(), chain);

    assertTrue(session.isInvalid());
  }

  @Test
  @DisplayName("The user is read within a request lifecycle of the organization service")
  void userIsReadWithinARequestLifecycle() throws Exception {
    OrganizationService lifecycleAwareService = mock(OrganizationService.class,
                                                     withSettings().extraInterfaces(ComponentRequestLifecycle.class));
    OAuthSessionRevocationFilter lifecycleAwareFilter = filterOver(lifecycleAwareService);
    revoke("john");
    User user = userStoredAs("john");
    when(userHandler.findUserByName("John", UserStatus.ANY)).thenReturn(user);
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);

    try (MockedStatic<RequestLifeCycle> requestLifeCycle = mockStatic(RequestLifeCycle.class)) {
      lifecycleAwareFilter.doFilter(request("GET", AUTHORIZE, "John", session), new MockHttpServletResponse(), chain);

      requestLifeCycle.verify(() -> RequestLifeCycle.begin((ComponentRequestLifecycle) lifecycleAwareService));
      requestLifeCycle.verify(RequestLifeCycle::end);
    }
    assertTrue(session.isInvalid());
  }

  @Test
  @DisplayName("A request is not served when the user cannot be read")
  void requestIsNotServedWhenTheUserCannotBeRead() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    when(userHandler.findUserByName("john", UserStatus.ANY)).thenThrow(new IllegalArgumentException("unavailable"));
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    assertThrows(IllegalStateException.class, () -> filter.doFilter(request, response, chain));

    verify(chain, never()).doFilter(any(), any());
  }

  @Test
  @DisplayName("The conversation of another user, held for the session, is not the one checked")
  void conversationOfAnotherUserIsNotChecked() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    ConversationState state = stateOf("mary", "mary");
    when(conversationRegistry.getState(any(StateKey.class))).thenReturn(state);

    filter.doFilter(request("GET", AUTHORIZE, "john", session), new MockHttpServletResponse(), chain);

    assertTrue(session.isInvalid());
  }

  @Test
  @DisplayName("A request with no remote user, or a blank one, is not checked and creates no session")
  void requestWithNoRemoteUserIsNotChecked() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest noRemoteUser = request("GET", AUTHORIZE, null, session);
    MockHttpServletRequest blankRemoteUser = request("GET", AUTHORIZE, " ", session);
    MockHttpServletRequest noRemoteUserNoSession = request("GET", AUTHORIZE, null, null);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(noRemoteUser, response, chain);
    filter.doFilter(blankRemoteUser, response, chain);
    filter.doFilter(noRemoteUserNoSession, response, chain);

    assertFalse(session.isInvalid());
    assertNull(noRemoteUserNoSession.getSession(false));
    verify(chain).doFilter(noRemoteUser, response);
    verify(chain).doFilter(blankRemoteUser, response);
    verify(chain).doFilter(noRemoteUserNoSession, response);
    verifyNoInteractions(conversationRegistry);
    verifyNoInteractions(consentService);
    verify(servletContainer, never()).visit(any(ServletContainerVisitor.class));
    assertEquals(0, response.getCookies().length);
  }

  @Test
  @DisplayName("A sign-in with no session of its own, from a single sign-on whose sign-in is not remembered, is refused while a revocation is held: it is ended and the request goes on signed out")
  void signInFromAnUnrememberedSingleSignOnWithNoSessionIsRefusedWhileARevocationIsHeld() throws Exception {
    revoke("john");
    MockHttpServletRequest request = signedInFromSingleSignOn(request("GET", AUTHORIZE, "john", null));
    MockHttpServletResponse response = new MockHttpServletResponse();
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("john", "n/a", "ROLE_USERS"));
    AtomicReference<String> remoteUserOnTheChain = new AtomicReference<>("not called");
    AtomicReference<Object> authenticationOnTheChain = new AtomicReference<>("not called");
    doAnswer(invocation -> {
      remoteUserOnTheChain.set(request.getRemoteUser());
      authenticationOnTheChain.set(SecurityContextHolder.getContext().getAuthentication());
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    verify(chain).doFilter(request, response);
    assertNull(remoteUserOnTheChain.get());
    assertNull(authenticationOnTheChain.get());
    assertSignInEnded(request, response);
    assertEquals(200, response.getStatus());
    assertNull(response.getRedirectedUrl());
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = UserSessionGuard.UNRESOLVED_SINGLE_SIGN_ON)
  @DisplayName("A sign-in with no session of its own and no single sign-on the container resolved counts as made now: it is served while the revocation held predates it")
  void signInWithNoSessionAndNoResolvedSingleSignOnCountsAsMadeNow(String singleSignOnCookieValue) throws Exception {
    usersCache.put("john", new SessionRevocation(System.currentTimeMillis() - 60_000L, null));
    MockHttpServletRequest request = containerSignInWithNoSession(singleSignOnCookieValue);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    verify(chain).doFilter(request, response);
    verifyNoInteractions(conversationRegistry);
    verifyNoInteractions(consentService);
    assertEquals(0, response.getCookies().length);
  }

  @ParameterizedTest
  @NullSource
  @ValueSource(strings = UserSessionGuard.UNRESOLVED_SINGLE_SIGN_ON)
  @DisplayName("A sign-in with no session of its own and no single sign-on the container resolved is refused while the revocation held is dated after it: it is ended and the request goes on signed out")
  void signInWithNoSessionAndNoResolvedSingleSignOnIsRefusedWhenTheRevocationHeldIsDatedAfterIt(String singleSignOnCookieValue) throws Exception {
    usersCache.put("john", new SessionRevocation(System.currentTimeMillis() + 60_000L, null));
    MockHttpServletRequest request = containerSignInWithNoSession(singleSignOnCookieValue);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertSignInEnded(request, response);
  }

  private static MockHttpServletRequest containerSignInWithNoSession(String singleSignOnCookieValue) {
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", null);
    if (singleSignOnCookieValue != null) {
      request.setCookies(new Cookie(UserSessionGuard.SINGLE_SIGN_ON_COOKIE, singleSignOnCookieValue));
    }
    return request;
  }

  @Test
  @DisplayName("A sign-in from a single sign-on remembered as made before the revocation is refused, with no session of its own")
  void signInFromASingleSignOnRememberedBeforeTheRevocationIsRefused() throws Exception {
    revoke("john");
    rememberSingleSignOn("john", CHANGED_AT - 1);
    MockHttpServletRequest request = signedInFromSingleSignOn(request("GET", AUTHORIZE, "john", null));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertSignInEnded(request, response);
  }

  @Test
  @DisplayName("A sign-in from a single sign-on remembered as made after the revocation is served, with no session of its own")
  void signInFromASingleSignOnRememberedAfterTheRevocationIsServed() throws Exception {
    revoke("john");
    rememberSingleSignOn("john", CHANGED_AT + 1);
    MockHttpServletRequest request = signedInFromSingleSignOn(request("GET", AUTHORIZE, "john", null));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    verify(chain).doFilter(request, response);
    assertEquals(0, response.getCookies().length);
  }

  @Test
  @DisplayName("A sign-in with no session of its own is checked under the login as stored")
  void signInWithNoSessionIsCheckedUnderTheStoredLogin() throws Exception {
    revoke("john");
    User user = userStoredAs("john");
    when(userHandler.findUserByName("John", UserStatus.ANY)).thenReturn(user);
    MockHttpServletRequest request = signedInFromSingleSignOn(request("GET", AUTHORIZE, "John", null));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertSignInEnded(request, response);
  }

  @Test
  @DisplayName("A sign-in with no session of its own is served as it is when no revocation is held, and creates no session")
  void signInWithNoSessionIsServedWhenNoRevocationIsHeld() throws Exception {
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", null);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    verify(chain).doFilter(request, response);
    verifyNoInteractions(conversationRegistry);
    verify(servletContainer, never()).visit(any(ServletContainerVisitor.class));
    assertEquals(0, response.getCookies().length);
  }

  @Test
  @DisplayName("A sign-in with no session of its own is dated by the session its requested id names: served when it was made after the revocation")
  void signInWithNoSessionIsServedWhenTheRequestedSessionWasSignedInAfterTheRevocation() throws Exception {
    revoke("john");
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", null);
    request.setRequestedSessionId(BROWSER_SESSION_ID);
    onWebApp(sessionSignedInAt("john", CHANGED_AT + 1));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    verify(chain).doFilter(request, response);
    verifyNoInteractions(conversationRegistry);
    assertEquals(0, response.getCookies().length);
  }

  @Test
  @DisplayName("A sign-in with no session of its own is dated by the session its requested id names: refused when it was made before the revocation")
  void signInWithNoSessionIsRefusedWhenTheRequestedSessionWasSignedInBeforeTheRevocation() throws Exception {
    revoke("john");
    MockHttpServletRequest request = request("GET", AUTHORIZE, "john", null);
    request.setRequestedSessionId(BROWSER_SESSION_ID);
    MockHttpSession otherWebAppSession = onWebApp(sessionSignedInAt("john", CHANGED_AT - 1));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertNull(request.getRemoteUser());
    verify(chain).doFilter(request, response);
    assertFalse(otherWebAppSession.isInvalid());
    Cookie[] cookies = response.getCookies();
    assertEquals(1, cookies.length);
    assertEquals(0, cookies[0].getMaxAge());
  }

  /**
   * The session a change keeps is the one that made it. A request with no
   * session of its own counts as that session only while a session of the id it
   * requests is alive on the node, in any webapp: the id of a session that
   * ended, was invalidated or is past its maximum inactive interval keeps
   * nothing, and the sign-in is decided as any other one. The lookup is the
   * portal guard's, through the servlet container, stubbed as the portal's own
   * test does.
   */
  @ParameterizedTest
  @ValueSource(strings = { NO_SESSION_OF_THE_KEPT_ID, INVALIDATED_SESSION_OF_THE_KEPT_ID, IDLE_SESSION_OF_THE_KEPT_ID })
  @DisplayName("A sign-in with no session of its own, whose requested id is the kept one, is refused when no session of that id is alive on the node: it is ended and the request goes on signed out")
  void keptIdWithNoSessionIsRefusedWhenNoSessionOfThatIdIsAlive(String sessionOfTheKeptId) throws Exception {
    MockHttpServletRequest request = keptIdRequestWithNoSession();
    if (INVALIDATED_SESSION_OF_THE_KEPT_ID.equals(sessionOfTheKeptId)) {
      MockHttpSession invalidated = onWebApp(sessionSignedInAt("john", CHANGED_AT - 1000));
      invalidated.invalidate();
    } else if (IDLE_SESSION_OF_THE_KEPT_ID.equals(sessionOfTheKeptId)) {
      HttpSession idle = mock(HttpSession.class);
      when(idle.getMaxInactiveInterval()).thenReturn(60);
      when(idle.getLastAccessedTime()).thenReturn(System.currentTimeMillis() - 120_000L);
      onWebApp(idle);
    }
    MockHttpServletResponse response = new MockHttpServletResponse();
    SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("john", "n/a", "ROLE_USERS"));
    AtomicReference<String> remoteUserOnTheChain = new AtomicReference<>("not called");
    AtomicReference<Object> authenticationOnTheChain = new AtomicReference<>("not called");
    doAnswer(invocation -> {
      remoteUserOnTheChain.set(request.getRemoteUser());
      authenticationOnTheChain.set(SecurityContextHolder.getContext().getAuthentication());
      return null;
    }).when(chain).doFilter(request, response);

    filter.doFilter(request, response, chain);

    verify(chain).doFilter(request, response);
    assertNull(remoteUserOnTheChain.get());
    assertNull(authenticationOnTheChain.get());
    assertSignInEnded(request, response);
    assertEquals(200, response.getStatus());
    assertNull(response.getRedirectedUrl());
    assertNull(response.getErrorMessage());
    // The decision went through the lookup of a session of the requested id
    verify(servletContainer, atLeastOnce()).visit(any(ServletContainerVisitor.class));
  }

  @Test
  @DisplayName("A sign-in with no session of its own, whose requested id is the kept one, is served while a session of that id is alive in another webapp")
  void keptIdWithNoSessionIsServedWhileASessionOfThatIdIsAliveInAnotherWebapp() throws Exception {
    MockHttpServletRequest request = keptIdRequestWithNoSession();
    MockHttpSession sessionOfTheKeptId = onWebApp(sessionSignedInAt("john", CHANGED_AT - 1000));
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertEquals("john", request.getRemoteUser());
    assertNull(request.getSession(false));
    assertFalse(sessionOfTheKeptId.isInvalid());
    verify(chain).doFilter(request, response);
    verifyNoInteractions(conversationRegistry);
    assertEquals(0, response.getCookies().length);
    assertEquals(200, response.getStatus());
    assertNull(response.getRedirectedUrl());
    verifyNoInteractions(consentService);
    // The decision went through the lookup of a session of the requested id
    verify(servletContainer, atLeastOnce()).visit(any(ServletContainerVisitor.class));
  }

  @Test
  @DisplayName("The token endpoint is not checked, whatever the session the request carries")
  void tokenEndpointIsNotChecked() throws Exception {
    revoke("john");
    MockHttpSession session = sessionSignedInAt("john", CHANGED_AT - 1);
    MockHttpServletRequest request = request("POST", "/oauth2/token", "john", session);
    MockHttpServletResponse response = new MockHttpServletResponse();

    filter.doFilter(request, response, chain);

    assertServedAsItIs(request, response, session);
    verify(servletContainer, never()).visit(any(ServletContainerVisitor.class));
  }

  private void assertSignInEnded(MockHttpServletRequest request, MockHttpServletResponse response) throws Exception {
    assertNull(request.getRemoteUser());
    assertNull(request.getSession(false));
    verify(chain).doFilter(request, response);
    verifyNoInteractions(conversationRegistry);
    verifyNoInteractions(consentService);
    Cookie[] cookies = response.getCookies();
    assertEquals(1, cookies.length);
    assertEquals(0, cookies[0].getMaxAge());
  }

  private void assertServedAsItIs(MockHttpServletRequest request,
                                  MockHttpServletResponse response,
                                  MockHttpSession session) throws Exception {
    assertFalse(session.isInvalid());
    assertEquals("john", request.getRemoteUser());
    verify(chain).doFilter(request, response);
    verify(conversationRegistry, never()).unregister(any(StateKey.class), eq(false));
    assertEquals(0, response.getCookies().length);
    verifyNoInteractions(consentService);
  }

  /**
   * A session of the browser, under the requested id, in another webapp of the
   * node
   */
  private <T extends HttpSession> T onWebApp(T webAppSession) {
    WebApp webApp = mock(WebApp.class);
    when(webApp.getHttpSession(BROWSER_SESSION_ID)).thenReturn(webAppSession);
    webApps.add(webApp);
    return webAppSession;
  }

  /**
   * The chain stores a revocation of the user's sessions, then lets the clock
   * move on, as the portal does while a request is being served.
   */
  private void storeARevocationDuringTheChain(String username,
                                              MockHttpServletRequest request,
                                              MockHttpServletResponse response) throws Exception {
    storeARevocationDuringTheChain(username, null, request, response);
  }

  /**
   * The same revocation, keeping the session of that id
   */
  private void storeARevocationDuringTheChain(String username,
                                              String keptSessionId,
                                              MockHttpServletRequest request,
                                              MockHttpServletResponse response) throws Exception {
    String keptSessionHash = keptSessionId == null ? null : SessionRevocationStorage.hashSessionId(keptSessionId);
    doAnswer(invocation -> {
      usersCache.put(username, new SessionRevocation(System.currentTimeMillis(), keptSessionHash));
      Thread.sleep(5);
      return null;
    }).when(chain).doFilter(request, response);
  }

  private void revoke(String username) {
    usersCache.put(username, new SessionRevocation(CHANGED_AT, null));
  }

  private void revokeKeeping(String username, String keptSessionId) {
    usersCache.put(username, new SessionRevocation(CHANGED_AT, SessionRevocationStorage.hashSessionId(keptSessionId)));
  }

  /**
   * A request with no session of its own, signed in from a single sign-on
   * remembered as made before the revocation, that requests the id of the
   * session the revocation keeps
   */
  private MockHttpServletRequest keptIdRequestWithNoSession() {
    revokeKeeping("john", BROWSER_SESSION_ID);
    rememberSingleSignOn("john", CHANGED_AT - 1);
    MockHttpServletRequest request = signedInFromSingleSignOn(request("GET", AUTHORIZE, "john", null));
    request.setRequestedSessionId(BROWSER_SESSION_ID);
    return request;
  }

  private static ConversationState stateOf(String userId, String storedLogin) {
    ConversationState state = new ConversationState(new Identity(userId));
    state.setAttribute(CacheUserProfileFilter.USER_PROFILE, userStoredAs(storedLogin));
    return state;
  }

  private static User userStoredAs(String storedLogin) {
    User user = mock(User.class);
    when(user.getUserName()).thenReturn(storedLogin);
    return user;
  }

  private static MockHttpSession sessionSignedInAt(String login, long signInTime) {
    return sessionSignedInAt(null, login, signInTime);
  }

  private static MockHttpSession sessionSignedInAt(String sessionId, String login, long signInTime) {
    MockHttpSession session = new MockHttpSession(null, sessionId);
    SignInTimeUtils.recordSignIn(session, login, signInTime);
    return session;
  }

  private void rememberSingleSignOn(String login, long signInTime) {
    singleSignOnsCache.put(SessionRevocationStorage.hashSingleSignOnId(SINGLE_SIGN_ON_ID),
                           new SingleSignOnSignIn(login, signInTime, System.currentTimeMillis()));
  }

  private static MockHttpServletRequest signedInFromSingleSignOn(MockHttpServletRequest request) {
    request.setCookies(new Cookie(UserSessionGuard.SINGLE_SIGN_ON_COOKIE, SINGLE_SIGN_ON_ID));
    return request;
  }

  private static MockHttpServletRequest request(String method, String uri, String remoteUser, MockHttpSession session) {
    MockHttpServletRequest request = new MockHttpServletRequest(method, uri);
    request.setRemoteUser(remoteUser);
    request.setSession(session);
    return request;
  }

}
