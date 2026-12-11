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

import java.io.IOException;

import org.apache.commons.lang3.StringUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import org.exoplatform.container.ExoContainerContext;
import org.exoplatform.container.component.ComponentRequestLifecycle;
import org.exoplatform.container.component.RequestLifeCycle;
import org.exoplatform.services.cache.CacheService;
import org.exoplatform.services.organization.OrganizationService;
import org.exoplatform.services.organization.User;
import org.exoplatform.services.organization.UserStatus;
import org.exoplatform.services.security.ConversationRegistry;
import org.exoplatform.services.security.ConversationState;
import org.exoplatform.services.security.web.HttpSessionStateKey;
import org.exoplatform.web.CacheUserProfileFilter;
import org.exoplatform.web.UserSessionGuard;
import org.exoplatform.web.login.LoginUtils;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.extern.slf4j.Slf4j;

/**
 * Applies the revocation of an account's sessions to the authorization
 * endpoint, where the portal's own check does not run: a browser whose
 * sign-in was made before the revocation gets neither an authorization code
 * nor the consent that leads to one, except in the session the change kept,
 * while that session lives.
 * <p>
 * The decision is the portal's one, {@link UserSessionGuard}, taken for the
 * user the container identified for the browser, with or without a session of
 * this webapp. When it refuses the sign-in, the sign-in and the session end,
 * the remember-me cookie is cleared, and the request goes on signed out: the
 * chain handles it as an anonymous one, which it sends to the login page.
 * <p>
 * A request with no remote user is not checked, nor is a request to another
 * endpoint, which a client calls with credentials of its own.
 * <p>
 * It is meant to run before the filter that identifies the user from the
 * remote user, and is registered in the authorization server's chain only.
 */
@Slf4j
public class OAuthSessionRevocationFilter extends OncePerRequestFilter {

  private final RequestMatcher authorizationEndpointMatcher;

  private ConversationRegistry conversationRegistry;

  private CacheService         cacheService;

  private OrganizationService  organizationService;

  /**
   * @param authorizationEndpointMatcher matches the requests to the
   *          authorization endpoint
   */
  public OAuthSessionRevocationFilter(RequestMatcher authorizationEndpointMatcher) {
    this.authorizationEndpointMatcher = authorizationEndpointMatcher;
  }

  OAuthSessionRevocationFilter(RequestMatcher authorizationEndpointMatcher,
                               ConversationRegistry conversationRegistry,
                               CacheService cacheService,
                               OrganizationService organizationService) {
    this(authorizationEndpointMatcher);
    this.conversationRegistry = conversationRegistry;
    this.cacheService = cacheService;
    this.organizationService = organizationService;
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !authorizationEndpointMatcher.matches(request);
  }

  @Override
  protected void doFilterInternal(HttpServletRequest request,
                                  HttpServletResponse response,
                                  FilterChain chain) throws ServletException, IOException {
    String username = request.getRemoteUser();
    if (StringUtils.isNotBlank(username)
        && UserSessionGuard.isSignInRevoked(request, getStoredLogin(request, username), getCacheService())) {
      log.debug("Ended the sign-in of user {} made before the revocation of its sessions", username);
      UserSessionGuard.endSignIn(request, getConversationRegistry());
      LoginUtils.clearRememberMeCookie(request, response);
      SecurityContextHolder.clearContext();
    }
    chain.doFilter(request, response);
  }

  /**
   * The revocations are filed under the login as stored, which the remote
   * user may spell otherwise. It is the one of the user the conversation of
   * the session carries when that conversation is the user's; else the user is
   * read, and the login is the remote user's when it cannot be found.
   */
  private String getStoredLogin(HttpServletRequest request, String username) {
    HttpSession session = request.getSession(false);
    if (session != null) {
      ConversationState state = getConversationRegistry().getState(new HttpSessionStateKey(session));
      if (state != null
          && state.getIdentity() != null
          && username.equals(state.getIdentity().getUserId())
          && state.getAttribute(CacheUserProfileFilter.USER_PROFILE) instanceof User user) {
        return user.getUserName();
      }
    }
    User user = findUser(username);
    return user == null ? username : user.getUserName();
  }

  /**
   * @return the user as stored, null when the user cannot be found, which
   *         leaves the login as the container spells it
   */
  private User findUser(String username) {
    OrganizationService service = getOrganizationService();
    boolean begun = service instanceof ComponentRequestLifecycle;
    if (begun) {
      RequestLifeCycle.begin((ComponentRequestLifecycle) service);
    }
    try {
      return service.getUserHandler().findUserByName(username, UserStatus.ANY);
    } catch (Exception e) {
      throw new IllegalStateException("Cannot read the user " + username, e);
    } finally {
      if (begun) {
        RequestLifeCycle.end();
      }
    }
  }

  private ConversationRegistry getConversationRegistry() {
    if (conversationRegistry == null) {
      conversationRegistry = ExoContainerContext.getService(ConversationRegistry.class);
    }
    return conversationRegistry;
  }

  private OrganizationService getOrganizationService() {
    if (organizationService == null) {
      organizationService = ExoContainerContext.getService(OrganizationService.class);
    }
    return organizationService;
  }

  private CacheService getCacheService() {
    if (cacheService == null) {
      cacheService = ExoContainerContext.getService(CacheService.class);
    }
    return cacheService;
  }

}
