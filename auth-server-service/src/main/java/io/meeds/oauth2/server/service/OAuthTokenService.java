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

import java.util.List;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.stereotype.Service;

import org.exoplatform.commons.exception.ObjectNotFoundException;
import org.exoplatform.portal.config.UserACL;

import io.meeds.oauth2.server.model.OAuthAccessToken;
import io.meeds.oauth2.server.storage.OAuthTokenStorage;

@Service
public class OAuthTokenService {

  @Autowired
  private UserACL           userAcl;

  @Autowired
  private OAuthTokenStorage storage;

  /** The organization store's rule on the case of a login. */
  @Autowired
  private OAuthLoginCaseRule loginCaseRule;

  public void remove(OAuth2Authorization authorization) {
    storage.remove(authorization);
  }

  public OAuth2Authorization findById(String id) {
    return storage.findById(id);
  }

  public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
    return storage.findByToken(token, tokenType);
  }

  public List<OAuthAccessToken> getTokensByUserAndClient(String username, String clientId) {
    return storage.findByUserAndClientId(username, clientId);
  }

  /**
   * @param username the login of the account
   * @return the tokens whose principal name is the login, matched ignoring case
   *         when the organization store matches logins in any case, and with the
   *         database's own comparison otherwise
   */
  public List<OAuthAccessToken> getTokensByUser(String username) {
    return storage.findByUser(username, loginCaseRule.isLoginMatchedInAnyCase());
  }

  public List<OAuthAccessToken> getTokensByClient(String clientId) {
    return storage.findByClientId(clientId);
  }

  /**
   * Deletes the authorizations of an account for a client, those whose
   * principal name is the login, matched as {@link #deleteTokensByUser(String)}
   * does.
   *
   * @param username the login of the account
   * @param clientId the identifier of the client
   */
  public void deleteTokensByUserAndClient(String username, String clientId) {
    storage.deleteByUserAndClientId(username, clientId, loginCaseRule.isLoginMatchedInAnyCase());
  }

  public void deleteTokensByClient(String clientId) {
    storage.deleteByClientId(clientId);
  }

  /**
   * Deletes the authorizations of an account, those whose principal name is the
   * login: it is matched ignoring case when the organization store matches
   * logins in any case, and with the database's own comparison otherwise.
   *
   * @param username the login of the account
   */
  public void deleteTokensByUser(String username) {
    storage.deleteByUser(username, loginCaseRule.isLoginMatchedInAnyCase());
  }

  public void deleteTokenById(String tokenId, String username) throws IllegalAccessException, ObjectNotFoundException {
    OAuth2Authorization token = storage.findById(tokenId);
    if (token == null) {
      throw new ObjectNotFoundException("Token with Id %s doesn't exists".formatted(tokenId));
    } else if (!isOwner(token, username)
               && !userAcl.isAdministrator(userAcl.getUserIdentity(username))) {
      throw new IllegalAccessException("Token with Id %s isn't managed by user");
    }
    storage.remove(token);
  }

  public int cleanExpiredTokens() {
    return storage.cleanExpiredTokens();
  }

  /**
   * @param token the token
   * @param username the login of the user
   * @return true when the principal name of the token is the login, compared
   *         ignoring case when the organization store matches logins in any
   *         case, and exactly otherwise
   */
  private boolean isOwner(OAuth2Authorization token, String username) {
    return loginCaseRule.isLoginMatchedInAnyCase() ? token.getPrincipalName().equalsIgnoreCase(username)
                                                   : token.getPrincipalName().equals(username);
  }

}
