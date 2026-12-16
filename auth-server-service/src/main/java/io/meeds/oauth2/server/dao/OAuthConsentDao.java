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
package io.meeds.oauth2.server.dao;

import java.util.List;
import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import io.meeds.oauth2.server.entity.OAuthConsentEntity;

public interface OAuthConsentDao extends JpaRepository<OAuthConsentEntity, Long> {

  Optional<OAuthConsentEntity> findByPrincipalNameAndRegisteredClientId(String username, String clientId);

  List<OAuthConsentEntity> findByRegisteredClientId(String clientId);

  List<OAuthConsentEntity> findByPrincipalName(String username);

  /**
   * The principal-name index does not serve this query: it runs only when the
   * consents of a user are listed and when the authorizations of an account are
   * deleted.
   *
   * @param username a login
   * @return the consents whose principal name is that login, ignoring case
   */
  @Query("""
      SELECT c FROM OAuthConsent c
      WHERE LOWER(c.principalName) = LOWER(:username)
      """)
  List<OAuthConsentEntity> findByPrincipalNameIgnoreCase(
                                                         @Param("username")
                                                         String username);

  /**
   * The principal-name index does not serve this query: it runs only when the
   * authorizations of an account for a client are deleted.
   *
   * @param username a login
   * @param clientId the identifier of the registered client
   * @return the consents for that client whose principal name is that login,
   *         ignoring case
   */
  @Query("""
      SELECT c FROM OAuthConsent c
      WHERE LOWER(c.principalName) = LOWER(:username)
      AND c.registeredClientId = :clientId
      """)
  List<OAuthConsentEntity> findByPrincipalNameIgnoreCaseAndRegisteredClientId(
                                                                              @Param("username")
                                                                              String username,
                                                                              @Param("clientId")
                                                                              String clientId);

}
