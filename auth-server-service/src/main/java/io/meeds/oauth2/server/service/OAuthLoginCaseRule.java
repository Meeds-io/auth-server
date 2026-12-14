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

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The organization store's rule on the case of a login, read from its own
 * property: it matches a login in any case when
 * {@code exo.idm.search.notCaseSensitive} is true, its default. The principal
 * name of a token or of a consent is matched with the same rule.
 */
@Component
public class OAuthLoginCaseRule {

  /**
   * The value of the organization store's property.
   */
  @Value("${exo.idm.search.notCaseSensitive:true}")
  private String loginsMatchedInAnyCase;

  /**
   * @return true when a login is matched in any case, so that a principal name
   *         is matched ignoring case; false when it is matched with the
   *         database's own comparison
   */
  public boolean isLoginMatchedInAnyCase() {
    return Boolean.parseBoolean(loginsMatchedInAnyCase);
  }

}
