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
package io.meeds.oauth2.server.model;

import java.util.Map;

import com.nimbusds.jose.jwk.JWKSet;

import io.meeds.oauth2.server.model.OAuthJwkSet.OAuthJwkEntry;

/**
 * The signing keys as read from the setting that keeps them.
 *
 * @param storedText the stored value, null when no list of keys is stored yet
 * @param keys each entry of the list with its parsed key pair
 */
public record OAuthJwkStoredKeys(String storedText, Map<OAuthJwkEntry, JWKSet> keys) {

  /** Neither the stored value nor a key may reach a log. */
  @Override
  public String toString() {
    return "OAuthJwkStoredKeys[" + keys.size() + " key(s)]";
  }

}
