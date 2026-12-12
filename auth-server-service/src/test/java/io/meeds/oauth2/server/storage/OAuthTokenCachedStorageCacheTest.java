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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;

/**
 * The caches are not active in the integration test context, so the eviction
 * a save makes of the cached authorizations is pinned on the declaration
 */
@DisplayName("Cache of the OAuth authorizations")
class OAuthTokenCachedStorageCacheTest {

  @Test
  @DisplayName("A save evicts every cached authorization")
  void saveEvictsEveryCachedAuthorization() throws Exception {
    CacheEvict eviction = OAuthTokenCachedStorage.class.getMethod("save", OAuth2Authorization.class)
                                                       .getAnnotation(CacheEvict.class);

    assertThat(eviction).isNotNull();
    assertThat(eviction.cacheNames()).containsExactly(OAuthTokenCachedStorage.CACHE_NAME);
    assertThat(eviction.allEntries()).isTrue();
  }

}
