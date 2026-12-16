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

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.jpa.repository.Query;

import io.meeds.oauth2.server.entity.OAuthTokenEntity;

/**
 * The update of an authorization is a query written by hand, which a column
 * added to the entity does not reach by itself
 */
@DisplayName("Update query of an OAuth authorization")
class OAuthTokenDaoUpdateQueryTest {

  @Test
  @DisplayName("The update query writes every column of the entity, and is bound to the row of its id")
  void updateQueryWritesEveryColumnOfTheEntity() throws Exception {
    String query = OAuthTokenDao.class.getMethod("updateExisting", OAuthTokenEntity.class)
                                      .getAnnotation(Query.class)
                                      .value();

    List<String> columns = Arrays.stream(OAuthTokenEntity.class.getDeclaredFields())
                                 .filter(field -> !field.isSynthetic() && !Modifier.isStatic(field.getModifiers()))
                                 .map(Field::getName)
                                 .filter(name -> !"id".equals(name))
                                 .toList();

    assertThat(columns).isNotEmpty();
    assertThat(columns).allSatisfy(column -> assertThat(query).contains("t.%s = :#{#entity.%s}".formatted(column, column)));
    assertThat(query).doesNotContain("t.id = :#{#entity.id},");
    assertThat(query).contains("WHERE t.id = :#{#entity.id}");
  }

}
