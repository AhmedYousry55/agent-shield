/*
 * Copyright 2024-2026 AgentShield Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.agentshield.core.util;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

class IdGeneratorTest {

    @Test
    void defaultGeneratorProducesNonNullId() {
        var gen = IdGenerator.defaultGenerator();
        assertThat(gen.generateId()).isNotNull();
    }

    @Test
    void defaultGeneratorProducesNonBlankId() {
        var gen = new IdGenerator.DefaultIdGenerator();
        assertThat(gen.generateId()).isNotBlank();
    }

    @Test
    void consecutiveIdsAreUnique() {
        var gen = IdGenerator.defaultGenerator();
        var ids = new HashSet<String>();
        for (int i = 0; i < 100; i++) {
            ids.add(gen.generateId());
        }
        assertThat(ids).hasSize(100);
    }

    @Test
    void idIsValidUuidFormat() {
        var gen = IdGenerator.defaultGenerator();
        var id = gen.generateId();
        // Should not throw
        UUID.fromString(id);
        assertThat(id).matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    }

    @Test
    void defaultGeneratorFactoryReturnsInstance() {
        var gen = IdGenerator.defaultGenerator();
        assertThat(gen).isInstanceOf(IdGenerator.DefaultIdGenerator.class);
    }

    @Test
    void customGeneratorCanBeInjected() {
        IdGenerator custom = () -> "fixed-id-for-test";
        assertThat(custom.generateId()).isEqualTo("fixed-id-for-test");
    }
}
