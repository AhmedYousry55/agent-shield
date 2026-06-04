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
package com.agentshield.core.spi;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class JwkSetTest {

    @Test
    void emptyFactory() {
        JwkSet set = JwkSet.empty();
        assertTrue(set.isEmpty());
        assertEquals(0, set.size());
    }

    @Test
    void withKeys() {
        JwkSet set = new JwkSet(List.of(Map.of("kty", "RSA"), Map.of("kty", "EC")));
        assertFalse(set.isEmpty());
        assertEquals(2, set.size());
    }

    @Test
    void defensiveCopy() {
        JwkSet set = new JwkSet(List.of(Map.of("kty", "RSA")));
        assertThrows(UnsupportedOperationException.class, () -> set.keys().add(Map.of()));
    }

    @Test
    void nullKeysNormalisesToEmpty() {
        JwkSet set = new JwkSet(null);
        assertNotNull(set.keys());
        assertTrue(set.isEmpty());
        assertEquals(0, set.size());
    }
}
