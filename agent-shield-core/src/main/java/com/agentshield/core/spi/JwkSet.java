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

import java.util.List;
import java.util.Map;

/**
 * A generic JSON Web Key Set (JWK Set) representation for the core SPI layer.
 *
 * <p>Each key is represented as a {@code Map<String, Object>} to avoid coupling
 * the core module to any specific JWT library (e.g. Nimbus). Adapter implementations
 * convert between this generic form and their library's native JWK types.
 *
 * @param keys the list of JWK key maps
 * @since 1.0.0
 */
public record JwkSet(List<Map<String, Object>> keys) {

    /**
     * Compact constructor with defensive copy.
     */
    public JwkSet {
        keys = keys != null ? List.copyOf(keys) : List.of();
    }

    /**
     * Returns whether this key set is empty.
     *
     * @return {@code true} if there are no keys
     * @since 1.0.0
     */
    public boolean isEmpty() {
        return keys.isEmpty();
    }

    /**
     * Returns the number of keys in this set.
     *
     * @return the key count
     * @since 1.0.0
     */
    public int size() {
        return keys.size();
    }

    /**
     * Returns an empty JWK set.
     *
     * @return an empty {@link JwkSet}
     * @since 1.0.0
     */
    public static JwkSet empty() {
        return new JwkSet(List.of());
    }
}
