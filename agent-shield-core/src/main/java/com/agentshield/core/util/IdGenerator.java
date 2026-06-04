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

import java.util.UUID;

/**
 * Generates unique identifiers for tokens ({@code jti}), audit events,
 * delegation steps, and other SDK objects.
 *
 * <p>Production code should use {@link #defaultGenerator()}. Tests can
 * provide a custom implementation that returns predictable IDs.
 *
 * @since 1.0.0
 */
public interface IdGenerator {

    /**
     * Generates a unique identifier.
     *
     * @return a unique ID string
     * @since 1.0.0
     */
    String generateId();

    /**
     * Returns the default ID generator backed by {@link UUID#randomUUID()}.
     *
     * @return a {@link DefaultIdGenerator}
     * @since 1.0.0
     */
    static IdGenerator defaultGenerator() {
        return new DefaultIdGenerator();
    }

    /**
     * Default implementation using {@link UUID#randomUUID()}.
     *
     * @since 1.0.0
     */
    class DefaultIdGenerator implements IdGenerator {

        /**
         * Constructs a new DefaultIdGenerator.
         *
         * @since 1.0.0
         */
        public DefaultIdGenerator() {}

        /**
         * Generates a UUID-based unique identifier.
         *
         * @return a UUID string
         * @since 1.0.0
         */
        @Override
        public String generateId() {
            return UUID.randomUUID().toString();
        }
    }
}
