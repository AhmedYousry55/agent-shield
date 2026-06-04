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

import java.util.Map;
import java.util.Objects;

/**
 * Configuration for JWT signing operations.
 *
 * @param algorithm         the JWS algorithm (e.g. "ES256", "RS256", "EdDSA")
 * @param keyId             the key ID ({@code kid}) to use for signing; may be {@code null} for auto-select
 * @param additionalHeaders additional JWS headers to include
 * @since 1.0.0
 */
public record SigningConfig(
        String algorithm,
        String keyId,
        Map<String, Object> additionalHeaders
) {

    /**
     * Compact constructor with validation and defensive copy.
     *
     * @since 1.0.0
     */
    public SigningConfig {
        Objects.requireNonNull(algorithm, "algorithm must not be null");
        additionalHeaders = additionalHeaders != null ? Map.copyOf(additionalHeaders) : Map.of();
    }

    /**
     * Creates a signing config with just an algorithm.
     *
     * @param algorithm the JWS algorithm
     * @return a new {@link SigningConfig}
     * @since 1.0.0
     */
    public static SigningConfig of(String algorithm) {
        return new SigningConfig(algorithm, null, Map.of());
    }
}
