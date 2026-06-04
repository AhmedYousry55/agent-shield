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

import java.util.Objects;

/**
 * Configuration for JWT encryption operations (JWE).
 *
 * @param algorithm        the key management algorithm (e.g. "RSA-OAEP-256", "ECDH-ES+A256KW")
 * @param encryptionMethod the content encryption method (e.g. "A256GCM", "A128CBC-HS256")
 * @param keyId            the key ID ({@code kid}) to use for encryption; may be {@code null}
 * @since 1.0.0
 */
public record EncryptionConfig(
        String algorithm,
        String encryptionMethod,
        String keyId
) {

    /**
     * Compact constructor with validation.
     *
     * @since 1.0.0
     */
    public EncryptionConfig {
        Objects.requireNonNull(algorithm, "algorithm must not be null");
        Objects.requireNonNull(encryptionMethod, "encryptionMethod must not be null");
    }
}
