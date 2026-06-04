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

/**
 * SPI for JWT creation, parsing, and validation.
 *
 * <p>Implementations handle the low-level cryptographic operations using
 * a JWT library (e.g. Nimbus JOSE+JWT). The core module references this
 * interface without depending on any specific JWT library.
 *
 * @since 1.0.0
 */
public interface TokenProvider {

    /**
     * Creates a signed JWT (JWS) from the given claims.
     *
     * @param claims the JWT claims to include in the payload
     * @param config the signing configuration (algorithm, key ID, headers)
     * @return the serialized signed JWT string
     * @throws com.agentshield.core.exception.AgentShieldException if signing fails
     * @since 1.0.0
     */
    String createSignedJwt(Map<String, Object> claims, SigningConfig config);

    /**
     * Parses a JWT string, validates its signature and standard claims,
     * and returns the verified claims.
     *
     * @param token  the serialized JWT string to parse and validate
     * @param config the validation configuration (trusted issuers, audience, required claims)
     * @return the verified claims map
     * @throws com.agentshield.core.exception.TokenValidationException if validation fails
     * @since 1.0.0
     */
    Map<String, Object> parseAndValidateJwt(String token, ValidationConfig config);

    /**
     * Creates an encrypted JWT (JWE) from the given claims.
     *
     * @param claims the JWT claims to include in the payload
     * @param config the encryption configuration (algorithm, encryption method, key ID)
     * @return the serialized encrypted JWT string
     * @throws com.agentshield.core.exception.AgentShieldException if encryption fails
     * @since 1.0.0
     */
    String createEncryptedJwt(Map<String, Object> claims, EncryptionConfig config);
}
