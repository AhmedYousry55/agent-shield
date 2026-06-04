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

/**
 * SPI for cryptographic key management.
 *
 * <p>Provides access to signing keys, encryption keys, and the public JWK Set
 * for key discovery. Implementations may store keys in memory, on the filesystem,
 * in an HSM, or in a cloud KMS.
 *
 * @since 1.0.0
 */
public interface KeyProvider {

    /**
     * Returns the set of keys available for signing operations.
     *
     * @return a {@link JwkSet} containing signing keys
     * @since 1.0.0
     */
    JwkSet getSigningKeys();

    /**
     * Returns the set of keys available for encryption operations.
     *
     * @return a {@link JwkSet} containing encryption keys
     * @since 1.0.0
     */
    JwkSet getEncryptionKeys();

    /**
     * Returns the public JWK Set suitable for publishing at
     * {@code /.well-known/jwks.json}. Contains only public key material.
     *
     * @return a {@link JwkSet} containing only public keys
     * @since 1.0.0
     */
    JwkSet getPublicJwkSet();

    /**
     * Triggers key rotation. The implementation should generate new keys,
     * mark old keys as deprecated (but still valid for verification),
     * and update the active signing/encryption key.
     *
     * @since 1.0.0
     */
    void rotateKeys();
}
