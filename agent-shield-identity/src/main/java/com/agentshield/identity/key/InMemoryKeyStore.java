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
package com.agentshield.identity.key;

import com.agentshield.core.exception.KeyGenerationException;
import com.agentshield.core.spi.JwkSet;
import com.agentshield.core.spi.KeyProvider;
import com.agentshield.core.util.IdGenerator;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * In-memory implementation of {@link KeyProvider} backed by Nimbus JOSE+JWT.
 *
 * <p>Stores cryptographic key pairs in memory with support for key rotation.
 * Maintains up to {@value #MAX_KEY_GENERATIONS} key generations: the current
 * signing key plus previous generations that remain valid for verification.
 *
 * <p>Supports ES256 (ECDSA P-256, default) and RS256 (RSA 2048-bit) algorithms.
 *
 * <p>This implementation is thread-safe. Read operations use a shared read lock
 * and key rotation acquires an exclusive write lock.
 *
 * @since 1.0.0
 */
public class InMemoryKeyStore implements KeyProvider {

    private static final Logger LOG = LoggerFactory.getLogger(InMemoryKeyStore.class);

    /**
     * Maximum number of key generations to keep alive.
     *
     * @since 1.0.0
     */
    static final int MAX_KEY_GENERATIONS = 3;

    private final CopyOnWriteArrayList<JWK> signingKeys;
    private final JWSAlgorithm algorithm;
    private final IdGenerator idGenerator;
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();

    /**
     * Creates a new in-memory key store with ES256 algorithm and default ID generator.
     *
     * @since 1.0.0
     */
    public InMemoryKeyStore() {
        this(JWSAlgorithm.ES256, IdGenerator.defaultGenerator());
    }

    /**
     * Creates a new in-memory key store with the specified algorithm and ID generator.
     *
     * @param algorithm   the JWS algorithm to use for key generation (ES256 or RS256)
     * @param idGenerator the ID generator for key IDs
     * @throws NullPointerException if algorithm or idGenerator is null
     * @throws IllegalArgumentException if the algorithm is not supported
     * @since 1.0.0
     */
    public InMemoryKeyStore(JWSAlgorithm algorithm, IdGenerator idGenerator) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
        this.idGenerator = Objects.requireNonNull(idGenerator, "idGenerator must not be null");
        if (!JWSAlgorithm.ES256.equals(algorithm) && !JWSAlgorithm.RS256.equals(algorithm)) {
            throw new IllegalArgumentException("Unsupported algorithm: " + algorithm
                    + ". Supported: ES256, RS256");
        }
        this.signingKeys = new CopyOnWriteArrayList<>();
        this.signingKeys.add(generateKeyPair());
        LOG.info("InMemoryKeyStore initialized with algorithm={}, kid={}",
                algorithm.getName(), signingKeys.get(0).getKeyID());
    }

    /**
     * {@inheritDoc}
     *
     * <p>Returns all signing keys (including private key material) across all
     * active generations. The first key in the set is the current signing key.
     *
     * @since 1.0.0
     */
    @Override
    public JwkSet getSigningKeys() {
        lock.readLock().lock();
        try {
            return toJwkSet(signingKeys);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Returns an empty JWK set. Encryption key management is not yet implemented.
     *
     * @since 1.0.0
     */
    @Override
    public JwkSet getEncryptionKeys() {
        return JwkSet.empty();
    }

    /**
     * {@inheritDoc}
     *
     * <p>Returns the public portions of all active signing keys. Suitable for
     * publishing at {@code /.well-known/jwks.json}. Private key material is
     * stripped from the output.
     *
     * @since 1.0.0
     */
    @Override
    public JwkSet getPublicJwkSet() {
        lock.readLock().lock();
        try {
            return toPublicJwkSet(signingKeys);
        } finally {
            lock.readLock().unlock();
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Generates a new key pair and adds it as the current signing key.
     * Previous keys are retained for verification up to {@value #MAX_KEY_GENERATIONS}
     * generations. Keys beyond the limit are removed.
     *
     * @since 1.0.0
     */
    @Override
    public void rotateKeys() {
        lock.writeLock().lock();
        try {
            JWK newKey = generateKeyPair();
            signingKeys.add(0, newKey);

            // Trim to max generations
            while (signingKeys.size() > MAX_KEY_GENERATIONS) {
                JWK removed = signingKeys.remove(signingKeys.size() - 1);
                LOG.debug("Removed old key generation kid={}", removed.getKeyID());
            }

            LOG.info("Key rotation complete. Active keys: {}, current kid={}",
                    signingKeys.size(), newKey.getKeyID());
        } finally {
            lock.writeLock().unlock();
        }
    }

    /**
     * Generates a new key pair based on the configured algorithm.
     *
     * @return a new {@link JWK} key pair
     * @since 1.0.0
     */
    private JWK generateKeyPair() {
        try {
            String kid = idGenerator.generateId();
            if (JWSAlgorithm.ES256.equals(algorithm)) {
                return new ECKeyGenerator(Curve.P_256)
                        .keyID(kid)
                        .algorithm(algorithm)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
            } else {
                return new RSAKeyGenerator(2048)
                        .keyID(kid)
                        .algorithm(algorithm)
                        .keyUse(KeyUse.SIGNATURE)
                        .generate();
            }
        } catch (JOSEException e) {
            throw KeyGenerationException.keyPairGenerationFailed(algorithm.getName(), e);
        }
    }

    /**
     * Converts a list of Nimbus JWK objects to a core {@link JwkSet}.
     *
     * @param keys the Nimbus JWK keys
     * @return the core JwkSet representation
     * @since 1.0.0
     */
    private JwkSet toJwkSet(List<JWK> keys) {
        List<Map<String, Object>> keyMaps = new ArrayList<>(keys.size());
        for (JWK jwk : keys) {
            keyMaps.add(jwk.toJSONObject());
        }
        return new JwkSet(keyMaps);
    }

    /**
     * Converts a list of Nimbus JWK objects to a public-only core {@link JwkSet}.
     *
     * @param keys the Nimbus JWK keys
     * @return the core JwkSet containing only public key material
     * @since 1.0.0
     */
    private JwkSet toPublicJwkSet(List<JWK> keys) {
        List<Map<String, Object>> keyMaps = new ArrayList<>(keys.size());
        for (JWK jwk : keys) {
            keyMaps.add(jwk.toPublicJWK().toJSONObject());
        }
        return new JwkSet(keyMaps);
    }
}
