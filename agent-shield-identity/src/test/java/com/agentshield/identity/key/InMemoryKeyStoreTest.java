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

import com.agentshield.core.spi.JwkSet;
import com.agentshield.core.util.IdGenerator;
import com.nimbusds.jose.JWSAlgorithm;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.*;

class InMemoryKeyStoreTest {

    @Test
    void generatesValidEcKeyOnInit() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        JwkSet keys = store.getSigningKeys();

        assertThat(keys.size()).isEqualTo(1);
        Map<String, Object> key = keys.keys().get(0);
        assertThat(key.get("kty")).isEqualTo("EC");
        assertThat(key.get("crv")).isEqualTo("P-256");
        assertThat(key.get("alg")).isEqualTo("ES256");
    }

    @Test
    void generatesValidRsaKeyWhenConfigured() {
        InMemoryKeyStore store = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());
        JwkSet keys = store.getSigningKeys();

        assertThat(keys.size()).isEqualTo(1);
        Map<String, Object> key = keys.keys().get(0);
        assertThat(key.get("kty")).isEqualTo("RSA");
        assertThat(key.get("alg")).isEqualTo("RS256");
    }

    @Test
    void signingKeysContainPrivateKey() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        Map<String, Object> key = store.getSigningKeys().keys().get(0);

        // EC private key parameter "d" must be present
        assertThat(key).containsKey("d");
    }

    @Test
    void publicJwkSetDoesNotContainPrivateKeys() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        Map<String, Object> publicKey = store.getPublicJwkSet().keys().get(0);

        // EC private key parameter "d" must NOT be present
        assertThat(publicKey).doesNotContainKey("d");
        // Public key parameters must still be present
        assertThat(publicKey).containsKey("x");
        assertThat(publicKey).containsKey("y");
    }

    @Test
    void rsaPublicJwkSetDoesNotContainPrivateKeys() {
        InMemoryKeyStore store = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());
        Map<String, Object> publicKey = store.getPublicJwkSet().keys().get(0);

        // RSA private key parameters must NOT be present
        assertThat(publicKey).doesNotContainKey("d");
        assertThat(publicKey).doesNotContainKey("p");
        assertThat(publicKey).doesNotContainKey("q");
        // Public key parameters must still be present
        assertThat(publicKey).containsKey("n");
        assertThat(publicKey).containsKey("e");
    }

    @Test
    void keyHasUniqueKid() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        Map<String, Object> key = store.getSigningKeys().keys().get(0);

        assertThat(key.get("kid")).isNotNull();
        assertThat(key.get("kid").toString()).isNotBlank();
    }

    @Test
    void rotateKeysAddsNewKey() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        String originalKid = store.getSigningKeys().keys().get(0).get("kid").toString();

        store.rotateKeys();

        JwkSet keys = store.getSigningKeys();
        assertThat(keys.size()).isEqualTo(2);
        // New key is first
        String newKid = keys.keys().get(0).get("kid").toString();
        assertThat(newKid).isNotEqualTo(originalKid);
    }

    @Test
    void rotateKeepsPreviousKeyAvailable() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        String originalKid = store.getSigningKeys().keys().get(0).get("kid").toString();

        store.rotateKeys();

        // Original key should still be in the set (at position 1)
        JwkSet keys = store.getSigningKeys();
        String secondKid = keys.keys().get(1).get("kid").toString();
        assertThat(secondKid).isEqualTo(originalKid);
    }

    @Test
    void rotateRemovesKeysOlderThanMaxGenerations() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        String firstKid = store.getSigningKeys().keys().get(0).get("kid").toString();

        store.rotateKeys(); // 2 keys
        store.rotateKeys(); // 3 keys (max)
        assertThat(store.getSigningKeys().size()).isEqualTo(3);

        store.rotateKeys(); // 4th rotation: oldest key removed, still 3 keys
        assertThat(store.getSigningKeys().size()).isEqualTo(3);

        // The first key should no longer be present
        Set<String> kids = new HashSet<>();
        for (Map<String, Object> key : store.getSigningKeys().keys()) {
            kids.add(key.get("kid").toString());
        }
        assertThat(kids).doesNotContain(firstKid);
    }

    @Test
    void allKeysHaveUniqueKids() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        store.rotateKeys();
        store.rotateKeys();

        Set<String> kids = new HashSet<>();
        for (Map<String, Object> key : store.getSigningKeys().keys()) {
            kids.add(key.get("kid").toString());
        }
        assertThat(kids).hasSize(3);
    }

    @Test
    void encryptionKeysReturnsEmpty() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        JwkSet encKeys = store.getEncryptionKeys();

        assertThat(encKeys.isEmpty()).isTrue();
        assertThat(encKeys.size()).isEqualTo(0);
    }

    @Test
    void publicJwkSetMatchesSigningKeysCount() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        store.rotateKeys();

        assertThat(store.getPublicJwkSet().size()).isEqualTo(store.getSigningKeys().size());
    }

    @Test
    void unsupportedAlgorithmThrows() {
        assertThatThrownBy(() -> new InMemoryKeyStore(JWSAlgorithm.ES384, IdGenerator.defaultGenerator()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Unsupported algorithm");
    }

    @Test
    void nullAlgorithmThrows() {
        assertThatThrownBy(() -> new InMemoryKeyStore(null, IdGenerator.defaultGenerator()))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("algorithm");
    }

    @Test
    void nullIdGeneratorThrows() {
        assertThatThrownBy(() -> new InMemoryKeyStore(JWSAlgorithm.ES256, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("idGenerator");
    }

    @Test
    void publicJwkSetContainsKeyUseSig() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        Map<String, Object> publicKey = store.getPublicJwkSet().keys().get(0);

        assertThat(publicKey.get("use")).isEqualTo("sig");
    }

    @Test
    void rsaPublicJwkSetContainsKeyUseSig() {
        InMemoryKeyStore store = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());
        Map<String, Object> publicKey = store.getPublicJwkSet().keys().get(0);

        assertThat(publicKey.get("use")).isEqualTo("sig");
    }

    @Test
    void signingKeysContainKeyUseSig() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        Map<String, Object> key = store.getSigningKeys().keys().get(0);

        assertThat(key.get("use")).isEqualTo("sig");
    }

    @Test
    void publicJwkSetKeysHaveKid() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        store.rotateKeys();

        for (Map<String, Object> key : store.getPublicJwkSet().keys()) {
            assertThat(key.get("kid")).isNotNull();
            assertThat(key.get("kid").toString()).isNotBlank();
        }
    }

    @Test
    void publicJwkSetKidsMatchSigningKeyKids() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        store.rotateKeys();

        List<String> signingKids = store.getSigningKeys().keys().stream()
                .map(k -> k.get("kid").toString())
                .toList();
        List<String> publicKids = store.getPublicJwkSet().keys().stream()
                .map(k -> k.get("kid").toString())
                .toList();

        assertThat(publicKids).containsExactlyElementsOf(signingKids);
    }

    @Test
    void currentSigningKeyIsFirstAfterRotation() {
        InMemoryKeyStore store = new InMemoryKeyStore();
        String originalKid = store.getSigningKeys().keys().get(0).get("kid").toString();

        store.rotateKeys();
        String currentKid = store.getSigningKeys().keys().get(0).get("kid").toString();
        assertThat(currentKid).isNotEqualTo(originalKid);

        store.rotateKeys();
        String newestKid = store.getSigningKeys().keys().get(0).get("kid").toString();
        assertThat(newestKid).isNotEqualTo(currentKid);
        assertThat(newestKid).isNotEqualTo(originalKid);
    }

    @Test
    void rsaKeyRotationTrimsToMaxGenerations() {
        InMemoryKeyStore store = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());

        store.rotateKeys();
        store.rotateKeys();
        assertThat(store.getSigningKeys().size()).isEqualTo(3);

        store.rotateKeys();
        assertThat(store.getSigningKeys().size()).isEqualTo(3);
    }

    @Test
    void threadSafetyUnderConcurrentAccess() throws InterruptedException {
        InMemoryKeyStore store = new InMemoryKeyStore();
        int threadCount = 20;
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threadCount);
        AtomicInteger errors = new AtomicInteger(0);

        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        for (int i = 0; i < threadCount; i++) {
            final int index = i;
            executor.submit(() -> {
                try {
                    startLatch.await();
                    if (index % 4 == 0) {
                        store.rotateKeys();
                    } else if (index % 4 == 1) {
                        store.getSigningKeys();
                    } else if (index % 4 == 2) {
                        store.getPublicJwkSet();
                    } else {
                        store.getEncryptionKeys();
                    }
                } catch (Exception e) {
                    errors.incrementAndGet();
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown();
        doneLatch.await();
        executor.shutdown();

        assertThat(errors.get()).isZero();
        // After rotations, keys should not exceed max
        assertThat(store.getSigningKeys().size()).isLessThanOrEqualTo(InMemoryKeyStore.MAX_KEY_GENERATIONS);
    }
}
