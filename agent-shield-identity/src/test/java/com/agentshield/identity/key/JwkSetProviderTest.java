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

import com.agentshield.core.exception.AgentShieldException;
import com.agentshield.core.spi.JwkSet;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.*;

class JwkSetProviderTest {

    private static final Duration CACHE_TTL = Duration.ofSeconds(10);
    private static final Duration REFRESH_TIMEOUT = Duration.ofSeconds(5);

    private TestJwksServer server;
    private ECKey testKey;
    private String jwksJson;

    @BeforeEach
    void setUp() throws IOException, JOSEException {
        server = new TestJwksServer();

        testKey = new ECKeyGenerator(Curve.P_256)
                .keyID("test-kid-1")
                .keyUse(KeyUse.SIGNATURE)
                .generate();

        jwksJson = new JWKSet(testKey.toPublicJWK()).toString();
        server.setResponse(jwksJson);
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.close();
        }
    }

    // ── 1. First call fetches from server ─────────────────────────────────

    @Test
    void getPublicJwkSet_firstCall_fetchesFromServer() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        JwkSet result = provider.getPublicJwkSet();

        assertThat(result.size()).isEqualTo(1);
        assertThat(result.keys().get(0).get("kid")).isEqualTo("test-kid-1");
        assertThat(result.keys().get(0).get("kty")).isEqualTo("EC");
        assertThat(server.getRequestCount()).isEqualTo(1);
    }

    // ── 2. Within TTL returns cached ──────────────────────────────────────

    @Test
    void getPublicJwkSet_withinTtl_returnsCached() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        JwkSet first = provider.getPublicJwkSet();
        // Advance time but stay within TTL
        now.set(Instant.parse("2026-03-19T12:00:05Z"));
        JwkSet second = provider.getPublicJwkSet();

        assertThat(second.keys()).isEqualTo(first.keys());
        assertThat(server.getRequestCount()).isEqualTo(1);
    }

    // ── 3. After TTL expiry, refreshes and returns new keys ───────────────

    @Test
    void getPublicJwkSet_afterTtlExpiry_refreshesInBackground() throws JOSEException {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        // Initial fetch
        JwkSet first = provider.getPublicJwkSet();
        assertThat(first.keys().get(0).get("kid")).isEqualTo("test-kid-1");

        // Advance past TTL and update server response with a new key
        now.set(Instant.parse("2026-03-19T12:00:15Z"));
        ECKey newKey = new ECKeyGenerator(Curve.P_256)
                .keyID("test-kid-2")
                .keyUse(KeyUse.SIGNATURE)
                .generate();
        server.setResponse(new JWKSet(newKey.toPublicJWK()).toString());

        // This call triggers refresh — first caller gets the new keys
        JwkSet refreshed = provider.getPublicJwkSet();
        assertThat(refreshed.keys().get(0).get("kid")).isEqualTo("test-kid-2");
        assertThat(server.getRequestCount()).isEqualTo(2);
    }

    // ── 4. Server down on first call throws ───────────────────────────────

    @Test
    void getPublicJwkSet_serverDown_throwsOnFirstCall() {
        server.close();

        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        assertThatThrownBy(provider::getPublicJwkSet)
                .isInstanceOf(AgentShieldException.class)
                .satisfies(e -> {
                    AgentShieldException ase = (AgentShieldException) e;
                    assertThat(ase.getErrorCode()).isEqualTo("JWKS-001");
                });
    }

    // ── 5. Server down after TTL returns stale cache ──────────────────────

    @Test
    void getPublicJwkSet_serverDown_returnsStaleCacheAfterTtl() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        // Populate cache
        JwkSet cached = provider.getPublicJwkSet();
        assertThat(cached.keys().get(0).get("kid")).isEqualTo("test-kid-1");

        // Advance past TTL and kill server
        now.set(Instant.parse("2026-03-19T12:00:15Z"));
        server.close();

        // Should return stale cache, not throw
        JwkSet stale = provider.getPublicJwkSet();
        assertThat(stale.keys().get(0).get("kid")).isEqualTo("test-kid-1");
    }

    // ── 6. forceRefreshForKid triggers refresh when kid not in cache ──────

    @Test
    void forceRefreshForKid_kidNotInCache_triggersRefresh() throws JOSEException {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        // Populate cache with test-kid-1
        provider.getPublicJwkSet();
        assertThat(server.getRequestCount()).isEqualTo(1);

        // Update server to serve test-kid-2
        ECKey newKey = new ECKeyGenerator(Curve.P_256)
                .keyID("test-kid-2")
                .keyUse(KeyUse.SIGNATURE)
                .generate();
        server.setResponse(new JWKSet(newKey.toPublicJWK()).toString());

        // Force refresh for unknown kid
        provider.forceRefreshForKid("test-kid-2");
        assertThat(server.getRequestCount()).isEqualTo(2);

        // Cache should now contain the new key
        JwkSet updated = provider.getPublicJwkSet();
        assertThat(updated.keys().get(0).get("kid")).isEqualTo("test-kid-2");
    }

    // ── 7. forceRefreshForKid skips refresh when kid already cached ───────

    @Test
    void forceRefreshForKid_kidAlreadyCached_noRefresh() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        // Populate cache
        provider.getPublicJwkSet();
        assertThat(server.getRequestCount()).isEqualTo(1);

        // Kid is already in cache — should be a no-op
        provider.forceRefreshForKid("test-kid-1");
        assertThat(server.getRequestCount()).isEqualTo(1);
    }

    // ── Constructor validation ────────────────────────────────────────────

    @Test
    void constructor_nullJwksUri_throws() {
        assertThatThrownBy(() -> new JwkSetProvider(null, CACHE_TTL, REFRESH_TIMEOUT))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("jwksUri");
    }

    @Test
    void constructor_nullCacheTtl_throws() {
        assertThatThrownBy(() -> new JwkSetProvider("http://example.com/jwks", null, REFRESH_TIMEOUT))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("cacheTtl");
    }

    @Test
    void constructor_nullRefreshTimeout_throws() {
        assertThatThrownBy(() -> new JwkSetProvider("http://example.com/jwks", CACHE_TTL, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("refreshTimeout");
    }

    // ── KeyProvider contract ──────────────────────────────────────────────

    @Test
    void getSigningKeys_throwsUnsupported() {
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        assertThatThrownBy(provider::getSigningKeys)
                .isInstanceOf(UnsupportedOperationException.class)
                .hasMessageContaining("read-only");
    }

    @Test
    void getEncryptionKeys_returnsEmpty() {
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        JwkSet enc = provider.getEncryptionKeys();
        assertThat(enc.isEmpty()).isTrue();
    }

    @Test
    void rotateKeys_triggersRefresh() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        // Populate cache
        provider.getPublicJwkSet();
        assertThat(server.getRequestCount()).isEqualTo(1);

        // rotateKeys should force a refresh
        provider.rotateKeys();
        assertThat(server.getRequestCount()).isEqualTo(2);
    }

    // ── Error handling ────────────────────────────────────────────────────

    @Test
    void forceRefreshForKid_kidNotFoundAfterRefresh_throws() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        assertThatThrownBy(() -> provider.forceRefreshForKid("nonexistent-kid"))
                .isInstanceOf(AgentShieldException.class)
                .satisfies(e -> {
                    AgentShieldException ase = (AgentShieldException) e;
                    assertThat(ase.getErrorCode()).isEqualTo("JWKS-003");
                    assertThat(ase.getDetails()).containsEntry("kid", "nonexistent-kid");
                });
    }

    @Test
    void getPublicJwkSet_invalidJson_throws() {
        server.setResponse("this is not valid JSON");

        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        assertThatThrownBy(provider::getPublicJwkSet)
                .isInstanceOf(AgentShieldException.class)
                .satisfies(e -> {
                    AgentShieldException ase = (AgentShieldException) e;
                    assertThat(ase.getErrorCode()).isEqualTo("JWKS-002");
                });
    }

    @Test
    void getPublicJwkSet_nonOkStatus_throws() {
        server.setStatusCode(500);
        server.setResponse("{\"error\":\"internal server error\"}");

        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        assertThatThrownBy(provider::getPublicJwkSet)
                .isInstanceOf(AgentShieldException.class)
                .satisfies(e -> {
                    AgentShieldException ase = (AgentShieldException) e;
                    assertThat(ase.getErrorCode()).isEqualTo("JWKS-001");
                    assertThat(ase.getDetails()).containsEntry("statusCode", 500);
                });
    }

    // ── Thread safety ─────────────────────────────────────────────────────

    @Test
    void getPublicJwkSet_concurrent_onlyOneFetch() throws InterruptedException {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-19T12:00:00Z"));
        // Add a small delay to simulate network latency
        server.setDelay(Duration.ofMillis(100));

        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                now::get, HttpClient.newHttpClient());

        int threadCount = 10;
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threadCount);
        AtomicInteger errors = new AtomicInteger(0);
        AtomicInteger successes = new AtomicInteger(0);

        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        for (int i = 0; i < threadCount; i++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    JwkSet result = provider.getPublicJwkSet();
                    if (result != null && result.size() == 1) {
                        successes.incrementAndGet();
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
        assertThat(successes.get()).isEqualTo(threadCount);
        // Cold start: first thread fetches, others block and get the same cached result
        // Should be exactly 1 HTTP request
        assertThat(server.getRequestCount()).isEqualTo(1);
    }

    @Test
    void forceRefreshForKid_nullKid_throws() {
        JwkSetProvider provider = new JwkSetProvider(
                server.getUri(), CACHE_TTL, REFRESH_TIMEOUT,
                Instant::now, HttpClient.newHttpClient());

        assertThatThrownBy(() -> provider.forceRefreshForKid(null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("kid");
    }
}
