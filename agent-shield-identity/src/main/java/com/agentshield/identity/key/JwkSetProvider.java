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
import com.agentshield.core.spi.KeyProvider;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * A read-only {@link KeyProvider} that fetches and caches a remote JSON Web Key Set
 * (JWKS) from a well-known endpoint such as {@code /.well-known/jwks.json}.
 *
 * <p>This is the resource-server counterpart to {@link InMemoryKeyStore}: while
 * {@code InMemoryKeyStore} generates and stores private keys for signing,
 * {@code JwkSetProvider} fetches public keys for verification.
 *
 * <p>Caching behaviour:
 * <ul>
 *   <li><strong>Fresh cache hit</strong> — returns immediately without network I/O</li>
 *   <li><strong>Stale cache</strong> — serves the stale value while the first caller
 *       refreshes in the foreground; concurrent callers receive the stale set</li>
 *   <li><strong>Cold start (no cache)</strong> — blocks until the first fetch completes</li>
 * </ul>
 *
 * <p>Thread safety is ensured via a {@link ReentrantLock} for refresh serialisation
 * and {@code volatile} fields for lock-free reads of the cached state.
 *
 * @since 1.0.0
 */
public class JwkSetProvider implements KeyProvider {

    private static final Logger LOG = LoggerFactory.getLogger(JwkSetProvider.class);

    private final String jwksUri;
    private final Duration cacheTtl;
    private final Duration refreshTimeout;
    private final HttpClient httpClient;
    private final Supplier<Instant> clock;
    private final ReentrantLock refreshLock = new ReentrantLock();

    private volatile JwkSet cachedKeys;
    private volatile Instant cacheExpiresAt;

    /**
     * Constructs a new JwkSetProvider.
     *
     * @param jwksUri        the JWKS endpoint URI (e.g. {@code https://auth.example.com/.well-known/jwks.json})
     * @param cacheTtl       how long a fetched key set is considered fresh
     * @param refreshTimeout connect and request timeout for HTTP fetches
     * @throws NullPointerException     if any parameter is null
     * @throws IllegalArgumentException if {@code jwksUri} is blank or durations are not positive
     * @since 1.0.0
     */
    public JwkSetProvider(String jwksUri, Duration cacheTtl, Duration refreshTimeout) {
        this(jwksUri, cacheTtl,
                Objects.requireNonNull(refreshTimeout, "refreshTimeout must not be null"),
                Instant::now,
                HttpClient.newBuilder()
                        .connectTimeout(refreshTimeout)
                        .build());
    }

    /**
     * Package-private constructor for testing with controllable clock and HTTP client.
     *
     * @param jwksUri        the JWKS endpoint URI
     * @param cacheTtl       cache time-to-live
     * @param refreshTimeout HTTP request timeout
     * @param clock          supplier for the current time
     * @param httpClient     the HTTP client to use
     * @since 1.0.0
     */
    JwkSetProvider(String jwksUri, Duration cacheTtl, Duration refreshTimeout,
                   Supplier<Instant> clock, HttpClient httpClient) {
        Objects.requireNonNull(jwksUri, "jwksUri must not be null");
        if (jwksUri.isBlank()) {
            throw new IllegalArgumentException("jwksUri must not be blank");
        }
        this.jwksUri = jwksUri;
        this.cacheTtl = Objects.requireNonNull(cacheTtl, "cacheTtl must not be null");
        this.refreshTimeout = Objects.requireNonNull(refreshTimeout, "refreshTimeout must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.httpClient = Objects.requireNonNull(httpClient, "httpClient must not be null");

        LOG.info("JwkSetProvider initialised: uri={}, cacheTtl={}, refreshTimeout={}",
                jwksUri, cacheTtl, refreshTimeout);
    }

    /**
     * {@inheritDoc}
     *
     * <p>This operation is not supported on a remote-only JWKS provider. Remote
     * endpoints serve public keys only; signing keys are never available.
     *
     * @throws UnsupportedOperationException always
     * @since 1.0.0
     */
    @Override
    public JwkSet getSigningKeys() {
        throw new UnsupportedOperationException(
                "JwkSetProvider is a read-only remote provider — signing keys are not available");
    }

    /**
     * {@inheritDoc}
     *
     * <p>Returns an empty JWK set. JWKS endpoints typically serve signing keys only.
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
     * <p>Returns the cached JWKS, fetching from the remote endpoint if the cache
     * is empty or stale. See the class-level Javadoc for caching semantics.
     *
     * @return the public JWK set
     * @throws AgentShieldException if a network or parse error occurs on a cold start
     *                              or during a refresh when no stale cache exists
     * @since 1.0.0
     */
    @Override
    public JwkSet getPublicJwkSet() {
        JwkSet cached = this.cachedKeys;
        Instant expiresAt = this.cacheExpiresAt;
        Instant now = clock.get();

        // Fresh cache hit — return immediately
        if (cached != null && expiresAt != null && now.isBefore(expiresAt)) {
            LOG.debug("JWKS cache hit (fresh) for {}", jwksUri);
            return cached;
        }

        // Stale cache — try non-blocking refresh
        if (cached != null) {
            if (refreshLock.tryLock()) {
                try {
                    LOG.debug("JWKS cache stale for {}; refreshing", jwksUri);
                    return fetchAndCache();
                } catch (AgentShieldException e) {
                    LOG.warn("JWKS refresh failed for {}; serving stale cache: {}", jwksUri, e.getMessage());
                    return cached;
                } finally {
                    refreshLock.unlock();
                }
            } else {
                LOG.debug("JWKS refresh already in progress for {}; serving stale cache", jwksUri);
                return cached;
            }
        }

        // Cold start — blocking fetch
        refreshLock.lock();
        try {
            // Double-check: another thread may have populated the cache
            if (this.cachedKeys != null) {
                return this.cachedKeys;
            }
            LOG.info("JWKS cold start — fetching from {}", jwksUri);
            return fetchAndCache();
        } finally {
            refreshLock.unlock();
        }
    }

    /**
     * {@inheritDoc}
     *
     * <p>Triggers a forced re-fetch of the remote JWKS, regardless of cache freshness.
     *
     * @since 1.0.0
     */
    @Override
    public void rotateKeys() {
        forceRefresh();
    }

    /**
     * Forces a re-fetch of the JWKS if the specified key ID is not present in the
     * current cache. If the key ID is already cached, this is a no-op.
     *
     * <p>After a refresh, if the key ID is still not found an
     * {@link AgentShieldException} with error code {@code JWKS-003} is thrown.
     *
     * @param kid the key ID to look for
     * @throws NullPointerException if kid is null
     * @throws AgentShieldException if the kid is not found after a forced refresh,
     *                              or if the HTTP fetch fails
     * @since 1.0.0
     */
    public void forceRefreshForKid(String kid) {
        Objects.requireNonNull(kid, "kid must not be null");

        if (containsKid(this.cachedKeys, kid)) {
            LOG.debug("Key kid={} already in cache — no refresh needed", kid);
            return;
        }

        LOG.info("Key kid={} not in cache — forcing JWKS refresh from {}", kid, jwksUri);
        forceRefresh();

        if (!containsKid(this.cachedKeys, kid)) {
            throw new AgentShieldException(
                    "Key ID not found in JWKS after forced refresh: " + kid,
                    "JWKS-003",
                    Map.of("kid", kid, "jwksUri", jwksUri));
        }
    }

    /**
     * Forces an unconditional refresh of the JWKS cache.
     *
     * @since 1.0.0
     */
    private void forceRefresh() {
        refreshLock.lock();
        try {
            fetchAndCache();
        } finally {
            refreshLock.unlock();
        }
    }

    /**
     * Fetches the JWKS from the remote endpoint, parses it, updates the cache,
     * and returns the new JwkSet.
     *
     * <p>Must be called while holding {@link #refreshLock}.
     *
     * @return the freshly fetched JwkSet
     * @throws AgentShieldException if the HTTP request fails (JWKS-001) or the
     *                              JSON response cannot be parsed (JWKS-002)
     * @since 1.0.0
     */
    private JwkSet fetchAndCache() {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create(jwksUri))
                    .timeout(refreshTimeout)
                    .GET()
                    .build();

            HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

            if (response.statusCode() != 200) {
                throw new AgentShieldException(
                        "JWKS fetch failed: HTTP " + response.statusCode() + " from " + jwksUri,
                        "JWKS-001",
                        Map.of("statusCode", response.statusCode(), "jwksUri", jwksUri));
            }

            JWKSet nimbusSet = JWKSet.parse(response.body());
            List<Map<String, Object>> keyMaps = new ArrayList<>(nimbusSet.getKeys().size());
            for (JWK jwk : nimbusSet.getKeys()) {
                keyMaps.add(jwk.toJSONObject());
            }

            JwkSet result = new JwkSet(keyMaps);
            this.cachedKeys = result;
            this.cacheExpiresAt = clock.get().plus(cacheTtl);

            LOG.info("JWKS fetched from {}: {} key(s), cache expires at {}",
                    jwksUri, result.size(), cacheExpiresAt);
            return result;

        } catch (IOException e) {
            throw new AgentShieldException(
                    "JWKS fetch failed: " + e.getMessage(),
                    "JWKS-001",
                    Map.of("jwksUri", jwksUri), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AgentShieldException(
                    "JWKS fetch interrupted",
                    "JWKS-001",
                    Map.of("jwksUri", jwksUri), e);
        } catch (ParseException e) {
            throw new AgentShieldException(
                    "JWKS parse failed: " + e.getMessage(),
                    "JWKS-002",
                    Map.of("jwksUri", jwksUri), e);
        }
    }

    /**
     * Checks whether the given JwkSet contains a key with the specified key ID.
     *
     * @param jwkSet the JWK set to search (may be null)
     * @param kid    the key ID to find
     * @return {@code true} if the key ID is present
     * @since 1.0.0
     */
    private static boolean containsKid(JwkSet jwkSet, String kid) {
        if (jwkSet == null) {
            return false;
        }
        for (Map<String, Object> key : jwkSet.keys()) {
            if (kid.equals(key.get("kid"))) {
                return true;
            }
        }
        return false;
    }
}
