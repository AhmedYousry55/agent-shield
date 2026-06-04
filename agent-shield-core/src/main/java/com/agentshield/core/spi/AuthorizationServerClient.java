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
 * SPI for HTTP interactions with OAuth 2.0 / OIDC authorization servers.
 *
 * <p>Implementations handle discovery, token exchange (RFC 8693), token requests,
 * and JWK Set fetching. The concrete adapter (e.g. {@code OkHttpAuthServerClient})
 * lives in the identity module.
 *
 * @since 1.0.0
 */
public interface AuthorizationServerClient {

    /**
     * Discovers the authorization server configuration from its
     * {@code .well-known/openid-configuration} endpoint.
     *
     * @param issuerUrl the issuer URL (e.g. "https://auth.example.com")
     * @return the discovered configuration as a map of metadata keys to values
     * @throws com.agentshield.core.exception.AgentShieldException if discovery fails
     * @since 1.0.0
     */
    Map<String, Object> discoverConfiguration(String issuerUrl);

    /**
     * Exchanges a token per RFC 8693 (OAuth 2.0 Token Exchange).
     *
     * <p>Used for agent-to-agent delegation and on-behalf-of flows.
     *
     * @param subjectToken     the subject token to exchange
     * @param subjectTokenType the type of the subject token (e.g. "urn:ietf:params:oauth:token-type:jwt")
     * @param scope            the requested scope for the new token
     * @return the exchanged token response as a map (contains "access_token", "token_type", etc.)
     * @throws com.agentshield.core.exception.AgentShieldException if the exchange fails
     * @since 1.0.0
     */
    Map<String, Object> exchangeToken(String subjectToken, String subjectTokenType, String scope);

    /**
     * Requests a token from the authorization server's token endpoint.
     *
     * @param parameters the token request parameters (grant_type, client_id, etc.)
     * @return the token response as a map (contains "access_token", "token_type", etc.)
     * @throws com.agentshield.core.exception.AgentShieldException if the request fails
     * @since 1.0.0
     */
    Map<String, Object> requestToken(Map<String, String> parameters);

    /**
     * Fetches a JWK Set from a remote JWKS URI for signature verification.
     *
     * @param jwksUri the URI of the JWK Set endpoint (e.g. "https://auth.example.com/.well-known/jwks.json")
     * @return the fetched {@link JwkSet}
     * @throws com.agentshield.core.exception.AgentShieldException if fetching fails
     * @since 1.0.0
     */
    JwkSet fetchJwkSet(String jwksUri);
}
