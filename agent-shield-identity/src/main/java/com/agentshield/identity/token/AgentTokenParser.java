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
package com.agentshield.identity.token;

import com.agentshield.core.exception.TokenValidationException;
import com.agentshield.core.spi.KeyProvider;
import com.agentshield.core.spi.TokenProvider;
import com.agentshield.core.spi.ValidationConfig;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.text.ParseException;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Parses OIDC-A compliant agent JWTs into {@link AgentClaimsSet} instances.
 *
 * <p>This is the counterpart to {@link AgentTokenBuilder}. It delegates JWT
 * signature verification and standard claim validation to the injected
 * {@link TokenProvider}, then verifies that the required OIDC-A agent claims
 * are present.
 *
 * <p>Provides two parsing modes:
 * <ul>
 *   <li>{@link #parse(String, ValidationConfig)} — full validation including
 *       signature, time, issuer, audience, and required OIDC-A claims</li>
 *   <li>{@link #parseWithoutValidation(String)} — <strong>UNSAFE</strong>,
 *       for debugging/logging only; skips all verification</li>
 * </ul>
 *
 * @since 1.0.0
 */
public class AgentTokenParser {

    private static final Logger LOG = LoggerFactory.getLogger(AgentTokenParser.class);

    private static final Set<String> DEFAULT_REQUIRED_AGENT_CLAIMS =
            Set.of("agent_type", "agent_provider");

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;

    /**
     * Constructs a new AgentTokenParser.
     *
     * @param tokenProvider the token provider for JWT parsing and signature verification
     * @param keyProvider   the key provider for cryptographic keys
     * @throws NullPointerException if any parameter is null
     * @since 1.0.0
     */
    public AgentTokenParser(TokenProvider tokenProvider, KeyProvider keyProvider) {
        this.tokenProvider = Objects.requireNonNull(tokenProvider, "tokenProvider must not be null");
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
    }

    /**
     * Parses and validates an OIDC-A agent token.
     *
     * <p>Delegates to {@link TokenProvider#parseAndValidateJwt(String, ValidationConfig)}
     * for signature verification and standard OIDC claim validation (issuer, audience,
     * expiration, required claims). Then verifies that the required OIDC-A agent claims
     * ({@code agent_type} and {@code agent_provider}) are present.
     *
     * @param token  the serialized JWT string to parse
     * @param config the validation configuration (trusted issuers, audience, clock skew)
     * @return the parsed {@link AgentClaimsSet}
     * @throws NullPointerException      if token or config is null
     * @throws TokenValidationException  if signature, standard claims, or OIDC-A claims
     *                                   validation fails
     * @since 1.0.0
     */
    public AgentClaimsSet parse(String token, ValidationConfig config) {
        Objects.requireNonNull(token, "token must not be null");
        Objects.requireNonNull(config, "config must not be null");

        Map<String, Object> rawClaims = tokenProvider.parseAndValidateJwt(token, config);
        AgentClaimsSet claimsSet = new AgentClaimsSet(rawClaims);

        if (!claimsSet.hasRequiredAgentClaims()) {
            throw TokenValidationException.missingAgentClaims();
        }

        LOG.debug("Parsed agent token with sub={}, agent_type={}",
                claimsSet.getSubject(), claimsSet.getAgentType());
        return claimsSet;
    }

    /**
     * Parses and validates an OIDC-A agent token with default validation settings.
     *
     * <p>Uses a default {@link ValidationConfig} that requires {@code agent_type} and
     * {@code agent_provider} claims, applies the default 30-second clock skew, and
     * does not restrict issuer or audience.
     *
     * @param token the serialized JWT string to parse
     * @return the parsed {@link AgentClaimsSet}
     * @throws NullPointerException      if token is null
     * @throws TokenValidationException  if validation fails
     * @since 1.0.0
     */
    public AgentClaimsSet parse(String token) {
        Objects.requireNonNull(token, "token must not be null");

        ValidationConfig defaultConfig = ValidationConfig.builder()
                .requiredClaims(DEFAULT_REQUIRED_AGENT_CLAIMS)
                .build();
        return parse(token, defaultConfig);
    }

    /**
     * Parses an OIDC-A agent token <strong>without</strong> signature verification
     * or any validation.
     *
     * <p><strong>WARNING: This method is UNSAFE and must never be used for
     * authorization decisions.</strong> It is intended solely for debugging,
     * logging, and diagnostic purposes.
     *
     * <p>The JWT payload is extracted without verifying the signature, checking
     * expiration, or validating any claims.
     *
     * @param token the serialized JWT string to parse
     * @return the parsed {@link AgentClaimsSet} (unverified)
     * @throws NullPointerException      if token is null
     * @throws TokenValidationException  if the token format is invalid
     * @since 1.0.0
     */
    public AgentClaimsSet parseWithoutValidation(String token) {
        Objects.requireNonNull(token, "token must not be null");

        LOG.warn("parseWithoutValidation called — signature NOT verified. "
                + "Do not use for authorization decisions.");

        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWTClaimsSet claimsSet = signedJWT.getJWTClaimsSet();
            return new AgentClaimsSet(claimsSet.toJSONObject());
        } catch (ParseException e) {
            throw new TokenValidationException("Invalid JWT format", "TOKEN-006", Map.of(), e);
        }
    }
}
