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

import com.agentshield.core.exception.AgentShieldException;
import com.agentshield.core.exception.InsufficientCapabilityException;
import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.Capability;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationConstraints;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.spi.KeyProvider;
import com.agentshield.core.spi.TokenProvider;
import com.agentshield.core.util.Clock;
import com.agentshield.core.util.IdGenerator;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Builds OIDC-A compliant agent JWTs.
 *
 * <p>Provides two token-building methods:
 * <ul>
 *   <li>{@link #buildAgentToken(AgentTokenRequest)} — standard agent tokens with full OIDC-A claims</li>
 *   <li>{@link #buildEphemeralToken(EphemeralTokenRequest)} — short-lived scoped tokens</li>
 * </ul>
 *
 * <p>Delegates all JWT signing to the injected {@link TokenProvider}.
 *
 * @since 1.0.0
 */
public class AgentTokenBuilder {

    private static final Duration MIN_EPHEMERAL_TTL = Duration.ofSeconds(10);
    private static final Duration MAX_EPHEMERAL_TTL = Duration.ofMinutes(5);

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;
    private final Clock clock;
    private final IdGenerator idGenerator;

    /**
     * Constructs a new AgentTokenBuilder.
     *
     * @param tokenProvider the token provider for JWT signing
     * @param keyProvider   the key provider for cryptographic keys
     * @param clock         the clock for timestamp generation
     * @param idGenerator   the ID generator for JWT IDs
     * @throws NullPointerException if any parameter is null
     * @since 1.0.0
     */
    public AgentTokenBuilder(TokenProvider tokenProvider, KeyProvider keyProvider,
                             Clock clock, IdGenerator idGenerator) {
        this.tokenProvider = Objects.requireNonNull(tokenProvider, "tokenProvider must not be null");
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.idGenerator = Objects.requireNonNull(idGenerator, "idGenerator must not be null");
    }

    /**
     * Builds a standard OIDC-A agent token.
     *
     * <p>The resulting JWT contains standard OIDC claims ({@code iss}, {@code sub},
     * {@code aud}, {@code iat}, {@code exp}, {@code jti}) plus OIDC-A agent identity
     * claims. Delegation and attestation claims are included only when provided.
     *
     * @param request the agent token request
     * @return the serialized signed JWT string
     * @throws NullPointerException if request is null
     * @throws AgentShieldException if signing fails
     * @since 1.0.0
     */
    public String buildAgentToken(AgentTokenRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        AgentIdentity identity = request.identity();
        Map<String, Object> claims = new LinkedHashMap<>();

        // Standard OIDC claims
        claims.put("iss", request.issuer());
        claims.put("sub", identity.subject());
        claims.put("aud", request.audience());
        claims.put("iat", clock.now().getEpochSecond());
        claims.put("exp", request.expiry().getEpochSecond());
        claims.put("jti", idGenerator.generateId());

        // OIDC-A agent identity claims
        claims.put("agent_type", identity.agentType().toClaimValue());
        claims.put("agent_model", identity.agentModel());
        claims.put("agent_version", identity.agentVersion());
        claims.put("agent_provider", identity.agentProvider());
        claims.put("agent_instance_id", identity.agentInstanceId());
        if (identity.agentContextId() != null) {
            claims.put("agent_context_id", identity.agentContextId());
        }

        // Delegation claims
        if (request.delegationChain() != null) {
            DelegationChain chain = request.delegationChain();
            claims.put("delegator_sub", chain.originalDelegator().delegatorSubject());
            claims.put("delegation_chain", serializeDelegationChain(chain));
            claims.put("delegation_purpose", chain.delegationPurpose());
        }

        // Attestation claims
        if (request.attestation() != null) {
            claims.put("agent_attestation", serializeAttestation(request.attestation()));
        }

        // Capability claims
        if (!identity.capabilities().isEmpty()) {
            claims.put("agent_capabilities",
                    identity.capabilities().stream().map(Capability::id).toList());
        }

        return tokenProvider.createSignedJwt(claims, request.signingConfig());
    }

    /**
     * Builds a short-lived, scoped ephemeral token.
     *
     * <p>Validates that the TTL is between 10 seconds and 5 minutes, and that
     * the requested scopes are a subset of the parent context's effective scopes.
     *
     * @param request the ephemeral token request
     * @return the serialized signed JWT string
     * @throws NullPointerException              if request is null
     * @throws AgentShieldException              if TTL is outside the allowed range
     * @throws InsufficientCapabilityException   if requested scopes exceed the parent's scopes
     * @since 1.0.0
     */
    public String buildEphemeralToken(EphemeralTokenRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        // Validate TTL range
        if (request.ttl().compareTo(MIN_EPHEMERAL_TTL) < 0
                || request.ttl().compareTo(MAX_EPHEMERAL_TTL) > 0) {
            throw new AgentShieldException(
                    "Ephemeral token TTL must be between 10 seconds and 5 minutes, got: " + request.ttl(),
                    "TOKEN-030",
                    Map.of("ttl", request.ttl().toString(),
                           "minTtl", MIN_EPHEMERAL_TTL.toString(),
                           "maxTtl", MAX_EPHEMERAL_TTL.toString()));
        }

        // Validate scope subset
        Set<String> effectiveScopes = request.parentContext().effectiveScopes();
        for (String scope : request.scopes()) {
            if (!effectiveScopes.contains(scope)) {
                throw InsufficientCapabilityException.missingScope(scope);
            }
        }

        AgentSecurityContext parentContext = request.parentContext();
        AgentIdentity identity = parentContext.identity();
        Instant now = clock.now();

        Map<String, Object> claims = new LinkedHashMap<>();

        // Standard OIDC claims
        claims.put("iss", identity.agentProvider());
        claims.put("sub", identity.subject());
        claims.put("aud", request.targetResource());
        claims.put("iat", now.getEpochSecond());
        claims.put("exp", now.plus(request.ttl()).getEpochSecond());
        claims.put("jti", idGenerator.generateId());

        // OIDC-A agent identity claims (subset for ephemeral)
        claims.put("agent_type", identity.agentType().toClaimValue());
        claims.put("agent_provider", identity.agentProvider());
        claims.put("agent_instance_id", identity.agentInstanceId());

        // Ephemeral-specific claims
        claims.put("target_resource", request.targetResource());
        claims.put("ephemeral", true);
        claims.put("parent_jti", parentContext.tokenId());
        claims.put("agent_capabilities", List.copyOf(request.scopes()));

        return tokenProvider.createSignedJwt(claims, request.signingConfig());
    }

    /**
     * Serializes a delegation chain to a list of maps for JWT embedding.
     *
     * @param chain the delegation chain
     * @return the serialized delegation chain
     * @since 1.0.0
     */
    private List<Map<String, Object>> serializeDelegationChain(DelegationChain chain) {
        List<Map<String, Object>> result = new ArrayList<>(chain.steps().size());
        for (DelegationStep step : chain.steps()) {
            Map<String, Object> stepMap = new LinkedHashMap<>();
            stepMap.put("delegator", step.delegatorSubject());
            stepMap.put("delegate", step.delegateSubject());
            stepMap.put("scopes", List.copyOf(step.grantedScopes()));
            if (step.constraints() != null) {
                stepMap.put("constraints", serializeConstraints(step.constraints()));
            }
            if (step.delegatedAt() != null) {
                stepMap.put("delegated_at", step.delegatedAt().getEpochSecond());
            }
            if (step.evidence() != null) {
                stepMap.put("evidence", step.evidence());
            }
            result.add(stepMap);
        }
        return result;
    }

    /**
     * Serializes delegation constraints to a map for JWT embedding.
     *
     * @param constraints the delegation constraints
     * @return the serialized constraints map
     * @since 1.0.0
     */
    private Map<String, Object> serializeConstraints(DelegationConstraints constraints) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (constraints.timeBound() != null) {
            map.put("time_bound", constraints.timeBound());
        }
        if (!constraints.dataClassification().isEmpty()) {
            map.put("data_classification", List.copyOf(constraints.dataClassification()));
        }
        if (!constraints.requiresApproval().isEmpty()) {
            map.put("requires_approval", List.copyOf(constraints.requiresApproval()));
        }
        map.putAll(constraints.custom());
        return map;
    }

    /**
     * Serializes an attestation to a map for JWT embedding.
     *
     * @param attestation the attestation
     * @return the serialized attestation map
     * @since 1.0.0
     */
    private Map<String, Object> serializeAttestation(Attestation attestation) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("format", attestation.format());
        if (attestation.token() != null) {
            map.put("token", attestation.token());
        }
        map.put("trust_level", attestation.trustLevel().name().toLowerCase());
        if (attestation.lastVerified() != null) {
            map.put("last_verified", attestation.lastVerified().getEpochSecond());
        }
        if (attestation.provider() != null) {
            map.put("provider", attestation.provider());
        }
        if (!attestation.evidence().isEmpty()) {
            map.put("evidence", attestation.evidence());
        }
        return map;
    }
}
