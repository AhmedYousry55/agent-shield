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

import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationConstraints;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.util.Clock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Factory that converts a validated {@link AgentClaimsSet} into a fully
 * populated {@link AgentSecurityContext}.
 *
 * <p>This is the bridge between the token-parsing layer (JWT claims) and
 * the domain model used by authorization checks. It deserializes delegation
 * chains, attestations, and computes effective scopes.
 *
 * <p>Effective scope computation:
 * <ul>
 *   <li>If no delegation chain is present, effective scopes equal the
 *       agent's declared capabilities ({@code agent_capabilities} claim)</li>
 *   <li>If a delegation chain is present, effective scopes are the
 *       <strong>intersection</strong> of the last delegation step's
 *       granted scopes and the agent's capabilities — ensuring capabilities
 *       never exceed what was delegated</li>
 * </ul>
 *
 * @since 1.0.0
 */
public class AgentSecurityContextFactory {

    private final Clock clock;

    /**
     * Constructs a new AgentSecurityContextFactory.
     *
     * @param clock the clock for setting the {@code authenticatedAt} timestamp
     * @throws NullPointerException if clock is null
     * @since 1.0.0
     */
    public AgentSecurityContextFactory(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * Builds an {@link AgentSecurityContext} from the given validated claims.
     *
     * <p>Extracts the agent identity, delegation chain (if present),
     * attestation (if present), and computes the effective scopes.
     *
     * @param claims the validated agent claims set
     * @return a fully populated {@link AgentSecurityContext}
     * @throws NullPointerException if claims is null
     * @since 1.0.0
     */
    public AgentSecurityContext buildFromClaims(AgentClaimsSet claims) {
        Objects.requireNonNull(claims, "claims must not be null");

        AgentIdentity identity = claims.toAgentIdentity();
        Set<String> capabilities = claims.getAgentCapabilities();

        // Delegation chain
        DelegationChain delegationChain = claims.getDelegationChain()
                .map(raw -> deserializeDelegationChain(raw,
                        claims.getDelegationPurpose().orElse(null)))
                .orElse(null);

        // Attestation
        Attestation attestation = claims.getAgentAttestation()
                .map(this::deserializeAttestation)
                .orElse(null);

        // Effective scopes
        Set<String> effectiveScopes;
        if (delegationChain != null && !delegationChain.steps().isEmpty()) {
            Set<String> delegatedScopes = delegationChain.currentAgent().grantedScopes();
            effectiveScopes = new LinkedHashSet<>();
            for (String cap : capabilities) {
                if (delegatedScopes.contains(cap)) {
                    effectiveScopes.add(cap);
                }
            }
        } else {
            effectiveScopes = capabilities;
        }

        return AgentSecurityContext.builder()
                .identity(identity)
                .delegationChain(delegationChain)
                .attestation(attestation)
                .effectiveScopes(effectiveScopes)
                .authenticatedAt(clock.now())
                .tokenId(claims.getJwtId())
                .build();
    }

    /**
     * Deserializes a raw delegation chain from JWT claims.
     *
     * @param rawSteps the raw step list from the {@code delegation_chain} claim
     * @param purpose  the delegation purpose (may be null)
     * @return the deserialized {@link DelegationChain}
     * @since 1.0.0
     */
    private DelegationChain deserializeDelegationChain(List<Map<String, Object>> rawSteps,
                                                       String purpose) {
        List<DelegationStep> steps = new ArrayList<>(rawSteps.size());
        for (Map<String, Object> rawStep : rawSteps) {
            steps.add(deserializeDelegationStep(rawStep));
        }
        return DelegationChain.builder()
                .steps(steps)
                .delegationPurpose(purpose)
                .build();
    }

    /**
     * Deserializes a single delegation step from its raw map representation.
     *
     * @param raw the raw step map
     * @return the deserialized {@link DelegationStep}
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    private DelegationStep deserializeDelegationStep(Map<String, Object> raw) {
        DelegationStep.Builder builder = DelegationStep.builder()
                .delegatorSubject((String) raw.get("delegator"))
                .delegateSubject((String) raw.get("delegate"));

        Object scopes = raw.get("scopes");
        if (scopes instanceof List<?> scopeList) {
            builder.grantedScopes(new LinkedHashSet<>(
                    scopeList.stream().map(Object::toString).toList()));
        }

        Object constraints = raw.get("constraints");
        if (constraints instanceof Map<?, ?> constraintMap) {
            builder.constraints(deserializeConstraints((Map<String, Object>) constraintMap));
        }

        Object delegatedAt = raw.get("delegated_at");
        if (delegatedAt instanceof Number n) {
            builder.delegatedAt(Instant.ofEpochSecond(n.longValue()));
        }

        Object evidence = raw.get("evidence");
        if (evidence instanceof String s) {
            builder.evidence(s);
        }

        return builder.build();
    }

    /**
     * Deserializes delegation constraints from their raw map representation.
     *
     * @param raw the raw constraints map
     * @return the deserialized {@link DelegationConstraints}
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    private DelegationConstraints deserializeConstraints(Map<String, Object> raw) {
        DelegationConstraints.Builder builder = DelegationConstraints.builder();

        Object timeBound = raw.get("time_bound");
        if (timeBound instanceof String s) {
            builder.timeBound(s);
        }

        Object dataClassification = raw.get("data_classification");
        if (dataClassification instanceof List<?> list) {
            builder.dataClassification(new LinkedHashSet<>(
                    list.stream().map(Object::toString).toList()));
        }

        Object requiresApproval = raw.get("requires_approval");
        if (requiresApproval instanceof List<?> list) {
            builder.requiresApproval(new LinkedHashSet<>(
                    list.stream().map(Object::toString).toList()));
        }

        // Custom entries: everything not in the known keys
        Map<String, Object> custom = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : raw.entrySet()) {
            if (!"time_bound".equals(entry.getKey())
                    && !"data_classification".equals(entry.getKey())
                    && !"requires_approval".equals(entry.getKey())) {
                custom.put(entry.getKey(), entry.getValue());
            }
        }
        if (!custom.isEmpty()) {
            builder.custom(custom);
        }

        return builder.build();
    }

    /**
     * Deserializes an attestation from its raw map representation.
     *
     * @param raw the raw attestation map from the {@code agent_attestation} claim
     * @return the deserialized {@link Attestation}
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    private Attestation deserializeAttestation(Map<String, Object> raw) {
        Attestation.Builder builder = Attestation.builder()
                .format((String) raw.get("format"));

        Object token = raw.get("token");
        if (token instanceof String s) {
            builder.token(s);
        }

        Object trustLevel = raw.get("trust_level");
        if (trustLevel instanceof String s) {
            builder.trustLevel(TrustLevel.valueOf(s.toUpperCase()));
        }

        Object lastVerified = raw.get("last_verified");
        if (lastVerified instanceof Number n) {
            builder.lastVerified(Instant.ofEpochSecond(n.longValue()));
        }

        Object provider = raw.get("provider");
        if (provider instanceof String s) {
            builder.provider(s);
        }

        Object evidence = raw.get("evidence");
        if (evidence instanceof Map<?, ?> map) {
            builder.evidence((Map<String, Object>) map);
        }

        return builder.build();
    }
}
