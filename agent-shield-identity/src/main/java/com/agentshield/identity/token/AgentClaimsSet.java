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
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Capability;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Typed wrapper over the raw claims map returned by
 * {@link com.agentshield.identity.provider.NimbusTokenProvider#parseAndValidateJwt}.
 *
 * <p>Provides strongly-typed accessors for standard OIDC claims and OIDC-A
 * agent-specific claims, as well as a {@link #toAgentIdentity()} conversion
 * method that bridges to the core domain model.
 *
 * <p>Stores a defensive (unmodifiable) copy of the raw claims map.
 *
 * @since 1.0.0
 */
public class AgentClaimsSet {

    private final Map<String, Object> rawClaims;

    /**
     * Creates a new {@code AgentClaimsSet} from the given raw claims map.
     *
     * @param rawClaims the claims map (typically from {@code JWTClaimsSet.toJSONObject()})
     * @throws NullPointerException if rawClaims is null
     * @since 1.0.0
     */
    public AgentClaimsSet(Map<String, Object> rawClaims) {
        Objects.requireNonNull(rawClaims, "rawClaims must not be null");
        this.rawClaims = Map.copyOf(rawClaims);
    }

    // ---- Standard OIDC Getters ----

    /**
     * Returns the issuer ({@code iss}) claim.
     *
     * @return the issuer, or {@code null} if absent
     * @since 1.0.0
     */
    public String getIssuer() {
        return getString("iss");
    }

    /**
     * Returns the subject ({@code sub}) claim.
     *
     * @return the subject, or {@code null} if absent
     * @since 1.0.0
     */
    public String getSubject() {
        return getString("sub");
    }

    /**
     * Returns the audience ({@code aud}) claim.
     *
     * <p>Nimbus may serialize the audience as a single string or as a
     * {@code List<String>}. This method returns the single string, or
     * the first element of the list.
     *
     * @return the audience string, or {@code null} if absent
     * @since 1.0.0
     */
    public String getAudience() {
        Object value = rawClaims.get("aud");
        if (value instanceof String s) {
            return s;
        } else if (value instanceof List<?> list && !list.isEmpty()) {
            return list.get(0).toString();
        }
        return null;
    }

    /**
     * Returns the expiration time ({@code exp}) claim as an {@link Instant}.
     *
     * @return the expiration instant, or {@code null} if absent
     * @since 1.0.0
     */
    public Instant getExpirationTime() {
        return getInstant("exp");
    }

    /**
     * Returns the issued-at ({@code iat}) claim as an {@link Instant}.
     *
     * @return the issued-at instant, or {@code null} if absent
     * @since 1.0.0
     */
    public Instant getIssuedAt() {
        return getInstant("iat");
    }

    /**
     * Returns the JWT ID ({@code jti}) claim.
     *
     * @return the JWT ID, or {@code null} if absent
     * @since 1.0.0
     */
    public String getJwtId() {
        return getString("jti");
    }

    // ---- OIDC-A Agent Identity Getters ----

    /**
     * Returns the agent type ({@code agent_type}) claim.
     *
     * @return the {@link AgentType}, or {@code null} if absent
     * @since 1.0.0
     */
    public AgentType getAgentType() {
        String value = getString("agent_type");
        return value != null ? AgentType.fromClaimValue(value) : null;
    }

    /**
     * Returns the agent model ({@code agent_model}) claim.
     *
     * @return the agent model, or {@code null} if absent
     * @since 1.0.0
     */
    public String getAgentModel() {
        return getString("agent_model");
    }

    /**
     * Returns the agent version ({@code agent_version}) claim.
     *
     * @return the agent version, or {@code null} if absent
     * @since 1.0.0
     */
    public String getAgentVersion() {
        return getString("agent_version");
    }

    /**
     * Returns the agent provider ({@code agent_provider}) claim.
     *
     * @return the agent provider, or {@code null} if absent
     * @since 1.0.0
     */
    public String getAgentProvider() {
        return getString("agent_provider");
    }

    /**
     * Returns the agent instance ID ({@code agent_instance_id}) claim.
     *
     * @return the agent instance ID, or {@code null} if absent
     * @since 1.0.0
     */
    public String getAgentInstanceId() {
        return getString("agent_instance_id");
    }

    /**
     * Returns the agent context ID ({@code agent_context_id}) claim.
     *
     * @return an {@link Optional} containing the context ID, or empty if absent
     * @since 1.0.0
     */
    public Optional<String> getAgentContextId() {
        return getOptionalString("agent_context_id");
    }

    // ---- Delegation Getters ----

    /**
     * Returns the delegator subject ({@code delegator_sub}) claim.
     *
     * @return an {@link Optional} containing the delegator subject, or empty if absent
     * @since 1.0.0
     */
    public Optional<String> getDelegatorSubject() {
        return getOptionalString("delegator_sub");
    }

    /**
     * Returns the delegation chain ({@code delegation_chain}) claim as raw JSON.
     *
     * @return an {@link Optional} containing the delegation chain steps, or empty if absent
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    public Optional<List<Map<String, Object>>> getDelegationChain() {
        Object value = rawClaims.get("delegation_chain");
        if (value instanceof List<?> list) {
            return Optional.of((List<Map<String, Object>>) list);
        }
        return Optional.empty();
    }

    /**
     * Returns the delegation purpose ({@code delegation_purpose}) claim.
     *
     * @return an {@link Optional} containing the delegation purpose, or empty if absent
     * @since 1.0.0
     */
    public Optional<String> getDelegationPurpose() {
        return getOptionalString("delegation_purpose");
    }

    // ---- Attestation & Capabilities Getters ----

    /**
     * Returns the agent attestation ({@code agent_attestation}) claim as raw JSON.
     *
     * @return an {@link Optional} containing the attestation map, or empty if absent
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    public Optional<Map<String, Object>> getAgentAttestation() {
        Object value = rawClaims.get("agent_attestation");
        if (value instanceof Map<?, ?> map) {
            return Optional.of((Map<String, Object>) map);
        }
        return Optional.empty();
    }

    /**
     * Returns the agent capabilities ({@code agent_capabilities}) claim.
     *
     * @return a set of capability strings, or an empty set if absent
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    public Set<String> getAgentCapabilities() {
        Object value = rawClaims.get("agent_capabilities");
        if (value instanceof List<?> list) {
            return list.stream()
                    .map(Object::toString)
                    .collect(Collectors.toUnmodifiableSet());
        }
        return Set.of();
    }

    // ---- Conversion & Utility Methods ----

    /**
     * Converts this claims set to an {@link AgentIdentity} domain object.
     *
     * <p>Maps standard OIDC and OIDC-A claims to the corresponding
     * {@link AgentIdentity} fields. Each capability string is converted
     * to a {@link Capability} with an empty description and no constraints.
     *
     * @return the {@link AgentIdentity} built from this claims set
     * @since 1.0.0
     */
    public AgentIdentity toAgentIdentity() {
        Set<Capability> capabilities = getAgentCapabilities().stream()
                .map(id -> new Capability(id, "", Set.of()))
                .collect(Collectors.toSet());

        return AgentIdentity.builder()
                .subject(getSubject())
                .agentType(getAgentType())
                .agentModel(getAgentModel())
                .agentVersion(getAgentVersion())
                .agentProvider(getAgentProvider())
                .agentInstanceId(getAgentInstanceId())
                .agentContextId(getAgentContextId().orElse(null))
                .capabilities(capabilities)
                .issuedAt(getIssuedAt())
                .expiresAt(getExpirationTime())
                .build();
    }

    /**
     * Checks whether the required OIDC-A agent claims are present.
     *
     * @return {@code true} if both {@code agent_type} and {@code agent_provider} are non-null
     * @since 1.0.0
     */
    public boolean hasRequiredAgentClaims() {
        return rawClaims.get("agent_type") != null
                && rawClaims.get("agent_provider") != null;
    }

    /**
     * Returns the raw claims map (unmodifiable defensive copy).
     *
     * @return the raw claims map
     * @since 1.0.0
     */
    public Map<String, Object> getRawClaims() {
        return rawClaims;
    }

    // ---- Private Helpers ----

    private String getString(String claim) {
        Object value = rawClaims.get(claim);
        return value instanceof String s ? s : null;
    }

    private Optional<String> getOptionalString(String claim) {
        return Optional.ofNullable(getString(claim));
    }

    private Instant getInstant(String claim) {
        Object value = rawClaims.get(claim);
        if (value instanceof Number n) {
            return Instant.ofEpochSecond(n.longValue());
        }
        return null;
    }
}
