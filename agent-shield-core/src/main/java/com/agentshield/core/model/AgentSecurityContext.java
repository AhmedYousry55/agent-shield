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
package com.agentshield.core.model;

import java.time.Instant;
import java.util.Objects;
import java.util.Set;

/**
 * Aggregated security context for an authenticated agent, combining identity,
 * delegation chain, attestation, and effective scopes.
 *
 * @param identity         the agent's identity
 * @param delegationChain  the delegation chain (may be null if no delegation)
 * @param attestation      the attestation (may be null if not attested)
 * @param effectiveScopes  intersection of all delegation scopes
 * @param authenticatedAt  when the agent was authenticated
 * @param tokenId          JWT {@code jti} for audit correlation
 * @since 1.0.0
 */
public record AgentSecurityContext(
        AgentIdentity identity,
        DelegationChain delegationChain,
        Attestation attestation,
        Set<String> effectiveScopes,
        Instant authenticatedAt,
        String tokenId
) {

    /**
     * Compact constructor with validation and defensive copy.
     */
    public AgentSecurityContext {
        Objects.requireNonNull(identity, "identity must not be null");
        effectiveScopes = effectiveScopes != null ? Set.copyOf(effectiveScopes) : Set.of();
    }

    /**
     * Checks whether this context includes a specific capability.
     *
     * @param capabilityId the capability ID to check (e.g. "email:read")
     * @return {@code true} if the agent has the specified capability
     * @since 1.0.0
     */
    public boolean hasCapability(String capabilityId) {
        return identity.capabilities().stream()
                .anyMatch(c -> c.id().equals(capabilityId));
    }

    /**
     * Checks whether this context includes a specific scope.
     *
     * @param scope the scope to check
     * @return {@code true} if the scope is in the effective scopes
     * @since 1.0.0
     */
    public boolean hasScope(String scope) {
        return effectiveScopes.contains(scope);
    }

    /**
     * Returns a new builder.
     *
     * @return a new {@link Builder}
     * @since 1.0.0
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link AgentSecurityContext}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private AgentIdentity identity;
        private DelegationChain delegationChain;
        private Attestation attestation;
        private Set<String> effectiveScopes;
        private Instant authenticatedAt;
        private String tokenId;

        private Builder() {}

        /**
         * Sets the agent identity.
         *
         * @param identity the identity
         * @return this builder
         * @since 1.0.0
         */
        public Builder identity(AgentIdentity identity) {
            this.identity = identity;
            return this;
        }

        /**
         * Sets the delegation chain.
         *
         * @param delegationChain the delegation chain
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegationChain(DelegationChain delegationChain) {
            this.delegationChain = delegationChain;
            return this;
        }

        /**
         * Sets the attestation.
         *
         * @param attestation the attestation
         * @return this builder
         * @since 1.0.0
         */
        public Builder attestation(Attestation attestation) {
            this.attestation = attestation;
            return this;
        }

        /**
         * Sets the effective scopes.
         *
         * @param effectiveScopes the scope set
         * @return this builder
         * @since 1.0.0
         */
        public Builder effectiveScopes(Set<String> effectiveScopes) {
            this.effectiveScopes = effectiveScopes;
            return this;
        }

        /**
         * Sets when the agent was authenticated.
         *
         * @param authenticatedAt authentication timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder authenticatedAt(Instant authenticatedAt) {
            this.authenticatedAt = authenticatedAt;
            return this;
        }

        /**
         * Sets the token ID for audit correlation.
         *
         * @param tokenId the JWT jti
         * @return this builder
         * @since 1.0.0
         */
        public Builder tokenId(String tokenId) {
            this.tokenId = tokenId;
            return this;
        }

        /**
         * Builds the {@link AgentSecurityContext}.
         *
         * @return a new {@link AgentSecurityContext}
         * @since 1.0.0
         */
        public AgentSecurityContext build() {
            return new AgentSecurityContext(
                    identity, delegationChain, attestation,
                    effectiveScopes, authenticatedAt, tokenId
            );
        }
    }
}
