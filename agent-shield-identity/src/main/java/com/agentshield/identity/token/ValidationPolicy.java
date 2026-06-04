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

import com.agentshield.core.model.TrustLevel;

import java.time.Duration;
import java.util.Set;

/**
 * Policy governing how agent tokens are validated by {@link AgentTokenValidator}.
 *
 * <p>Encapsulates all the constraints a resource server wants to enforce
 * when authenticating an incoming OIDC-A agent token: trusted issuers,
 * expected audience, required claims, attestation requirements, delegation
 * policy, and clock skew tolerance.
 *
 * @param trustedIssuers     issuer identifiers that are trusted; empty means no issuer restriction
 * @param expectedAudience   expected audience ({@code aud}) claim value; null means no audience check
 * @param requiredClaims     claim names that must be present (default: {@code agent_type}, {@code agent_provider})
 * @param requireAttestation whether attestation must be present and valid (default: false)
 * @param minimumTrustLevel  minimum acceptable trust level (default: {@link TrustLevel#SELF_DECLARED})
 * @param delegationPolicy   delegation chain constraints (null means no delegation validation)
 * @param clockSkew          allowable clock skew for expiration checks (default: 30 seconds)
 * @since 1.0.0
 */
public record ValidationPolicy(
        Set<String> trustedIssuers,
        String expectedAudience,
        Set<String> requiredClaims,
        boolean requireAttestation,
        TrustLevel minimumTrustLevel,
        DelegationPolicy delegationPolicy,
        Duration clockSkew
) {

    private static final Set<String> DEFAULT_REQUIRED_CLAIMS =
            Set.of("agent_type", "agent_provider");

    /**
     * Compact constructor with defensive copies and defaults.
     *
     * @since 1.0.0
     */
    public ValidationPolicy {
        trustedIssuers = trustedIssuers != null ? Set.copyOf(trustedIssuers) : Set.of();
        requiredClaims = requiredClaims != null ? Set.copyOf(requiredClaims) : DEFAULT_REQUIRED_CLAIMS;
        minimumTrustLevel = minimumTrustLevel != null ? minimumTrustLevel : TrustLevel.SELF_DECLARED;
        clockSkew = clockSkew != null ? clockSkew : Duration.ofSeconds(30);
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
     * Builder for {@link ValidationPolicy}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private Set<String> trustedIssuers;
        private String expectedAudience;
        private Set<String> requiredClaims;
        private boolean requireAttestation = false;
        private TrustLevel minimumTrustLevel;
        private DelegationPolicy delegationPolicy;
        private Duration clockSkew;

        private Builder() {}

        /**
         * Sets the trusted issuers.
         *
         * @param trustedIssuers the set of trusted issuer identifiers
         * @return this builder
         * @since 1.0.0
         */
        public Builder trustedIssuers(Set<String> trustedIssuers) {
            this.trustedIssuers = trustedIssuers;
            return this;
        }

        /**
         * Sets the expected audience.
         *
         * @param expectedAudience the expected audience claim value
         * @return this builder
         * @since 1.0.0
         */
        public Builder expectedAudience(String expectedAudience) {
            this.expectedAudience = expectedAudience;
            return this;
        }

        /**
         * Sets the required claims.
         *
         * @param requiredClaims the set of required claim names
         * @return this builder
         * @since 1.0.0
         */
        public Builder requiredClaims(Set<String> requiredClaims) {
            this.requiredClaims = requiredClaims;
            return this;
        }

        /**
         * Sets whether attestation is required.
         *
         * @param requireAttestation true to require attestation
         * @return this builder
         * @since 1.0.0
         */
        public Builder requireAttestation(boolean requireAttestation) {
            this.requireAttestation = requireAttestation;
            return this;
        }

        /**
         * Sets the minimum acceptable trust level.
         *
         * @param minimumTrustLevel the minimum trust level
         * @return this builder
         * @since 1.0.0
         */
        public Builder minimumTrustLevel(TrustLevel minimumTrustLevel) {
            this.minimumTrustLevel = minimumTrustLevel;
            return this;
        }

        /**
         * Sets the delegation policy.
         *
         * @param delegationPolicy the delegation chain constraints
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegationPolicy(DelegationPolicy delegationPolicy) {
            this.delegationPolicy = delegationPolicy;
            return this;
        }

        /**
         * Sets the clock skew tolerance.
         *
         * @param clockSkew the allowable clock skew duration
         * @return this builder
         * @since 1.0.0
         */
        public Builder clockSkew(Duration clockSkew) {
            this.clockSkew = clockSkew;
            return this;
        }

        /**
         * Builds the {@link ValidationPolicy}.
         *
         * @return a new {@link ValidationPolicy}
         * @since 1.0.0
         */
        public ValidationPolicy build() {
            return new ValidationPolicy(
                    trustedIssuers, expectedAudience, requiredClaims,
                    requireAttestation, minimumTrustLevel, delegationPolicy, clockSkew
            );
        }
    }
}
