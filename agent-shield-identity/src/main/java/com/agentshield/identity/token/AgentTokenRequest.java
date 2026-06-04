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
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.spi.SigningConfig;

import java.time.Instant;
import java.util.Objects;

/**
 * Request object for building an OIDC-A agent token.
 *
 * <p>{@code delegationChain} and {@code attestation} are optional per the OIDC-A spec.
 *
 * @param identity        the agent identity containing OIDC-A claims
 * @param issuer          the token issuer ({@code iss})
 * @param audience        the token audience ({@code aud})
 * @param expiry          the token expiration time ({@code exp})
 * @param delegationChain the delegation chain (nullable)
 * @param attestation     the attestation (nullable)
 * @param signingConfig   the signing configuration
 * @since 1.0.0
 */
public record AgentTokenRequest(
        AgentIdentity identity,
        String issuer,
        String audience,
        Instant expiry,
        DelegationChain delegationChain,
        Attestation attestation,
        SigningConfig signingConfig
) {

    /**
     * Compact constructor with validation.
     *
     * @since 1.0.0
     */
    public AgentTokenRequest {
        Objects.requireNonNull(identity, "identity must not be null");
        Objects.requireNonNull(issuer, "issuer must not be null");
        Objects.requireNonNull(audience, "audience must not be null");
        Objects.requireNonNull(expiry, "expiry must not be null");
        Objects.requireNonNull(signingConfig, "signingConfig must not be null");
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
     * Builder for {@link AgentTokenRequest}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private AgentIdentity identity;
        private String issuer;
        private String audience;
        private Instant expiry;
        private DelegationChain delegationChain;
        private Attestation attestation;
        private SigningConfig signingConfig;

        private Builder() {}

        /**
         * Sets the agent identity.
         *
         * @param identity the agent identity
         * @return this builder
         * @since 1.0.0
         */
        public Builder identity(AgentIdentity identity) {
            this.identity = identity;
            return this;
        }

        /**
         * Sets the token issuer.
         *
         * @param issuer the issuer identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        /**
         * Sets the token audience.
         *
         * @param audience the audience identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder audience(String audience) {
            this.audience = audience;
            return this;
        }

        /**
         * Sets the token expiry time.
         *
         * @param expiry the expiration instant
         * @return this builder
         * @since 1.0.0
         */
        public Builder expiry(Instant expiry) {
            this.expiry = expiry;
            return this;
        }

        /**
         * Sets the delegation chain.
         *
         * @param delegationChain the delegation chain (nullable)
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
         * @param attestation the attestation (nullable)
         * @return this builder
         * @since 1.0.0
         */
        public Builder attestation(Attestation attestation) {
            this.attestation = attestation;
            return this;
        }

        /**
         * Sets the signing configuration.
         *
         * @param signingConfig the signing config
         * @return this builder
         * @since 1.0.0
         */
        public Builder signingConfig(SigningConfig signingConfig) {
            this.signingConfig = signingConfig;
            return this;
        }

        /**
         * Builds the {@link AgentTokenRequest}.
         *
         * @return a new {@link AgentTokenRequest}
         * @since 1.0.0
         */
        public AgentTokenRequest build() {
            return new AgentTokenRequest(
                    identity, issuer, audience, expiry,
                    delegationChain, attestation, signingConfig
            );
        }
    }
}
