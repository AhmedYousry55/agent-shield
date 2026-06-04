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
import java.util.Map;
import java.util.Objects;

/**
 * Attestation proving an agent's identity and integrity.
 *
 * <p>Maps to the {@code agent_attestation} OIDC-A claim.
 *
 * @param format       the attestation format (e.g. "eat+jwt" — Entity Attestation Token)
 * @param token        the signed attestation JWT
 * @param trustLevel   the trust level of this attestation
 * @param lastVerified when this attestation was last verified
 * @param provider     who issued the attestation
 * @param evidence     additional attestation evidence
 * @since 1.0.0
 */
public record Attestation(
        String format,
        String token,
        TrustLevel trustLevel,
        Instant lastVerified,
        String provider,
        Map<String, Object> evidence
) {

    /**
     * Compact constructor with validation and defensive copy.
     */
    public Attestation {
        Objects.requireNonNull(format, "format must not be null");
        Objects.requireNonNull(trustLevel, "trustLevel must not be null");
        evidence = evidence != null ? Map.copyOf(evidence) : Map.of();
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
     * Builder for {@link Attestation}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String format;
        private String token;
        private TrustLevel trustLevel;
        private Instant lastVerified;
        private String provider;
        private Map<String, Object> evidence;

        private Builder() {}

        /**
         * Sets the attestation format.
         *
         * @param format the format (e.g. "eat+jwt")
         * @return this builder
         * @since 1.0.0
         */
        public Builder format(String format) {
            this.format = format;
            return this;
        }

        /**
         * Sets the attestation token.
         *
         * @param token the signed JWT
         * @return this builder
         * @since 1.0.0
         */
        public Builder token(String token) {
            this.token = token;
            return this;
        }

        /**
         * Sets the trust level.
         *
         * @param trustLevel the trust level
         * @return this builder
         * @since 1.0.0
         */
        public Builder trustLevel(TrustLevel trustLevel) {
            this.trustLevel = trustLevel;
            return this;
        }

        /**
         * Sets when the attestation was last verified.
         *
         * @param lastVerified the verification timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder lastVerified(Instant lastVerified) {
            this.lastVerified = lastVerified;
            return this;
        }

        /**
         * Sets the attestation provider.
         *
         * @param provider who issued the attestation
         * @return this builder
         * @since 1.0.0
         */
        public Builder provider(String provider) {
            this.provider = provider;
            return this;
        }

        /**
         * Sets additional attestation evidence.
         *
         * @param evidence evidence map
         * @return this builder
         * @since 1.0.0
         */
        public Builder evidence(Map<String, Object> evidence) {
            this.evidence = evidence;
            return this;
        }

        /**
         * Builds the {@link Attestation}.
         *
         * @return a new {@link Attestation}
         * @since 1.0.0
         */
        public Attestation build() {
            return new Attestation(format, token, trustLevel, lastVerified, provider, evidence);
        }
    }
}
