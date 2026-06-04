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

import java.time.Duration;
import java.util.Set;

/**
 * Configuration for JWT validation operations.
 *
 * @param expectedIssuers  trusted issuer identifiers; token {@code iss} must match one
 * @param expectedAudience expected audience ({@code aud}) claim value
 * @param requiredClaims   claim names that must be present in the token
 * @param clockSkew        allowable clock skew for expiration checks
 * @since 1.0.0
 */
public record ValidationConfig(
        Set<String> expectedIssuers,
        String expectedAudience,
        Set<String> requiredClaims,
        Duration clockSkew
) {

    /**
     * Compact constructor with defensive copies and defaults.
     *
     * @since 1.0.0
     */
    public ValidationConfig {
        expectedIssuers = expectedIssuers != null ? Set.copyOf(expectedIssuers) : Set.of();
        requiredClaims = requiredClaims != null ? Set.copyOf(requiredClaims) : Set.of();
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
     * Builder for {@link ValidationConfig}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private Set<String> expectedIssuers;
        private String expectedAudience;
        private Set<String> requiredClaims;
        private Duration clockSkew;

        private Builder() {}

        /**
         * Sets the trusted issuers.
         *
         * @param expectedIssuers the set of trusted issuer identifiers
         * @return this builder
         * @since 1.0.0
         */
        public Builder expectedIssuer(Set<String> expectedIssuers) {
            this.expectedIssuers = expectedIssuers;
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
         * Builds the {@link ValidationConfig}.
         *
         * @return a new {@link ValidationConfig}
         * @since 1.0.0
         */
        public ValidationConfig build() {
            return new ValidationConfig(expectedIssuers, expectedAudience, requiredClaims, clockSkew);
        }
    }
}
