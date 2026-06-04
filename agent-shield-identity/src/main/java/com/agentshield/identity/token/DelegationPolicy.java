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

import java.util.Set;

/**
 * Policy constraints for delegation chain validation.
 *
 * <p>Used by {@link ValidationPolicy} to configure how delegation chains
 * are validated during token authentication.
 *
 * @param maxDepth          maximum allowed delegation chain depth (default 5)
 * @param requireEvidence   whether each delegation step must include evidence (default false)
 * @param allowedDelegators subjects allowed to appear as delegators; empty means allow all
 * @since 1.0.0
 */
public record DelegationPolicy(
        int maxDepth,
        boolean requireEvidence,
        Set<String> allowedDelegators
) {

    /**
     * Compact constructor with defensive copy and defaults.
     *
     * @since 1.0.0
     */
    public DelegationPolicy {
        if (maxDepth <= 0) {
            maxDepth = 5;
        }
        allowedDelegators = allowedDelegators != null ? Set.copyOf(allowedDelegators) : Set.of();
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
     * Builder for {@link DelegationPolicy}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private int maxDepth = 5;
        private boolean requireEvidence = false;
        private Set<String> allowedDelegators;

        private Builder() {}

        /**
         * Sets the maximum delegation chain depth.
         *
         * @param maxDepth the maximum depth (must be positive)
         * @return this builder
         * @since 1.0.0
         */
        public Builder maxDepth(int maxDepth) {
            this.maxDepth = maxDepth;
            return this;
        }

        /**
         * Sets whether evidence is required on each delegation step.
         *
         * @param requireEvidence true to require evidence
         * @return this builder
         * @since 1.0.0
         */
        public Builder requireEvidence(boolean requireEvidence) {
            this.requireEvidence = requireEvidence;
            return this;
        }

        /**
         * Sets the subjects allowed to appear as delegators.
         *
         * @param allowedDelegators the set of allowed delegator subjects; empty means allow all
         * @return this builder
         * @since 1.0.0
         */
        public Builder allowedDelegators(Set<String> allowedDelegators) {
            this.allowedDelegators = allowedDelegators;
            return this;
        }

        /**
         * Builds the {@link DelegationPolicy}.
         *
         * @return a new {@link DelegationPolicy}
         * @since 1.0.0
         */
        public DelegationPolicy build() {
            return new DelegationPolicy(maxDepth, requireEvidence, allowedDelegators);
        }
    }
}
