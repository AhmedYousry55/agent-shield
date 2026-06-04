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

import java.util.Map;
import java.util.Set;

/**
 * Constraints applied to a delegation step — time bounds, data classification,
 * approval requirements, and custom extensions.
 *
 * @param timeBound          time constraint (e.g. "business_hours", "30_minutes", "session")
 * @param dataClassification allowed data classifications (e.g. "public", "internal")
 * @param requiresApproval   actions requiring human approval (e.g. "financial", "personnel")
 * @param custom             extension point for additional constraints
 * @since 1.0.0
 */
public record DelegationConstraints(
        String timeBound,
        Set<String> dataClassification,
        Set<String> requiresApproval,
        Map<String, Object> custom
) {

    /**
     * Compact constructor with defensive copies.
     */
    public DelegationConstraints {
        dataClassification = dataClassification != null ? Set.copyOf(dataClassification) : Set.of();
        requiresApproval = requiresApproval != null ? Set.copyOf(requiresApproval) : Set.of();
        custom = custom != null ? Map.copyOf(custom) : Map.of();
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
     * Builder for {@link DelegationConstraints}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String timeBound;
        private Set<String> dataClassification;
        private Set<String> requiresApproval;
        private Map<String, Object> custom;

        private Builder() {}

        /**
         * Sets the time bound constraint.
         *
         * @param timeBound the time bound
         * @return this builder
         * @since 1.0.0
         */
        public Builder timeBound(String timeBound) {
            this.timeBound = timeBound;
            return this;
        }

        /**
         * Sets the allowed data classifications.
         *
         * @param dataClassification the data classification set
         * @return this builder
         * @since 1.0.0
         */
        public Builder dataClassification(Set<String> dataClassification) {
            this.dataClassification = dataClassification;
            return this;
        }

        /**
         * Sets the actions requiring human approval.
         *
         * @param requiresApproval the approval-required action set
         * @return this builder
         * @since 1.0.0
         */
        public Builder requiresApproval(Set<String> requiresApproval) {
            this.requiresApproval = requiresApproval;
            return this;
        }

        /**
         * Sets custom constraints.
         *
         * @param custom the custom constraint map
         * @return this builder
         * @since 1.0.0
         */
        public Builder custom(Map<String, Object> custom) {
            this.custom = custom;
            return this;
        }

        /**
         * Builds the {@link DelegationConstraints}.
         *
         * @return a new {@link DelegationConstraints}
         * @since 1.0.0
         */
        public DelegationConstraints build() {
            return new DelegationConstraints(timeBound, dataClassification, requiresApproval, custom);
        }
    }
}
