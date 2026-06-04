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
 * A single step in a {@link DelegationChain}, representing one delegation hop.
 *
 * @param delegatorSubject who delegated (user sub or agent sub)
 * @param delegateSubject  who received delegation (agent sub)
 * @param grantedScopes    scopes this step grants (must be subset of parent)
 * @param constraints      time bounds, data classification, approval requirements
 * @param delegatedAt      when the delegation occurred
 * @param evidence         JWT signature or proof of this delegation
 * @since 1.0.0
 */
public record DelegationStep(
        String delegatorSubject,
        String delegateSubject,
        Set<String> grantedScopes,
        DelegationConstraints constraints,
        Instant delegatedAt,
        String evidence
) {

    /**
     * Compact constructor with validation and defensive copies.
     */
    public DelegationStep {
        Objects.requireNonNull(delegatorSubject, "delegatorSubject must not be null");
        Objects.requireNonNull(delegateSubject, "delegateSubject must not be null");
        grantedScopes = grantedScopes != null ? Set.copyOf(grantedScopes) : Set.of();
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
     * Builder for {@link DelegationStep}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String delegatorSubject;
        private String delegateSubject;
        private Set<String> grantedScopes;
        private DelegationConstraints constraints;
        private Instant delegatedAt;
        private String evidence;

        private Builder() {}

        /**
         * Sets the delegator subject.
         *
         * @param delegatorSubject who delegated
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegatorSubject(String delegatorSubject) {
            this.delegatorSubject = delegatorSubject;
            return this;
        }

        /**
         * Sets the delegate subject.
         *
         * @param delegateSubject who received delegation
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegateSubject(String delegateSubject) {
            this.delegateSubject = delegateSubject;
            return this;
        }

        /**
         * Sets the granted scopes.
         *
         * @param grantedScopes the scope set
         * @return this builder
         * @since 1.0.0
         */
        public Builder grantedScopes(Set<String> grantedScopes) {
            this.grantedScopes = grantedScopes;
            return this;
        }

        /**
         * Sets the delegation constraints.
         *
         * @param constraints the constraints
         * @return this builder
         * @since 1.0.0
         */
        public Builder constraints(DelegationConstraints constraints) {
            this.constraints = constraints;
            return this;
        }

        /**
         * Sets when the delegation occurred.
         *
         * @param delegatedAt the delegation timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegatedAt(Instant delegatedAt) {
            this.delegatedAt = delegatedAt;
            return this;
        }

        /**
         * Sets the delegation evidence.
         *
         * @param evidence JWT signature or proof
         * @return this builder
         * @since 1.0.0
         */
        public Builder evidence(String evidence) {
            this.evidence = evidence;
            return this;
        }

        /**
         * Builds the {@link DelegationStep}.
         *
         * @return a new {@link DelegationStep}
         * @since 1.0.0
         */
        public DelegationStep build() {
            return new DelegationStep(
                    delegatorSubject, delegateSubject, grantedScopes,
                    constraints, delegatedAt, evidence
            );
        }
    }
}
