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
import java.util.List;
import java.util.Objects;

/**
 * An ordered chain of delegation steps from the original delegator to the current agent.
 *
 * <p>Step 0 is the original delegator; step N is the current agent.
 *
 * @param steps             ordered delegation steps
 * @param delegationPurpose human-readable purpose of this delegation
 * @param chainCreatedAt    when the chain was created
 * @param chainExpiresAt    when the chain expires
 * @param maxDepth          policy: maximum number of delegation hops allowed
 * @since 1.0.0
 */
public record DelegationChain(
        List<DelegationStep> steps,
        String delegationPurpose,
        Instant chainCreatedAt,
        Instant chainExpiresAt,
        int maxDepth
) {

    /**
     * Compact constructor with validation and defensive copy.
     */
    public DelegationChain {
        Objects.requireNonNull(steps, "steps must not be null");
        steps = List.copyOf(steps);
    }

    /**
     * Returns the original delegator (first step in the chain).
     *
     * @return the first {@link DelegationStep}
     * @throws java.util.NoSuchElementException if the chain is empty
     * @since 1.0.0
     */
    public DelegationStep originalDelegator() {
        return steps.getFirst();
    }

    /**
     * Returns the current agent (last step in the chain).
     *
     * @return the last {@link DelegationStep}
     * @throws java.util.NoSuchElementException if the chain is empty
     * @since 1.0.0
     */
    public DelegationStep currentAgent() {
        return steps.getLast();
    }

    /**
     * Returns the delegation depth (number of hops).
     *
     * @return the number of delegation hops ({@code steps.size() - 1})
     * @since 1.0.0
     */
    public int depth() {
        return steps.size() - 1;
    }

    /**
     * Checks whether this chain is within its configured depth limit.
     *
     * @return {@code true} if {@code depth() <= maxDepth}
     * @since 1.0.0
     */
    public boolean isWithinDepthLimit() {
        return depth() <= maxDepth;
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
     * Builder for {@link DelegationChain}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private List<DelegationStep> steps = List.of();
        private String delegationPurpose;
        private Instant chainCreatedAt;
        private Instant chainExpiresAt;
        private int maxDepth = 5;

        private Builder() {}

        /**
         * Sets the delegation steps.
         *
         * @param steps the ordered steps
         * @return this builder
         * @since 1.0.0
         */
        public Builder steps(List<DelegationStep> steps) {
            this.steps = steps;
            return this;
        }

        /**
         * Sets the delegation purpose.
         *
         * @param delegationPurpose human-readable purpose
         * @return this builder
         * @since 1.0.0
         */
        public Builder delegationPurpose(String delegationPurpose) {
            this.delegationPurpose = delegationPurpose;
            return this;
        }

        /**
         * Sets when the chain was created.
         *
         * @param chainCreatedAt creation timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder chainCreatedAt(Instant chainCreatedAt) {
            this.chainCreatedAt = chainCreatedAt;
            return this;
        }

        /**
         * Sets when the chain expires.
         *
         * @param chainExpiresAt expiration timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder chainExpiresAt(Instant chainExpiresAt) {
            this.chainExpiresAt = chainExpiresAt;
            return this;
        }

        /**
         * Sets the maximum delegation depth.
         *
         * @param maxDepth the max depth
         * @return this builder
         * @since 1.0.0
         */
        public Builder maxDepth(int maxDepth) {
            this.maxDepth = maxDepth;
            return this;
        }

        /**
         * Builds the {@link DelegationChain}.
         *
         * @return a new {@link DelegationChain}
         * @since 1.0.0
         */
        public DelegationChain build() {
            return new DelegationChain(steps, delegationPurpose, chainCreatedAt, chainExpiresAt, maxDepth);
        }
    }
}
