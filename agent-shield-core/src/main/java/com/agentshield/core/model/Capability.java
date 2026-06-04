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

import java.util.Objects;
import java.util.Set;

/**
 * Represents a capability granted to an agent.
 *
 * <p>Maps to entries in the {@code agent_capabilities} OIDC-A claim.
 * Examples: {@code "email:read"}, {@code "calendar:manage"}, {@code "data:query"}.
 *
 * @param id          the capability identifier (e.g. "email:read")
 * @param description human-readable description
 * @param constraints typed constraints applied to this capability
 * @since 1.0.0
 */
public record Capability(
        String id,
        String description,
        Set<String> constraints
) {

    /**
     * Compact constructor with validation and defensive copies.
     */
    public Capability {
        Objects.requireNonNull(id, "id must not be null");
        description = description != null ? description : "";
        constraints = constraints != null ? Set.copyOf(constraints) : Set.of();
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
     * Builder for {@link Capability}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String id;
        private String description;
        private Set<String> constraints;

        private Builder() {}

        /**
         * Sets the capability identifier.
         *
         * @param id the capability id
         * @return this builder
         * @since 1.0.0
         */
        public Builder id(String id) {
            this.id = id;
            return this;
        }

        /**
         * Sets the human-readable description.
         *
         * @param description the description
         * @return this builder
         * @since 1.0.0
         */
        public Builder description(String description) {
            this.description = description;
            return this;
        }

        /**
         * Sets the constraints.
         *
         * @param constraints the constraint set
         * @return this builder
         * @since 1.0.0
         */
        public Builder constraints(Set<String> constraints) {
            this.constraints = constraints;
            return this;
        }

        /**
         * Builds the {@link Capability}.
         *
         * @return a new {@link Capability}
         * @since 1.0.0
         */
        public Capability build() {
            return new Capability(id, description, constraints);
        }
    }
}
