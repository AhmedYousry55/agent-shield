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

/**
 * A typed constraint applied to a {@link Capability}.
 *
 * <p>Examples: {@code type="max_tokens", operator="lte", value="4096"}
 * or {@code type="allowed_tools", operator="in", value="search,calculator"}.
 *
 * @param type     the constraint type (e.g. "max_tokens", "allowed_tools")
 * @param operator the comparison operator (e.g. "eq", "lte", "gte", "in")
 * @param value    the constraint value
 * @since 1.0.0
 */
public record CapabilityConstraint(
        String type,
        String operator,
        String value
) {

    /**
     * Compact constructor with validation.
     */
    public CapabilityConstraint {
        Objects.requireNonNull(type, "type must not be null");
        Objects.requireNonNull(operator, "operator must not be null");
        Objects.requireNonNull(value, "value must not be null");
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
     * Builder for {@link CapabilityConstraint}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String type;
        private String operator;
        private String value;

        private Builder() {}

        /**
         * Sets the constraint type.
         *
         * @param type the constraint type
         * @return this builder
         * @since 1.0.0
         */
        public Builder type(String type) {
            this.type = type;
            return this;
        }

        /**
         * Sets the comparison operator.
         *
         * @param operator the operator
         * @return this builder
         * @since 1.0.0
         */
        public Builder operator(String operator) {
            this.operator = operator;
            return this;
        }

        /**
         * Sets the constraint value.
         *
         * @param value the value
         * @return this builder
         * @since 1.0.0
         */
        public Builder value(String value) {
            this.value = value;
            return this;
        }

        /**
         * Builds the {@link CapabilityConstraint}.
         *
         * @return a new {@link CapabilityConstraint}
         * @since 1.0.0
         */
        public CapabilityConstraint build() {
            return new CapabilityConstraint(type, operator, value);
        }
    }
}
