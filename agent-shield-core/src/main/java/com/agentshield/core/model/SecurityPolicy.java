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

import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * A security policy rule for the {@code SecurityPolicyEngine} SPI.
 *
 * @param id         unique policy identifier
 * @param name       human-readable policy name
 * @param rules      list of rule expressions
 * @param effect     the policy effect — "allow" or "deny"
 * @param priority   evaluation priority (lower values = higher priority)
 * @param conditions additional conditions for policy evaluation
 * @since 1.0.0
 */
public record SecurityPolicy(
        String id,
        String name,
        List<String> rules,
        String effect,
        int priority,
        Map<String, Object> conditions
) {

    /**
     * Compact constructor with validation and defensive copies.
     */
    public SecurityPolicy {
        Objects.requireNonNull(id, "id must not be null");
        Objects.requireNonNull(name, "name must not be null");
        rules = rules != null ? List.copyOf(rules) : List.of();
        effect = effect != null ? effect : "deny";
        conditions = conditions != null ? Map.copyOf(conditions) : Map.of();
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
     * Builder for {@link SecurityPolicy}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String id;
        private String name;
        private List<String> rules;
        private String effect;
        private int priority;
        private Map<String, Object> conditions;

        private Builder() {}

        /**
         * Sets the policy ID.
         *
         * @param id the unique identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder id(String id) {
            this.id = id;
            return this;
        }

        /**
         * Sets the policy name.
         *
         * @param name the human-readable name
         * @return this builder
         * @since 1.0.0
         */
        public Builder name(String name) {
            this.name = name;
            return this;
        }

        /**
         * Sets the policy rules.
         *
         * @param rules the rule expressions
         * @return this builder
         * @since 1.0.0
         */
        public Builder rules(List<String> rules) {
            this.rules = rules;
            return this;
        }

        /**
         * Sets the policy effect.
         *
         * @param effect "allow" or "deny"
         * @return this builder
         * @since 1.0.0
         */
        public Builder effect(String effect) {
            this.effect = effect;
            return this;
        }

        /**
         * Sets the evaluation priority.
         *
         * @param priority the priority (lower = higher priority)
         * @return this builder
         * @since 1.0.0
         */
        public Builder priority(int priority) {
            this.priority = priority;
            return this;
        }

        /**
         * Sets additional conditions.
         *
         * @param conditions the condition map
         * @return this builder
         * @since 1.0.0
         */
        public Builder conditions(Map<String, Object> conditions) {
            this.conditions = conditions;
            return this;
        }

        /**
         * Builds the {@link SecurityPolicy}.
         *
         * @return a new {@link SecurityPolicy}
         * @since 1.0.0
         */
        public SecurityPolicy build() {
            return new SecurityPolicy(id, name, rules, effect, priority, conditions);
        }
    }
}
