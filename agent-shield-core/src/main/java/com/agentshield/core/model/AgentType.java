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

/**
 * Enumeration of OIDC-A agent types.
 *
 * <p>Maps to the {@code agent_type} claim in OIDC-A tokens.
 *
 * @since 1.0.0
 */
public enum AgentType {

    /** Responds to user queries, semi-autonomous. */
    ASSISTANT,

    /** Fully autonomous, acts without user prompting. */
    AUTONOMOUS,

    /** Single-purpose tool agent (e.g., code executor). */
    TOOL,

    /** Coordinates other agents. */
    ORCHESTRATOR;

    /**
     * Returns the OIDC-A claim value (lowercase).
     *
     * @return lowercase string representation for JWT claims
     * @since 1.0.0
     */
    public String toClaimValue() {
        return name().toLowerCase();
    }

    /**
     * Parses an OIDC-A claim value into an {@link AgentType}.
     *
     * @param value the claim value (case-insensitive)
     * @return the corresponding {@link AgentType}
     * @throws IllegalArgumentException if the value does not match any agent type
     * @since 1.0.0
     */
    public static AgentType fromClaimValue(String value) {
        if (value == null) {
            throw new IllegalArgumentException("Agent type claim value must not be null");
        }
        return valueOf(value.toUpperCase());
    }
}
