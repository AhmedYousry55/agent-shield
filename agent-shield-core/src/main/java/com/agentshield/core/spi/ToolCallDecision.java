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

import java.util.Map;

/**
 * Result of a tool call authorization check by {@link ToolCallAuthorizationProvider}.
 *
 * @param allowed            whether the tool call is permitted
 * @param reason             human-readable explanation
 * @param modifiedParameters parameters modified by the authorization provider (e.g. redacted fields)
 * @since 1.0.0
 */
public record ToolCallDecision(
        boolean allowed,
        String reason,
        Map<String, Object> modifiedParameters
) {

    /**
     * Compact constructor with defensive copy.
     */
    public ToolCallDecision {
        modifiedParameters = modifiedParameters != null ? Map.copyOf(modifiedParameters) : Map.of();
    }

    /**
     * Creates an "allow" decision.
     *
     * @return an allowed {@link ToolCallDecision}
     * @since 1.0.0
     */
    public static ToolCallDecision allow() {
        return new ToolCallDecision(true, "Tool call authorized", Map.of());
    }

    /**
     * Creates a "deny" decision with a reason.
     *
     * @param reason the denial reason
     * @return a denied {@link ToolCallDecision}
     * @since 1.0.0
     */
    public static ToolCallDecision deny(String reason) {
        return new ToolCallDecision(false, reason, Map.of());
    }
}
