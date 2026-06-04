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
import java.util.Objects;

/**
 * Represents a tool call request to be authorized by the
 * {@link ToolCallAuthorizationProvider} (MCP module, Phase 2).
 *
 * @param toolName     the name of the tool being invoked
 * @param parameters   the tool call parameters
 * @param agentContext the agent context/conversation ID
 * @since 1.0.0
 */
public record ToolCallRequest(
        String toolName,
        Map<String, Object> parameters,
        String agentContext
) {

    /**
     * Compact constructor with validation and defensive copy.
     *
     * @since 1.0.0
     */
    public ToolCallRequest {
        Objects.requireNonNull(toolName, "toolName must not be null");
        parameters = parameters != null ? Map.copyOf(parameters) : Map.of();
    }
}
