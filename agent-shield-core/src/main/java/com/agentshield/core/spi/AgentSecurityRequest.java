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

import java.util.Objects;

/**
 * A composite security evaluation request for the {@link AgentSecurityEvaluator}.
 *
 * <p>Contains the agent token plus optional tool call and content information
 * for MCP and guard checks.
 *
 * @param token           the agent's JWT token
 * @param action          the action being performed
 * @param resource        the target resource
 * @param toolCallRequest the tool call request (may be {@code null} if not a tool call)
 * @param content         content to be scanned by guards (may be {@code null})
 * @since 1.0.0
 */
public record AgentSecurityRequest(
        String token,
        String action,
        String resource,
        ToolCallRequest toolCallRequest,
        String content
) {

    /**
     * Compact constructor with validation.
     */
    public AgentSecurityRequest {
        Objects.requireNonNull(token, "token must not be null");
    }

    /**
     * Returns whether this request involves a tool call.
     *
     * @return {@code true} if a {@link ToolCallRequest} is present
     * @since 1.0.0
     */
    public boolean isToolCall() {
        return toolCallRequest != null;
    }

    /**
     * Returns whether this request has content to be scanned.
     *
     * @return {@code true} if content is present and non-empty
     * @since 1.0.0
     */
    public boolean hasContent() {
        return content != null && !content.isEmpty();
    }
}
