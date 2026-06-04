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

import com.agentshield.core.model.AgentSecurityContext;

/**
 * SPI for authorizing tool calls in MCP (Model Context Protocol) flows.
 *
 * <p>Implementations decide whether a given agent is allowed to invoke a
 * specific tool with specific parameters, optionally modifying parameters
 * before execution (e.g. redacting sensitive values).
 *
 * <p>This is a Phase 2 extension point — implementations will live in the
 * {@code agent-shield-mcp} module.
 *
 * @since 1.0.0
 */
public interface ToolCallAuthorizationProvider {

    /**
     * Authorizes a tool call request for the given agent security context.
     *
     * @param context the agent's security context (identity, scopes, attestation)
     * @param request the tool call request containing tool name, parameters, and agent context
     * @return the authorization decision, including whether the call is allowed
     *         and optionally modified parameters
     * @since 1.0.0
     */
    ToolCallDecision authorize(AgentSecurityContext context, ToolCallRequest request);
}
