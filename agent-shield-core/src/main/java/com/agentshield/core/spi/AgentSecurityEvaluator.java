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

/**
 * SPI for composite security evaluation combining identity, policy, tool
 * authorization, and content guard checks into a single decision.
 *
 * <p>Implementations orchestrate multiple security providers to produce a
 * unified {@link SecurityDecision}. A typical implementation would:
 * <ol>
 *   <li>Validate the agent's token and build a security context</li>
 *   <li>Evaluate security policies via {@link SecurityPolicyEngine}</li>
 *   <li>If a tool call, authorize via {@link ToolCallAuthorizationProvider}</li>
 *   <li>If content is present, scan via {@link ContentGuardProvider}</li>
 *   <li>Emit an audit event via {@link AuditSink}</li>
 * </ol>
 *
 * @since 1.0.0
 */
public interface AgentSecurityEvaluator {

    /**
     * Evaluates a security request encompassing token validation, policy
     * evaluation, tool call authorization, and content scanning.
     *
     * @param request the security request containing token, action, resource,
     *                and optional tool call / content data
     * @return the composite security decision
     * @since 1.0.0
     */
    SecurityDecision evaluate(AgentSecurityRequest request);
}
