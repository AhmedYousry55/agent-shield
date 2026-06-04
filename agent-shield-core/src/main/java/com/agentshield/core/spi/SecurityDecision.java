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
 * Result of a composite security evaluation by {@link AgentSecurityEvaluator}.
 *
 * <p>Combines identity, MCP, and guard check results into a single decision.
 *
 * @param allowed whether the request is permitted
 * @param context the agent's security context (may be {@code null} if denied before authentication)
 * @param reason  human-readable explanation
 * @since 1.0.0
 */
public record SecurityDecision(
        boolean allowed,
        AgentSecurityContext context,
        String reason
) {

    /**
     * Creates an "allow" decision with the agent's security context.
     *
     * @param context the authenticated agent's security context
     * @return an allowed {@link SecurityDecision}
     * @since 1.0.0
     */
    public static SecurityDecision allow(AgentSecurityContext context) {
        return new SecurityDecision(true, context, "Allowed");
    }

    /**
     * Creates a "deny" decision with a reason.
     *
     * @param reason the denial reason
     * @return a denied {@link SecurityDecision}
     * @since 1.0.0
     */
    public static SecurityDecision deny(String reason) {
        return new SecurityDecision(false, null, reason);
    }
}
