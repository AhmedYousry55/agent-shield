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
 * The result of a {@link SecurityPolicyEngine#evaluate} call.
 *
 * @param allowed     whether the action is permitted
 * @param reason      human-readable explanation
 * @param obligations additional obligations the caller must fulfill (e.g. logging, audit)
 * @since 1.0.0
 */
public record PolicyDecision(
        boolean allowed,
        String reason,
        Map<String, Object> obligations
) {

    /**
     * Compact constructor with defensive copy.
     */
    public PolicyDecision {
        obligations = obligations != null ? Map.copyOf(obligations) : Map.of();
    }

    /**
     * Creates an "allow" decision.
     *
     * @return an allowed {@link PolicyDecision}
     * @since 1.0.0
     */
    public static PolicyDecision allow() {
        return new PolicyDecision(true, "Allowed by policy", Map.of());
    }

    /**
     * Creates a "deny" decision with a reason.
     *
     * @param reason the denial reason
     * @return a denied {@link PolicyDecision}
     * @since 1.0.0
     */
    public static PolicyDecision deny(String reason) {
        return new PolicyDecision(false, reason, Map.of());
    }
}
