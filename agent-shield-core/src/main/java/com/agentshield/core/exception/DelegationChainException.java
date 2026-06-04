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
package com.agentshield.core.exception;

import java.util.Map;
import java.util.Set;

/**
 * Thrown when delegation chain validation fails — scope escalation,
 * depth limits exceeded, chain expiry, or circular delegations.
 *
 * @since 1.0.0
 */
public class DelegationChainException extends AgentShieldException {

    /**
     * Constructs a new DelegationChainException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public DelegationChainException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new DelegationChainException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public DelegationChainException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for scope escalation — requested scopes exceed parent grant.
     *
     * @param deniedScopes the scopes that were denied
     * @return a new {@link DelegationChainException}
     * @since 1.0.0
     */
    public static DelegationChainException scopeEscalation(Set<String> deniedScopes) {
        return new DelegationChainException(
                "Scope escalation denied. Requested scopes not in parent: " + deniedScopes,
                "DELEGATION-001",
                Map.of("deniedScopes", Set.copyOf(deniedScopes))
        );
    }

    /**
     * Creates an exception for exceeding the delegation depth limit.
     *
     * @param actualDepth the actual chain depth
     * @param maxDepth    the maximum allowed depth
     * @return a new {@link DelegationChainException}
     * @since 1.0.0
     */
    public static DelegationChainException depthLimitExceeded(int actualDepth, int maxDepth) {
        return new DelegationChainException(
                "Delegation chain depth " + actualDepth + " exceeds policy maximum " + maxDepth,
                "DELEGATION-002",
                Map.of("actualDepth", actualDepth, "maxDepth", maxDepth)
        );
    }

    /**
     * Creates an exception for an expired delegation chain.
     *
     * @return a new {@link DelegationChainException}
     * @since 1.0.0
     */
    public static DelegationChainException chainExpired() {
        return new DelegationChainException("Delegation chain has expired", "DELEGATION-003", Map.of());
    }

    /**
     * Creates an exception for a circular delegation detected in the chain.
     *
     * @param subject the agent subject involved in the cycle
     * @return a new {@link DelegationChainException}
     * @since 1.0.0
     */
    public static DelegationChainException circularDelegation(String subject) {
        return new DelegationChainException(
                "Circular delegation detected involving subject: " + subject,
                "DELEGATION-004",
                Map.of("subject", subject)
        );
    }
}
