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

/**
 * Thrown when an agent lacks a required capability or scope.
 *
 * @since 1.0.0
 */
public class InsufficientCapabilityException extends AgentShieldException {

    /**
     * Constructs a new InsufficientCapabilityException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public InsufficientCapabilityException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new InsufficientCapabilityException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public InsufficientCapabilityException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for a missing required capability.
     *
     * @param capabilityId the capability that was required
     * @return a new {@link InsufficientCapabilityException}
     * @since 1.0.0
     */
    public static InsufficientCapabilityException missingCapability(String capabilityId) {
        return new InsufficientCapabilityException(
                "Agent lacks required capability: " + capabilityId,
                "CAPABILITY-001",
                Map.of("requiredCapability", capabilityId)
        );
    }

    /**
     * Creates an exception for a missing required scope.
     *
     * @param scope the scope that was required
     * @return a new {@link InsufficientCapabilityException}
     * @since 1.0.0
     */
    public static InsufficientCapabilityException missingScope(String scope) {
        return new InsufficientCapabilityException(
                "Agent lacks required scope: " + scope,
                "CAPABILITY-002",
                Map.of("requiredScope", scope)
        );
    }
}
