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
 * Thrown when agent dynamic registration fails — duplicate registrations
 * or server-side failures.
 *
 * @since 1.0.0
 */
public class AgentRegistrationException extends AgentShieldException {

    /**
     * Constructs a new AgentRegistrationException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public AgentRegistrationException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new AgentRegistrationException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public AgentRegistrationException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for an agent that is already registered.
     *
     * @param subject the agent subject that is already registered
     * @return a new {@link AgentRegistrationException}
     * @since 1.0.0
     */
    public static AgentRegistrationException alreadyRegistered(String subject) {
        return new AgentRegistrationException(
                "Agent is already registered: " + subject,
                "REGISTRATION-001",
                Map.of("subject", subject)
        );
    }

    /**
     * Creates an exception for a failed registration attempt.
     *
     * @param reason the reason registration failed
     * @return a new {@link AgentRegistrationException}
     * @since 1.0.0
     */
    public static AgentRegistrationException registrationFailed(String reason) {
        return new AgentRegistrationException(
                "Agent registration failed: " + reason,
                "REGISTRATION-002",
                Map.of("reason", reason)
        );
    }
}
