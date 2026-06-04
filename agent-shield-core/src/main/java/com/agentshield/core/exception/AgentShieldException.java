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
 * Base exception for all AgentShield errors.
 *
 * <p>Every exception in the AgentShield SDK extends this class, providing
 * a structured error code and details map for programmatic error handling.
 *
 * @since 1.0.0
 */
public class AgentShieldException extends RuntimeException {

    private final String errorCode;
    private final Map<String, Object> details;

    /**
     * Constructs a new AgentShieldException.
     *
     * @param message   the detail message
     * @param errorCode a structured error code (e.g. "AGENTSHIELD-001")
     * @param details   additional error context; {@code null} is treated as empty
     * @since 1.0.0
     */
    public AgentShieldException(String message, String errorCode, Map<String, Object> details) {
        super(message);
        this.errorCode = errorCode;
        this.details = details != null ? Map.copyOf(details) : Map.of();
    }

    /**
     * Constructs a new AgentShieldException with a cause.
     *
     * @param message   the detail message
     * @param errorCode a structured error code (e.g. "AGENTSHIELD-001")
     * @param details   additional error context; {@code null} is treated as empty
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public AgentShieldException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, cause);
        this.errorCode = errorCode;
        this.details = details != null ? Map.copyOf(details) : Map.of();
    }

    /**
     * Returns the structured error code.
     *
     * @return the error code
     * @since 1.0.0
     */
    public String getErrorCode() {
        return errorCode;
    }

    /**
     * Returns the unmodifiable details map.
     *
     * @return the error details
     * @since 1.0.0
     */
    public Map<String, Object> getDetails() {
        return details;
    }
}
