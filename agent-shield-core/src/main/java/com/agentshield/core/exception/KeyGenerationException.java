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
 * Thrown when cryptographic key generation or key management operations fail.
 *
 * @since 1.0.0
 */
public class KeyGenerationException extends AgentShieldException {

    /**
     * Constructs a new KeyGenerationException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public KeyGenerationException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new KeyGenerationException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public KeyGenerationException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for a key pair generation failure.
     *
     * @param algorithm the algorithm that failed
     * @param cause     the underlying cause
     * @return a new {@link KeyGenerationException}
     * @since 1.0.0
     */
    public static KeyGenerationException keyPairGenerationFailed(String algorithm, Throwable cause) {
        return new KeyGenerationException(
                "Failed to generate key pair for algorithm " + algorithm,
                "KEY-001",
                Map.of("algorithm", algorithm),
                cause
        );
    }
}
