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
 * Thrown when attestation verification fails — verification errors,
 * untrusted providers, expired attestations, or missing required attestation.
 *
 * @since 1.0.0
 */
public class AttestationException extends AgentShieldException {

    /**
     * Constructs a new AttestationException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public AttestationException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new AttestationException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public AttestationException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for attestation verification failure.
     *
     * @param reason the reason verification failed
     * @return a new {@link AttestationException}
     * @since 1.0.0
     */
    public static AttestationException verificationFailed(String reason) {
        return new AttestationException(
                "Attestation verification failed: " + reason,
                "ATTESTATION-001",
                Map.of("reason", reason)
        );
    }

    /**
     * Creates an exception for an untrusted attestation provider.
     *
     * @param provider the untrusted provider
     * @return a new {@link AttestationException}
     * @since 1.0.0
     */
    public static AttestationException untrustedProvider(String provider) {
        return new AttestationException(
                "Attestation provider is not trusted: " + provider,
                "ATTESTATION-002",
                Map.of("provider", provider)
        );
    }

    /**
     * Creates an exception for an expired attestation.
     *
     * @return a new {@link AttestationException}
     * @since 1.0.0
     */
    public static AttestationException expired() {
        return new AttestationException("Attestation has expired", "ATTESTATION-003", Map.of());
    }

    /**
     * Creates an exception when policy requires attestation but none was provided.
     *
     * @return a new {@link AttestationException}
     * @since 1.0.0
     */
    public static AttestationException attestationRequired() {
        return new AttestationException(
                "Policy requires attestation but none was provided",
                "ATTESTATION-004",
                Map.of()
        );
    }
}
