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

import com.agentshield.core.model.TrustLevel;

import java.util.Map;

/**
 * Result of an attestation verification performed by an {@link AttestationVerifier}.
 *
 * @param valid      whether the attestation passed verification
 * @param trustLevel the determined trust level (may be {@code null} if verification failed)
 * @param reason     human-readable explanation of the result
 * @param details    additional verification details
 * @since 1.0.0
 */
public record AttestationResult(
        boolean valid,
        TrustLevel trustLevel,
        String reason,
        Map<String, Object> details
) {

    /**
     * Compact constructor with defensive copy.
     */
    public AttestationResult {
        details = details != null ? Map.copyOf(details) : Map.of();
    }

    /**
     * Returns whether the attestation is valid.
     *
     * @return {@code true} if valid
     * @since 1.0.0
     */
    public boolean isValid() {
        return valid;
    }

    /**
     * Creates a successful attestation result.
     *
     * @param trustLevel the determined trust level
     * @return a valid {@link AttestationResult}
     * @since 1.0.0
     */
    public static AttestationResult success(TrustLevel trustLevel) {
        return new AttestationResult(true, trustLevel, "Attestation verified", Map.of());
    }

    /**
     * Creates a failed attestation result.
     *
     * @param reason the reason verification failed
     * @return an invalid {@link AttestationResult}
     * @since 1.0.0
     */
    public static AttestationResult failure(String reason) {
        return new AttestationResult(false, null, reason, Map.of());
    }
}
