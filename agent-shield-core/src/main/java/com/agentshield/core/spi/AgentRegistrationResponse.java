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

import java.time.Instant;
import java.util.Objects;

import com.agentshield.core.model.AgentIdentity;

/**
 * Response from the {@link AgentRegistry} after successful agent registration.
 *
 * @param subject      the assigned agent subject identifier
 * @param clientId     the OAuth 2.0 client ID assigned to the agent
 * @param clientSecret the OAuth 2.0 client secret (may be {@code null} for public clients)
 * @param identity     the fully constructed agent identity
 * @param registeredAt when the registration occurred
 * @since 1.0.0
 */
public record AgentRegistrationResponse(
        String subject,
        String clientId,
        String clientSecret,
        AgentIdentity identity,
        Instant registeredAt
) {

    /**
     * Compact constructor with validation.
     *
     * @since 1.0.0
     */
    public AgentRegistrationResponse {
        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(clientId, "clientId must not be null");
        Objects.requireNonNull(identity, "identity must not be null");
    }
}
