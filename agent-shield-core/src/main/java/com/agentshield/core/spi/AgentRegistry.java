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

import com.agentshield.core.model.AgentIdentity;

import java.util.List;
import java.util.Optional;

/**
 * SPI for agent registration and lookup.
 *
 * <p>Implementations may store agent registrations in memory, a database,
 * or delegate to an external authorization server's dynamic client registration endpoint.
 *
 * @since 1.0.0
 */
public interface AgentRegistry {

    /**
     * Registers a new agent and returns registration details including
     * the assigned subject identifier and OAuth 2.0 client credentials.
     *
     * @param request the registration request containing agent metadata
     * @return the registration response with assigned credentials
     * @throws com.agentshield.core.exception.AgentRegistrationException if registration fails
     * @since 1.0.0
     */
    AgentRegistrationResponse register(AgentRegistrationRequest request);

    /**
     * Looks up an agent by its subject identifier.
     *
     * @param agentSubject the agent's unique subject identifier
     * @return an {@link Optional} containing the agent identity, or empty if not found
     * @since 1.0.0
     */
    Optional<AgentIdentity> lookup(String agentSubject);

    /**
     * Deregisters an agent, revoking its credentials and removing it from the registry.
     *
     * @param agentSubject the agent's unique subject identifier
     * @throws com.agentshield.core.exception.AgentRegistrationException if deregistration fails
     * @since 1.0.0
     */
    void deregister(String agentSubject);

    /**
     * Lists all registered agents from the specified provider.
     *
     * @param provider the agent provider domain (e.g. "openai.com", "anthropic.com")
     * @return a list of matching agent identities (empty if none found)
     * @since 1.0.0
     */
    List<AgentIdentity> listByProvider(String provider);
}
