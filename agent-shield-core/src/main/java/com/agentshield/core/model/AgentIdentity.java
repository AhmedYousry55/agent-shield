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
package com.agentshield.core.model;

import java.time.Instant;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Core identity of an AI agent, containing all OIDC-A claims.
 *
 * <p>This is the primary domain object — every agent in AgentShield has one.
 * Maps to the claims in an OIDC-A agent token.
 *
 * @param subject          OIDC {@code sub} — unique agent identifier
 * @param agentType        OIDC-A {@code agent_type}
 * @param agentModel       OIDC-A {@code agent_model} (e.g. "gpt-4", "claude-3")
 * @param agentVersion     OIDC-A {@code agent_version} (e.g. "2025-03")
 * @param agentProvider    OIDC-A {@code agent_provider} (e.g. "openai.com")
 * @param agentInstanceId  OIDC-A {@code agent_instance_id} — specific running instance
 * @param agentContextId   OIDC-A {@code agent_context_id} — conversation/task ID
 * @param capabilities     OIDC-A capabilities granted to this agent
 * @param issuedAt         when the identity token was issued
 * @param expiresAt        when the identity token expires
 * @param additionalClaims extension point for custom claims
 * @since 1.0.0
 */
public record AgentIdentity(
        String subject,
        AgentType agentType,
        String agentModel,
        String agentVersion,
        String agentProvider,
        String agentInstanceId,
        String agentContextId,
        Set<Capability> capabilities,
        Instant issuedAt,
        Instant expiresAt,
        Map<String, Object> additionalClaims
) {

    /**
     * Compact constructor with validation and defensive copies.
     */
    public AgentIdentity {
        Objects.requireNonNull(subject, "subject must not be null");
        Objects.requireNonNull(agentType, "agentType must not be null");
        capabilities = capabilities != null ? Set.copyOf(capabilities) : Set.of();
        additionalClaims = additionalClaims != null ? Map.copyOf(additionalClaims) : Map.of();
    }

    /**
     * Returns a new builder.
     *
     * @return a new {@link Builder}
     * @since 1.0.0
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Builder for {@link AgentIdentity}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String subject;
        private AgentType agentType;
        private String agentModel;
        private String agentVersion;
        private String agentProvider;
        private String agentInstanceId;
        private String agentContextId;
        private Set<Capability> capabilities;
        private Instant issuedAt;
        private Instant expiresAt;
        private Map<String, Object> additionalClaims;

        private Builder() {}

        /**
         * Sets the agent subject identifier.
         *
         * @param subject the unique agent identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder subject(String subject) {
            this.subject = subject;
            return this;
        }

        /**
         * Sets the agent type.
         *
         * @param agentType the agent type
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentType(AgentType agentType) {
            this.agentType = agentType;
            return this;
        }

        /**
         * Sets the agent model.
         *
         * @param agentModel the model name
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentModel(String agentModel) {
            this.agentModel = agentModel;
            return this;
        }

        /**
         * Sets the agent version.
         *
         * @param agentVersion the version string
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentVersion(String agentVersion) {
            this.agentVersion = agentVersion;
            return this;
        }

        /**
         * Sets the agent provider.
         *
         * @param agentProvider the provider domain
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentProvider(String agentProvider) {
            this.agentProvider = agentProvider;
            return this;
        }

        /**
         * Sets the agent instance ID.
         *
         * @param agentInstanceId the instance identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentInstanceId(String agentInstanceId) {
            this.agentInstanceId = agentInstanceId;
            return this;
        }

        /**
         * Sets the agent context ID.
         *
         * @param agentContextId the context/conversation identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentContextId(String agentContextId) {
            this.agentContextId = agentContextId;
            return this;
        }

        /**
         * Sets the agent capabilities.
         *
         * @param capabilities the capability set
         * @return this builder
         * @since 1.0.0
         */
        public Builder capabilities(Set<Capability> capabilities) {
            this.capabilities = capabilities;
            return this;
        }

        /**
         * Sets when the identity token was issued.
         *
         * @param issuedAt the issuance timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder issuedAt(Instant issuedAt) {
            this.issuedAt = issuedAt;
            return this;
        }

        /**
         * Sets when the identity token expires.
         *
         * @param expiresAt the expiration timestamp
         * @return this builder
         * @since 1.0.0
         */
        public Builder expiresAt(Instant expiresAt) {
            this.expiresAt = expiresAt;
            return this;
        }

        /**
         * Sets additional custom claims.
         *
         * @param additionalClaims the custom claims map
         * @return this builder
         * @since 1.0.0
         */
        public Builder additionalClaims(Map<String, Object> additionalClaims) {
            this.additionalClaims = additionalClaims;
            return this;
        }

        /**
         * Builds the {@link AgentIdentity}.
         *
         * @return a new {@link AgentIdentity}
         * @since 1.0.0
         */
        public AgentIdentity build() {
            return new AgentIdentity(
                    subject, agentType, agentModel, agentVersion, agentProvider,
                    agentInstanceId, agentContextId, capabilities,
                    issuedAt, expiresAt, additionalClaims
            );
        }
    }
}
