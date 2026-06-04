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

import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Capability;

import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Request to register a new agent via the {@link AgentRegistry}.
 *
 * @param agentType    the type of agent being registered
 * @param agentModel   the model name (e.g. "gpt-4", "claude-3")
 * @param agentProvider the provider domain (e.g. "openai.com")
 * @param agentVersion the model version
 * @param capabilities requested capabilities
 * @param metadata     additional registration metadata
 * @since 1.0.0
 */
public record AgentRegistrationRequest(
        AgentType agentType,
        String agentModel,
        String agentProvider,
        String agentVersion,
        Set<Capability> capabilities,
        Map<String, Object> metadata
) {

    /**
     * Compact constructor with validation and defensive copies.
     *
     * @since 1.0.0
     */
    public AgentRegistrationRequest {
        Objects.requireNonNull(agentType, "agentType must not be null");
        Objects.requireNonNull(agentProvider, "agentProvider must not be null");
        capabilities = capabilities != null ? Set.copyOf(capabilities) : Set.of();
        metadata = metadata != null ? Map.copyOf(metadata) : Map.of();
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
     * Builder for {@link AgentRegistrationRequest}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private AgentType agentType;
        private String agentModel;
        private String agentProvider;
        private String agentVersion;
        private Set<Capability> capabilities;
        private Map<String, Object> metadata;

        private Builder() {}

        /**
         * Sets the agent type.
         *
         * @param agentType the type of agent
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
         * Sets the agent version.
         *
         * @param agentVersion the model version
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentVersion(String agentVersion) {
            this.agentVersion = agentVersion;
            return this;
        }

        /**
         * Sets the requested capabilities.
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
         * Sets additional metadata.
         *
         * @param metadata the metadata map
         * @return this builder
         * @since 1.0.0
         */
        public Builder metadata(Map<String, Object> metadata) {
            this.metadata = metadata;
            return this;
        }

        /**
         * Builds the {@link AgentRegistrationRequest}.
         *
         * @return a new {@link AgentRegistrationRequest}
         * @since 1.0.0
         */
        public AgentRegistrationRequest build() {
            return new AgentRegistrationRequest(agentType, agentModel, agentProvider, agentVersion, capabilities, metadata);
        }
    }
}
