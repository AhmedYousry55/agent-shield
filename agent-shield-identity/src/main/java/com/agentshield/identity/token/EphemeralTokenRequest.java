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
package com.agentshield.identity.token;

import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.spi.SigningConfig;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;

/**
 * Request object for building a short-lived, scoped ephemeral agent token.
 *
 * @param parentContext  the authenticated security context of the parent agent
 * @param targetResource the target resource this ephemeral token is scoped to
 * @param scopes         the requested scopes (must be a subset of the parent's effective scopes)
 * @param ttl            the time-to-live for the ephemeral token
 * @param signingConfig  the signing configuration
 * @since 1.0.0
 */
public record EphemeralTokenRequest(
        AgentSecurityContext parentContext,
        String targetResource,
        Set<String> scopes,
        Duration ttl,
        SigningConfig signingConfig
) {

    /**
     * Compact constructor with validation and defensive copy.
     *
     * @since 1.0.0
     */
    public EphemeralTokenRequest {
        Objects.requireNonNull(parentContext, "parentContext must not be null");
        Objects.requireNonNull(targetResource, "targetResource must not be null");
        Objects.requireNonNull(scopes, "scopes must not be null");
        Objects.requireNonNull(ttl, "ttl must not be null");
        Objects.requireNonNull(signingConfig, "signingConfig must not be null");
        scopes = Set.copyOf(scopes);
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
     * Builder for {@link EphemeralTokenRequest}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private AgentSecurityContext parentContext;
        private String targetResource;
        private Set<String> scopes;
        private Duration ttl;
        private SigningConfig signingConfig;

        private Builder() {}

        /**
         * Sets the parent security context.
         *
         * @param parentContext the parent agent's security context
         * @return this builder
         * @since 1.0.0
         */
        public Builder parentContext(AgentSecurityContext parentContext) {
            this.parentContext = parentContext;
            return this;
        }

        /**
         * Sets the target resource.
         *
         * @param targetResource the target resource identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder targetResource(String targetResource) {
            this.targetResource = targetResource;
            return this;
        }

        /**
         * Sets the requested scopes.
         *
         * @param scopes the scope set
         * @return this builder
         * @since 1.0.0
         */
        public Builder scopes(Set<String> scopes) {
            this.scopes = scopes;
            return this;
        }

        /**
         * Sets the time-to-live.
         *
         * @param ttl the duration
         * @return this builder
         * @since 1.0.0
         */
        public Builder ttl(Duration ttl) {
            this.ttl = ttl;
            return this;
        }

        /**
         * Sets the signing configuration.
         *
         * @param signingConfig the signing config
         * @return this builder
         * @since 1.0.0
         */
        public Builder signingConfig(SigningConfig signingConfig) {
            this.signingConfig = signingConfig;
            return this;
        }

        /**
         * Builds the {@link EphemeralTokenRequest}.
         *
         * @return a new {@link EphemeralTokenRequest}
         * @since 1.0.0
         */
        public EphemeralTokenRequest build() {
            return new EphemeralTokenRequest(
                    parentContext, targetResource, scopes, ttl, signingConfig
            );
        }
    }
}
