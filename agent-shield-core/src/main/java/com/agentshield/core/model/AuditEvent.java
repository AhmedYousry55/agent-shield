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

/**
 * An audit event recording agent activity for compliance and debugging.
 *
 * @param eventId      unique event identifier
 * @param timestamp    when the event occurred
 * @param eventType    event category (e.g. AGENT_AUTHENTICATED, DELEGATION_CREATED, TOKEN_ISSUED)
 * @param agentSubject the agent's subject identifier
 * @param action       the action performed
 * @param resource     the resource acted upon
 * @param outcome      result — SUCCESS, DENIED, or ERROR
 * @param details      additional event details
 * @since 1.0.0
 */
public record AuditEvent(
        String eventId,
        Instant timestamp,
        String eventType,
        String agentSubject,
        String action,
        String resource,
        String outcome,
        Map<String, Object> details
) {

    /**
     * Compact constructor with validation and defensive copy.
     */
    public AuditEvent {
        Objects.requireNonNull(eventId, "eventId must not be null");
        Objects.requireNonNull(timestamp, "timestamp must not be null");
        Objects.requireNonNull(eventType, "eventType must not be null");
        details = details != null ? Map.copyOf(details) : Map.of();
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
     * Builder for {@link AuditEvent}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String eventId;
        private Instant timestamp;
        private String eventType;
        private String agentSubject;
        private String action;
        private String resource;
        private String outcome;
        private Map<String, Object> details;

        private Builder() {}

        /**
         * Sets the event ID.
         *
         * @param eventId the unique identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder eventId(String eventId) {
            this.eventId = eventId;
            return this;
        }

        /**
         * Sets the event timestamp.
         *
         * @param timestamp when the event occurred
         * @return this builder
         * @since 1.0.0
         */
        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the event type.
         *
         * @param eventType the event category
         * @return this builder
         * @since 1.0.0
         */
        public Builder eventType(String eventType) {
            this.eventType = eventType;
            return this;
        }

        /**
         * Sets the agent subject.
         *
         * @param agentSubject the agent identifier
         * @return this builder
         * @since 1.0.0
         */
        public Builder agentSubject(String agentSubject) {
            this.agentSubject = agentSubject;
            return this;
        }

        /**
         * Sets the action.
         *
         * @param action the action performed
         * @return this builder
         * @since 1.0.0
         */
        public Builder action(String action) {
            this.action = action;
            return this;
        }

        /**
         * Sets the resource.
         *
         * @param resource the resource acted upon
         * @return this builder
         * @since 1.0.0
         */
        public Builder resource(String resource) {
            this.resource = resource;
            return this;
        }

        /**
         * Sets the outcome.
         *
         * @param outcome SUCCESS, DENIED, or ERROR
         * @return this builder
         * @since 1.0.0
         */
        public Builder outcome(String outcome) {
            this.outcome = outcome;
            return this;
        }

        /**
         * Sets additional details.
         *
         * @param details the detail map
         * @return this builder
         * @since 1.0.0
         */
        public Builder details(Map<String, Object> details) {
            this.details = details;
            return this;
        }

        /**
         * Builds the {@link AuditEvent}.
         *
         * @return a new {@link AuditEvent}
         * @since 1.0.0
         */
        public AuditEvent build() {
            return new AuditEvent(
                    eventId, timestamp, eventType, agentSubject,
                    action, resource, outcome, details
            );
        }
    }
}
