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
 * Evidence supporting an {@link Attestation}.
 *
 * @param type      the evidence type (e.g. "tpm_quote", "sgx_report", "self_signed")
 * @param data      evidence payload — key/value pairs
 * @param timestamp when the evidence was collected
 * @param issuer    who produced the evidence
 * @since 1.0.0
 */
public record AttestationEvidence(
        String type,
        Map<String, Object> data,
        Instant timestamp,
        String issuer
) {

    /**
     * Compact constructor with validation and defensive copy.
     */
    public AttestationEvidence {
        Objects.requireNonNull(type, "type must not be null");
        data = data != null ? Map.copyOf(data) : Map.of();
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
     * Builder for {@link AttestationEvidence}.
     *
     * @since 1.0.0
     */
    public static class Builder {
        private String type;
        private Map<String, Object> data;
        private Instant timestamp;
        private String issuer;

        private Builder() {}

        /**
         * Sets the evidence type.
         *
         * @param type the evidence type
         * @return this builder
         * @since 1.0.0
         */
        public Builder type(String type) {
            this.type = type;
            return this;
        }

        /**
         * Sets the evidence data.
         *
         * @param data the evidence payload
         * @return this builder
         * @since 1.0.0
         */
        public Builder data(Map<String, Object> data) {
            this.data = data;
            return this;
        }

        /**
         * Sets the evidence timestamp.
         *
         * @param timestamp when the evidence was collected
         * @return this builder
         * @since 1.0.0
         */
        public Builder timestamp(Instant timestamp) {
            this.timestamp = timestamp;
            return this;
        }

        /**
         * Sets the evidence issuer.
         *
         * @param issuer who produced the evidence
         * @return this builder
         * @since 1.0.0
         */
        public Builder issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        /**
         * Builds the {@link AttestationEvidence}.
         *
         * @return a new {@link AttestationEvidence}
         * @since 1.0.0
         */
        public AttestationEvidence build() {
            return new AttestationEvidence(type, data, timestamp, issuer);
        }
    }
}
