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

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AttestationTest {

    @Test
    void builderCreatesAttestation() {
        var now = Instant.now();
        var attestation = Attestation.builder()
                .format("eat+jwt")
                .token("eyJhbGciOi...")
                .trustLevel(TrustLevel.VERIFIED)
                .lastVerified(now)
                .provider("attestation-provider.com")
                .evidence(Map.of("nonce", "abc123"))
                .build();

        assertThat(attestation.format()).isEqualTo("eat+jwt");
        assertThat(attestation.token()).isEqualTo("eyJhbGciOi...");
        assertThat(attestation.trustLevel()).isEqualTo(TrustLevel.VERIFIED);
        assertThat(attestation.lastVerified()).isEqualTo(now);
        assertThat(attestation.provider()).isEqualTo("attestation-provider.com");
        assertThat(attestation.evidence()).containsEntry("nonce", "abc123");
    }

    @Test
    void constructorRejectsNullFormat() {
        assertThatThrownBy(() -> new Attestation(null, "tok", TrustLevel.SELF_DECLARED, null, null, null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void constructorRejectsNullTrustLevel() {
        assertThatThrownBy(() -> new Attestation("eat+jwt", "tok", null, null, null, null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void nullEvidenceDefaultsToEmptyMap() {
        var att = new Attestation("eat+jwt", "tok", TrustLevel.SELF_DECLARED, null, null, null);
        assertThat(att.evidence()).isEmpty();
    }

    @Test
    void evidenceIsDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var att = new Attestation("eat+jwt", null, TrustLevel.SELF_DECLARED, null, null, mutable);
        mutable.put("k2", "v2");
        assertThat(att.evidence()).hasSize(1);
    }

    @Test
    void evidenceIsUnmodifiable() {
        var att = Attestation.builder()
                .format("eat+jwt")
                .trustLevel(TrustLevel.SELF_DECLARED)
                .evidence(Map.of("k", "v"))
                .build();
        assertThatThrownBy(() -> att.evidence().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void allTrustLevels() {
        for (TrustLevel level : TrustLevel.values()) {
            var att = Attestation.builder()
                    .format("eat+jwt")
                    .trustLevel(level)
                    .build();
            assertThat(att.trustLevel()).isEqualTo(level);
        }
    }
}
