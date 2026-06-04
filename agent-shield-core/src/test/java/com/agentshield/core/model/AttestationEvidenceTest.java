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

class AttestationEvidenceTest {

    @Test
    void builderCreatesEvidence() {
        var now = Instant.now();
        var evidence = AttestationEvidence.builder()
                .type("tpm_quote")
                .data(Map.of("pcr", "sha256:abc"))
                .timestamp(now)
                .issuer("tpm-provider")
                .build();

        assertThat(evidence.type()).isEqualTo("tpm_quote");
        assertThat(evidence.data()).containsEntry("pcr", "sha256:abc");
        assertThat(evidence.timestamp()).isEqualTo(now);
        assertThat(evidence.issuer()).isEqualTo("tpm-provider");
    }

    @Test
    void constructorRejectsNullType() {
        assertThatThrownBy(() -> new AttestationEvidence(null, Map.of(), Instant.now(), "issuer"))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void nullDataDefaultsToEmptyMap() {
        var evidence = new AttestationEvidence("type", null, null, null);
        assertThat(evidence.data()).isEmpty();
    }

    @Test
    void dataIsDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var evidence = new AttestationEvidence("type", mutable, null, null);
        mutable.put("k2", "v2");
        assertThat(evidence.data()).hasSize(1);
    }

    @Test
    void dataIsUnmodifiable() {
        var evidence = AttestationEvidence.builder()
                .type("test")
                .data(Map.of("k", "v"))
                .build();
        assertThatThrownBy(() -> evidence.data().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
