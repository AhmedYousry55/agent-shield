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
package com.agentshield.core.exception;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AttestationExceptionTest {

    @Test
    void isAgentShieldException() {
        var ex = new AttestationException("msg", "CODE", Map.of());
        assertThat(ex).isInstanceOf(AgentShieldException.class);
    }

    @Test
    void constructorSetsFields() {
        var ex = new AttestationException("msg", "ATTESTATION-001", Map.of("k", "v"));
        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getErrorCode()).isEqualTo("ATTESTATION-001");
        assertThat(ex.getDetails()).containsEntry("k", "v");
    }

    @Test
    void constructorWithCause() {
        var cause = new RuntimeException("root");
        var ex = new AttestationException("msg", "CODE", Map.of(), cause);
        assertThat(ex.getCause()).isSameAs(cause);
    }

    @Test
    void verificationFailedFactory() {
        var ex = AttestationException.verificationFailed("signature mismatch");
        assertThat(ex.getMessage()).contains("signature mismatch");
        assertThat(ex.getErrorCode()).isEqualTo("ATTESTATION-001");
        assertThat(ex.getDetails()).containsEntry("reason", "signature mismatch");
    }

    @Test
    void untrustedProviderFactory() {
        var ex = AttestationException.untrustedProvider("shady-provider.com");
        assertThat(ex.getMessage()).contains("shady-provider.com");
        assertThat(ex.getErrorCode()).isEqualTo("ATTESTATION-002");
        assertThat(ex.getDetails()).containsEntry("provider", "shady-provider.com");
    }

    @Test
    void expiredFactory() {
        var ex = AttestationException.expired();
        assertThat(ex.getMessage()).contains("expired");
        assertThat(ex.getErrorCode()).isEqualTo("ATTESTATION-003");
    }

    @Test
    void attestationRequiredFactory() {
        var ex = AttestationException.attestationRequired();
        assertThat(ex.getMessage()).contains("requires attestation");
        assertThat(ex.getErrorCode()).isEqualTo("ATTESTATION-004");
    }
}
