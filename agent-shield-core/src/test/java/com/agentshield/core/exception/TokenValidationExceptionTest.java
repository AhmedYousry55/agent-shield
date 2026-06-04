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

class TokenValidationExceptionTest {

    @Test
    void isAgentShieldException() {
        var ex = new TokenValidationException("msg", "CODE", Map.of());
        assertThat(ex).isInstanceOf(AgentShieldException.class);
    }

    @Test
    void constructorSetsFields() {
        var ex = new TokenValidationException("msg", "TOKEN-001", Map.of("k", "v"));
        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getErrorCode()).isEqualTo("TOKEN-001");
        assertThat(ex.getDetails()).containsEntry("k", "v");
    }

    @Test
    void constructorWithCause() {
        var cause = new RuntimeException("root");
        var ex = new TokenValidationException("msg", "TOKEN-001", Map.of(), cause);
        assertThat(ex.getCause()).isSameAs(cause);
    }

    @Test
    void expiredFactory() {
        var ex = TokenValidationException.expired();
        assertThat(ex.getMessage()).contains("expired");
        assertThat(ex.getErrorCode()).isEqualTo("TOKEN-001");
    }

    @Test
    void invalidSignatureFactory() {
        var ex = TokenValidationException.invalidSignature();
        assertThat(ex.getMessage()).contains("signature");
        assertThat(ex.getErrorCode()).isEqualTo("TOKEN-002");
    }

    @Test
    void invalidAudienceFactory() {
        var ex = TokenValidationException.invalidAudience("my-api");
        assertThat(ex.getMessage()).contains("my-api");
        assertThat(ex.getErrorCode()).isEqualTo("TOKEN-003");
        assertThat(ex.getDetails()).containsEntry("expectedAudience", "my-api");
    }

    @Test
    void untrustedIssuerFactory() {
        var ex = TokenValidationException.untrustedIssuer("evil.com");
        assertThat(ex.getMessage()).contains("evil.com");
        assertThat(ex.getErrorCode()).isEqualTo("TOKEN-004");
        assertThat(ex.getDetails()).containsEntry("issuer", "evil.com");
    }
}
