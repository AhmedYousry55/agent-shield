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

class KeyGenerationExceptionTest {

    @Test
    void keyPairGenerationFailedContainsAlgorithmDetails() {
        RuntimeException cause = new RuntimeException("EC failure");
        KeyGenerationException ex = KeyGenerationException.keyPairGenerationFailed("ES256", cause);

        assertThat(ex.getMessage()).isEqualTo("Failed to generate key pair for algorithm ES256");
        assertThat(ex.getErrorCode()).isEqualTo("KEY-001");
        assertThat(ex.getDetails()).containsEntry("algorithm", "ES256");
        assertThat(ex.getCause()).isSameAs(cause);
    }

    @Test
    void extendsAgentShieldException() {
        KeyGenerationException ex = new KeyGenerationException("test", "KEY-001", Map.of());

        assertThat(ex).isInstanceOf(AgentShieldException.class);
    }

    @Test
    void constructorWithoutCause() {
        KeyGenerationException ex = new KeyGenerationException("msg", "KEY-002", Map.of("key", "val"));

        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getErrorCode()).isEqualTo("KEY-002");
        assertThat(ex.getDetails()).containsEntry("key", "val");
        assertThat(ex.getCause()).isNull();
    }
}
