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

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentShieldExceptionTest {

    @Test
    void constructorSetsAllFields() {
        var details = Map.<String, Object>of("key", "value");
        var ex = new AgentShieldException("msg", "AGENTSHIELD-001", details);

        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getErrorCode()).isEqualTo("AGENTSHIELD-001");
        assertThat(ex.getDetails()).containsEntry("key", "value");
        assertThat(ex.getCause()).isNull();
    }

    @Test
    void constructorWithCause() {
        var cause = new RuntimeException("root cause");
        var ex = new AgentShieldException("msg", "AGENTSHIELD-001", Map.of(), cause);

        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getCause()).isSameAs(cause);
    }

    @Test
    void nullDetailsDefaultsToEmptyMap() {
        var ex = new AgentShieldException("msg", "CODE", null);
        assertThat(ex.getDetails()).isEmpty();
    }

    @Test
    void nullDetailsWithCauseDefaultsToEmptyMap() {
        var ex = new AgentShieldException("msg", "CODE", null, new RuntimeException());
        assertThat(ex.getDetails()).isEmpty();
    }

    @Test
    void detailsAreDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var ex = new AgentShieldException("msg", "CODE", mutable);
        mutable.put("k2", "v2");
        assertThat(ex.getDetails()).hasSize(1);
    }

    @Test
    void detailsAreUnmodifiable() {
        var ex = new AgentShieldException("msg", "CODE", Map.of("k", "v"));
        assertThatThrownBy(() -> ex.getDetails().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void isRuntimeException() {
        var ex = new AgentShieldException("msg", "CODE", Map.of());
        assertThat(ex).isInstanceOf(RuntimeException.class);
    }

    @Test
    void errorCodeCanBeNull() {
        var ex = new AgentShieldException("msg", null, Map.of());
        assertThat(ex.getErrorCode()).isNull();
    }
}
