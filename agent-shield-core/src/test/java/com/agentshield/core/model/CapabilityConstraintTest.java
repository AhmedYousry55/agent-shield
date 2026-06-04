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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CapabilityConstraintTest {

    @Test
    void builderCreatesConstraint() {
        var constraint = CapabilityConstraint.builder()
                .type("max_tokens")
                .operator("lte")
                .value("4096")
                .build();

        assertThat(constraint.type()).isEqualTo("max_tokens");
        assertThat(constraint.operator()).isEqualTo("lte");
        assertThat(constraint.value()).isEqualTo("4096");
    }

    @Test
    void constructorRejectsNullType() {
        assertThatThrownBy(() -> new CapabilityConstraint(null, "eq", "val"))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void constructorRejectsNullOperator() {
        assertThatThrownBy(() -> new CapabilityConstraint("type", null, "val"))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void constructorRejectsNullValue() {
        assertThatThrownBy(() -> new CapabilityConstraint("type", "eq", null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void recordEquality() {
        var a = new CapabilityConstraint("max_tokens", "lte", "4096");
        var b = new CapabilityConstraint("max_tokens", "lte", "4096");
        assertThat(a).isEqualTo(b);
        assertThat(a.hashCode()).isEqualTo(b.hashCode());
    }
}
