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

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CapabilityTest {

    @Test
    void builderCreatesCapability() {
        var cap = Capability.builder()
                .id("email:read")
                .description("Read emails")
                .constraints(Set.of("max_tokens:4096"))
                .build();

        assertThat(cap.id()).isEqualTo("email:read");
        assertThat(cap.description()).isEqualTo("Read emails");
        assertThat(cap.constraints()).containsExactly("max_tokens:4096");
    }

    @Test
    void constructorRejectsNullId() {
        assertThatThrownBy(() -> new Capability(null, "desc", Set.of()))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void nullDescriptionDefaultsToEmpty() {
        var cap = new Capability("test", null, null);
        assertThat(cap.description()).isEmpty();
    }

    @Test
    void nullConstraintsDefaultsToEmptySet() {
        var cap = new Capability("test", "desc", null);
        assertThat(cap.constraints()).isEmpty();
    }

    @Test
    void constraintsAreDefensivelyCopied() {
        var mutable = new HashSet<>(Set.of("a", "b"));
        var cap = new Capability("test", "desc", mutable);
        mutable.add("c");
        assertThat(cap.constraints()).containsExactlyInAnyOrder("a", "b");
    }

    @Test
    void constraintsAreUnmodifiable() {
        var cap = Capability.builder().id("test").constraints(Set.of("a")).build();
        assertThatThrownBy(() -> cap.constraints().add("b"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void recordEquality() {
        var a = Capability.builder().id("email:read").description("Read").build();
        var b = Capability.builder().id("email:read").description("Read").build();
        assertThat(a).isEqualTo(b);
    }
}
