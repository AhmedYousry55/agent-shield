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

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DelegationConstraintsTest {

    @Test
    void builderCreatesConstraints() {
        var constraints = DelegationConstraints.builder()
                .timeBound("business_hours")
                .dataClassification(Set.of("public", "internal"))
                .requiresApproval(Set.of("financial"))
                .custom(Map.of("key", "value"))
                .build();

        assertThat(constraints.timeBound()).isEqualTo("business_hours");
        assertThat(constraints.dataClassification()).containsExactlyInAnyOrder("public", "internal");
        assertThat(constraints.requiresApproval()).containsExactly("financial");
        assertThat(constraints.custom()).containsEntry("key", "value");
    }

    @Test
    void nullFieldsDefaultToEmpty() {
        var constraints = new DelegationConstraints(null, null, null, null);
        assertThat(constraints.timeBound()).isNull();
        assertThat(constraints.dataClassification()).isEmpty();
        assertThat(constraints.requiresApproval()).isEmpty();
        assertThat(constraints.custom()).isEmpty();
    }

    @Test
    void dataClassificationIsDefensivelyCopied() {
        var mutable = new HashSet<>(Set.of("public"));
        var constraints = new DelegationConstraints("time", mutable, Set.of(), Map.of());
        mutable.add("secret");
        assertThat(constraints.dataClassification()).containsExactly("public");
    }

    @Test
    void customMapIsDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var constraints = new DelegationConstraints(null, null, null, mutable);
        mutable.put("k2", "v2");
        assertThat(constraints.custom()).hasSize(1);
    }

    @Test
    void collectionsAreUnmodifiable() {
        var constraints = DelegationConstraints.builder()
                .dataClassification(Set.of("public"))
                .requiresApproval(Set.of("financial"))
                .custom(Map.of("k", "v"))
                .build();

        assertThatThrownBy(() -> constraints.dataClassification().add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> constraints.requiresApproval().add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> constraints.custom().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
