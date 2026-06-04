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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SecurityPolicyTest {

    @Test
    void builderCreatesPolicy() {
        var policy = SecurityPolicy.builder()
                .id("pol-001")
                .name("Deny financial actions")
                .rules(List.of("agent_type != autonomous"))
                .effect("deny")
                .priority(10)
                .conditions(Map.of("scope", "financial"))
                .build();

        assertThat(policy.id()).isEqualTo("pol-001");
        assertThat(policy.name()).isEqualTo("Deny financial actions");
        assertThat(policy.rules()).containsExactly("agent_type != autonomous");
        assertThat(policy.effect()).isEqualTo("deny");
        assertThat(policy.priority()).isEqualTo(10);
        assertThat(policy.conditions()).containsEntry("scope", "financial");
    }

    @Test
    void constructorRejectsNullId() {
        assertThatThrownBy(() -> new SecurityPolicy(null, "name", List.of(), "allow", 0, Map.of()))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void constructorRejectsNullName() {
        assertThatThrownBy(() -> new SecurityPolicy("id", null, List.of(), "allow", 0, Map.of()))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void nullRulesDefaultsToEmptyList() {
        var policy = new SecurityPolicy("id", "name", null, "allow", 0, null);
        assertThat(policy.rules()).isEmpty();
    }

    @Test
    void nullEffectDefaultsToDeny() {
        var policy = new SecurityPolicy("id", "name", List.of(), null, 0, Map.of());
        assertThat(policy.effect()).isEqualTo("deny");
    }

    @Test
    void nullConditionsDefaultsToEmptyMap() {
        var policy = new SecurityPolicy("id", "name", List.of(), "allow", 0, null);
        assertThat(policy.conditions()).isEmpty();
    }

    @Test
    void rulesAreDefensivelyCopied() {
        var mutable = new ArrayList<>(List.of("rule1"));
        var policy = new SecurityPolicy("id", "name", mutable, "allow", 0, Map.of());
        mutable.add("rule2");
        assertThat(policy.rules()).hasSize(1);
    }

    @Test
    void conditionsAreDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var policy = new SecurityPolicy("id", "name", List.of(), "allow", 0, mutable);
        mutable.put("k2", "v2");
        assertThat(policy.conditions()).hasSize(1);
    }

    @Test
    void rulesAreUnmodifiable() {
        var policy = SecurityPolicy.builder()
                .id("id").name("name").rules(List.of("r")).build();
        assertThatThrownBy(() -> policy.rules().add("x"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void conditionsAreUnmodifiable() {
        var policy = SecurityPolicy.builder()
                .id("id").name("name").conditions(Map.of("k", "v")).build();
        assertThatThrownBy(() -> policy.conditions().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }
}
