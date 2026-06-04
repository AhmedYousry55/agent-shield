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
import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DelegationStepTest {

    @Test
    void builderCreatesStep() {
        var now = Instant.now();
        var step = DelegationStep.builder()
                .delegatorSubject("user-123")
                .delegateSubject("agent-456")
                .grantedScopes(Set.of("read", "write"))
                .delegatedAt(now)
                .evidence("jwt-sig")
                .build();

        assertThat(step.delegatorSubject()).isEqualTo("user-123");
        assertThat(step.delegateSubject()).isEqualTo("agent-456");
        assertThat(step.grantedScopes()).containsExactlyInAnyOrder("read", "write");
        assertThat(step.delegatedAt()).isEqualTo(now);
        assertThat(step.evidence()).isEqualTo("jwt-sig");
    }

    @Test
    void constructorRejectsNullDelegatorSubject() {
        assertThatThrownBy(() -> new DelegationStep(null, "agent", Set.of(), null, null, null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void constructorRejectsNullDelegateSubject() {
        assertThatThrownBy(() -> new DelegationStep("user", null, Set.of(), null, null, null))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void nullScopesDefaultsToEmptySet() {
        var step = new DelegationStep("user", "agent", null, null, null, null);
        assertThat(step.grantedScopes()).isEmpty();
    }

    @Test
    void scopesAreDefensivelyCopied() {
        var mutable = new HashSet<>(Set.of("read"));
        var step = new DelegationStep("user", "agent", mutable, null, null, null);
        mutable.add("admin");
        assertThat(step.grantedScopes()).containsExactly("read");
    }

    @Test
    void scopesAreUnmodifiable() {
        var step = DelegationStep.builder()
                .delegatorSubject("user")
                .delegateSubject("agent")
                .grantedScopes(Set.of("read"))
                .build();
        assertThatThrownBy(() -> step.grantedScopes().add("write"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void builderWithConstraints() {
        var constraints = DelegationConstraints.builder()
                .timeBound("30_minutes")
                .build();
        var step = DelegationStep.builder()
                .delegatorSubject("user")
                .delegateSubject("agent")
                .constraints(constraints)
                .build();
        assertThat(step.constraints()).isNotNull();
        assertThat(step.constraints().timeBound()).isEqualTo("30_minutes");
    }
}
