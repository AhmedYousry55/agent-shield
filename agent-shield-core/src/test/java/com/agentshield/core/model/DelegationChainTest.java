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
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DelegationChainTest {

    private DelegationStep step(String delegator, String delegate) {
        return DelegationStep.builder()
                .delegatorSubject(delegator)
                .delegateSubject(delegate)
                .build();
    }

    @Test
    void builderCreatesChain() {
        var now = Instant.now();
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "agent1"), step("agent1", "agent2")))
                .delegationPurpose("Schedule meeting")
                .chainCreatedAt(now)
                .chainExpiresAt(now.plusSeconds(3600))
                .maxDepth(3)
                .build();

        assertThat(chain.steps()).hasSize(2);
        assertThat(chain.delegationPurpose()).isEqualTo("Schedule meeting");
        assertThat(chain.maxDepth()).isEqualTo(3);
    }

    @Test
    void originalDelegatorReturnsFirstStep() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "agent1"), step("agent1", "agent2")))
                .build();
        assertThat(chain.originalDelegator().delegatorSubject()).isEqualTo("user");
    }

    @Test
    void currentAgentReturnsLastStep() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "agent1"), step("agent1", "agent2")))
                .build();
        assertThat(chain.currentAgent().delegateSubject()).isEqualTo("agent2");
    }

    @Test
    void depthCalculation() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "a1"), step("a1", "a2"), step("a2", "a3")))
                .build();
        assertThat(chain.depth()).isEqualTo(2);
    }

    @Test
    void singleStepChainHasDepthZero() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "agent")))
                .build();
        assertThat(chain.depth()).isEqualTo(0);
    }

    @Test
    void isWithinDepthLimitTrue() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "a1"), step("a1", "a2")))
                .maxDepth(3)
                .build();
        assertThat(chain.isWithinDepthLimit()).isTrue();
    }

    @Test
    void isWithinDepthLimitFalse() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("u", "a1"), step("a1", "a2"), step("a2", "a3"), step("a3", "a4")))
                .maxDepth(2)
                .build();
        assertThat(chain.isWithinDepthLimit()).isFalse();
    }

    @Test
    void emptyChainOriginalDelegatorThrows() {
        var chain = DelegationChain.builder().steps(List.of()).build();
        assertThatThrownBy(chain::originalDelegator)
                .isInstanceOf(NoSuchElementException.class);
    }

    @Test
    void constructorRejectsNullSteps() {
        assertThatThrownBy(() -> new DelegationChain(null, null, null, null, 5))
                .isInstanceOf(NullPointerException.class);
    }

    @Test
    void stepsAreDefensivelyCopied() {
        var mutable = new ArrayList<>(List.of(step("user", "agent")));
        var chain = new DelegationChain(mutable, null, null, null, 5);
        mutable.add(step("agent", "agent2"));
        assertThat(chain.steps()).hasSize(1);
    }

    @Test
    void stepsAreUnmodifiable() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("user", "agent")))
                .build();
        assertThatThrownBy(() -> chain.steps().add(step("x", "y")))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void defaultMaxDepthIsFive() {
        var chain = DelegationChain.builder()
                .steps(List.of(step("u", "a")))
                .build();
        assertThat(chain.maxDepth()).isEqualTo(5);
    }
}
