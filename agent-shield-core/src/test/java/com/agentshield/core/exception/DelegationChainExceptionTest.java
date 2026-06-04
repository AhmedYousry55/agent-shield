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
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class DelegationChainExceptionTest {

    @Test
    void isAgentShieldException() {
        var ex = new DelegationChainException("msg", "CODE", Map.of());
        assertThat(ex).isInstanceOf(AgentShieldException.class);
    }

    @Test
    void constructorSetsFields() {
        var ex = new DelegationChainException("msg", "DELEGATION-001", Map.of("k", "v"));
        assertThat(ex.getMessage()).isEqualTo("msg");
        assertThat(ex.getErrorCode()).isEqualTo("DELEGATION-001");
        assertThat(ex.getDetails()).containsEntry("k", "v");
    }

    @Test
    void constructorWithCause() {
        var cause = new RuntimeException("root");
        var ex = new DelegationChainException("msg", "CODE", Map.of(), cause);
        assertThat(ex.getCause()).isSameAs(cause);
    }

    @Test
    void scopeEscalationFactory() {
        var denied = Set.of("admin", "delete");
        var ex = DelegationChainException.scopeEscalation(denied);
        assertThat(ex.getMessage()).contains("Scope escalation denied");
        assertThat(ex.getErrorCode()).isEqualTo("DELEGATION-001");
        @SuppressWarnings("unchecked")
        var detailScopes = (Set<String>) ex.getDetails().get("deniedScopes");
        assertThat(detailScopes).containsExactlyInAnyOrder("admin", "delete");
    }

    @Test
    void depthLimitExceededFactory() {
        var ex = DelegationChainException.depthLimitExceeded(5, 3);
        assertThat(ex.getMessage()).contains("5").contains("3");
        assertThat(ex.getErrorCode()).isEqualTo("DELEGATION-002");
        assertThat(ex.getDetails()).containsEntry("actualDepth", 5).containsEntry("maxDepth", 3);
    }

    @Test
    void chainExpiredFactory() {
        var ex = DelegationChainException.chainExpired();
        assertThat(ex.getMessage()).contains("expired");
        assertThat(ex.getErrorCode()).isEqualTo("DELEGATION-003");
    }

    @Test
    void circularDelegationFactory() {
        var ex = DelegationChainException.circularDelegation("agent-007");
        assertThat(ex.getMessage()).contains("agent-007").contains("Circular");
        assertThat(ex.getErrorCode()).isEqualTo("DELEGATION-004");
        assertThat(ex.getDetails()).containsEntry("subject", "agent-007");
    }
}
