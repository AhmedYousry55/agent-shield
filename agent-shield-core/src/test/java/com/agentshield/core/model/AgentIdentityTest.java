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
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentIdentityTest {

    @Test
    void builderCreatesIdentity() {
        var now = Instant.now();
        var cap = Capability.builder().id("email:read").build();
        var identity = AgentIdentity.builder()
                .subject("agent-001")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-123")
                .agentContextId("ctx-456")
                .capabilities(Set.of(cap))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(3600))
                .additionalClaims(Map.of("custom", "value"))
                .build();

        assertThat(identity.subject()).isEqualTo("agent-001");
        assertThat(identity.agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(identity.agentModel()).isEqualTo("claude-3");
        assertThat(identity.agentVersion()).isEqualTo("2025-03");
        assertThat(identity.agentProvider()).isEqualTo("anthropic.com");
        assertThat(identity.agentInstanceId()).isEqualTo("inst-123");
        assertThat(identity.agentContextId()).isEqualTo("ctx-456");
        assertThat(identity.capabilities()).hasSize(1);
        assertThat(identity.issuedAt()).isEqualTo(now);
        assertThat(identity.expiresAt()).isEqualTo(now.plusSeconds(3600));
        assertThat(identity.additionalClaims()).containsEntry("custom", "value");
    }

    @Test
    void constructorRejectsNullSubject() {
        assertThatThrownBy(() -> AgentIdentity.builder().agentType(AgentType.TOOL).build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("subject");
    }

    @Test
    void constructorRejectsNullAgentType() {
        assertThatThrownBy(() -> AgentIdentity.builder().subject("sub").build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("agentType");
    }

    @Test
    void nullCapabilitiesDefaultsToEmptySet() {
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .build();
        assertThat(identity.capabilities()).isEmpty();
    }

    @Test
    void nullAdditionalClaimsDefaultsToEmptyMap() {
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .build();
        assertThat(identity.additionalClaims()).isEmpty();
    }

    @Test
    void capabilitiesAreDefensivelyCopied() {
        var cap = Capability.builder().id("test").build();
        var mutable = new HashSet<>(Set.of(cap));
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .capabilities(mutable)
                .build();
        mutable.add(Capability.builder().id("extra").build());
        assertThat(identity.capabilities()).hasSize(1);
    }

    @Test
    void additionalClaimsAreDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .additionalClaims(mutable)
                .build();
        mutable.put("k2", "v2");
        assertThat(identity.additionalClaims()).hasSize(1);
    }

    @Test
    void capabilitiesAreUnmodifiable() {
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .capabilities(Set.of(Capability.builder().id("test").build()))
                .build();
        assertThatThrownBy(() -> identity.capabilities().add(Capability.builder().id("x").build()))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void additionalClaimsAreUnmodifiable() {
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.TOOL)
                .additionalClaims(Map.of("k", "v"))
                .build();
        assertThatThrownBy(() -> identity.additionalClaims().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void recordEquality() {
        var a = AgentIdentity.builder().subject("sub").agentType(AgentType.TOOL).build();
        var b = AgentIdentity.builder().subject("sub").agentType(AgentType.TOOL).build();
        assertThat(a).isEqualTo(b);
        assertThat(a.hashCode()).isEqualTo(b.hashCode());
    }

    @Test
    void minimalBuilderWorks() {
        var identity = AgentIdentity.builder()
                .subject("sub")
                .agentType(AgentType.ASSISTANT)
                .build();
        assertThat(identity.subject()).isEqualTo("sub");
        assertThat(identity.agentModel()).isNull();
        assertThat(identity.agentVersion()).isNull();
        assertThat(identity.agentProvider()).isNull();
    }
}
