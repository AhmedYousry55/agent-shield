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

class AgentSecurityContextTest {

    private AgentIdentity minimalIdentity(Set<Capability> capabilities) {
        return AgentIdentity.builder()
                .subject("agent-001")
                .agentType(AgentType.ASSISTANT)
                .capabilities(capabilities)
                .build();
    }

    @Test
    void builderCreatesContext() {
        var identity = minimalIdentity(Set.of());
        var now = Instant.now();
        var ctx = AgentSecurityContext.builder()
                .identity(identity)
                .effectiveScopes(Set.of("read", "write"))
                .authenticatedAt(now)
                .tokenId("jti-123")
                .build();

        assertThat(ctx.identity()).isEqualTo(identity);
        assertThat(ctx.effectiveScopes()).containsExactlyInAnyOrder("read", "write");
        assertThat(ctx.authenticatedAt()).isEqualTo(now);
        assertThat(ctx.tokenId()).isEqualTo("jti-123");
    }

    @Test
    void constructorRejectsNullIdentity() {
        assertThatThrownBy(() -> AgentSecurityContext.builder().build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("identity");
    }

    @Test
    void hasCapabilityReturnsTrue() {
        var cap = Capability.builder().id("email:read").build();
        var identity = minimalIdentity(Set.of(cap));
        var ctx = AgentSecurityContext.builder().identity(identity).build();
        assertThat(ctx.hasCapability("email:read")).isTrue();
    }

    @Test
    void hasCapabilityReturnsFalse() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder().identity(identity).build();
        assertThat(ctx.hasCapability("email:read")).isFalse();
    }

    @Test
    void hasScopeReturnsTrue() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder()
                .identity(identity)
                .effectiveScopes(Set.of("read", "write"))
                .build();
        assertThat(ctx.hasScope("read")).isTrue();
    }

    @Test
    void hasScopeReturnsFalse() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder()
                .identity(identity)
                .effectiveScopes(Set.of("read"))
                .build();
        assertThat(ctx.hasScope("admin")).isFalse();
    }

    @Test
    void nullScopesDefaultsToEmptySet() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder().identity(identity).build();
        assertThat(ctx.effectiveScopes()).isEmpty();
    }

    @Test
    void scopesAreDefensivelyCopied() {
        var mutable = new HashSet<>(Set.of("read"));
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder()
                .identity(identity)
                .effectiveScopes(mutable)
                .build();
        mutable.add("admin");
        assertThat(ctx.effectiveScopes()).containsExactly("read");
    }

    @Test
    void scopesAreUnmodifiable() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder()
                .identity(identity)
                .effectiveScopes(Set.of("read"))
                .build();
        assertThatThrownBy(() -> ctx.effectiveScopes().add("write"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void delegationChainAndAttestationCanBeNull() {
        var identity = minimalIdentity(Set.of());
        var ctx = AgentSecurityContext.builder().identity(identity).build();
        assertThat(ctx.delegationChain()).isNull();
        assertThat(ctx.attestation()).isNull();
    }
}
