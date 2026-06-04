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
package com.agentshield.identity.token;

import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Capability;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.*;

class AgentClaimsSetTest {

    // ---- Full claims ----

    @Test
    void fullClaimsMap_allGettersReturnCorrectValues() {
        long now = Instant.now().getEpochSecond();
        long exp = now + 3600;

        Map<String, Object> claims = fullClaims(now, exp);
        AgentClaimsSet claimsSet = new AgentClaimsSet(claims);

        // Standard OIDC
        assertThat(claimsSet.getIssuer()).isEqualTo("https://auth.example.com");
        assertThat(claimsSet.getSubject()).isEqualTo("agent_001");
        assertThat(claimsSet.getAudience()).isEqualTo("resource_api");
        assertThat(claimsSet.getExpirationTime()).isEqualTo(Instant.ofEpochSecond(exp));
        assertThat(claimsSet.getIssuedAt()).isEqualTo(Instant.ofEpochSecond(now));
        assertThat(claimsSet.getJwtId()).isEqualTo("jti-123");

        // OIDC-A agent identity
        assertThat(claimsSet.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claimsSet.getAgentModel()).isEqualTo("gpt-4");
        assertThat(claimsSet.getAgentVersion()).isEqualTo("2025-03");
        assertThat(claimsSet.getAgentProvider()).isEqualTo("openai.com");
        assertThat(claimsSet.getAgentInstanceId()).isEqualTo("inst-001");
        assertThat(claimsSet.getAgentContextId()).hasValue("ctx-abc");

        // Delegation
        assertThat(claimsSet.getDelegatorSubject()).hasValue("user_42");
        assertThat(claimsSet.getDelegationChain()).isPresent();
        assertThat(claimsSet.getDelegationChain().get()).hasSize(1);
        assertThat(claimsSet.getDelegationChain().get().get(0).get("delegator")).isEqualTo("user_42");
        assertThat(claimsSet.getDelegationPurpose()).hasValue("calendar management");

        // Attestation & capabilities
        assertThat(claimsSet.getAgentAttestation()).isPresent();
        assertThat(claimsSet.getAgentAttestation().get().get("level")).isEqualTo("basic");
        assertThat(claimsSet.getAgentCapabilities()).containsExactlyInAnyOrder("email:read", "calendar:manage");
    }

    // ---- Minimal claims ----

    @Test
    void minimalClaimsMap_optionalGettersReturnEmpty() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent_001");
        claims.put("agent_type", "assistant");
        claims.put("agent_provider", "openai.com");

        AgentClaimsSet claimsSet = new AgentClaimsSet(claims);

        assertThat(claimsSet.getAgentContextId()).isEmpty();
        assertThat(claimsSet.getDelegatorSubject()).isEmpty();
        assertThat(claimsSet.getDelegationChain()).isEmpty();
        assertThat(claimsSet.getDelegationPurpose()).isEmpty();
        assertThat(claimsSet.getAgentAttestation()).isEmpty();
        assertThat(claimsSet.getAgentCapabilities()).isEmpty();
    }

    // ---- hasRequiredAgentClaims ----

    @Test
    void missingRequiredClaims_hasRequiredAgentClaimsReturnsFalse() {
        // Missing agent_type
        Map<String, Object> noType = new HashMap<>();
        noType.put("agent_provider", "openai.com");
        assertThat(new AgentClaimsSet(noType).hasRequiredAgentClaims()).isFalse();

        // Missing agent_provider
        Map<String, Object> noProvider = new HashMap<>();
        noProvider.put("agent_type", "assistant");
        assertThat(new AgentClaimsSet(noProvider).hasRequiredAgentClaims()).isFalse();

        // Both present
        Map<String, Object> both = new HashMap<>();
        both.put("agent_type", "assistant");
        both.put("agent_provider", "openai.com");
        assertThat(new AgentClaimsSet(both).hasRequiredAgentClaims()).isTrue();
    }

    // ---- toAgentIdentity ----

    @Test
    void toAgentIdentity_mapsAllFieldsCorrectly() {
        long now = Instant.now().getEpochSecond();
        long exp = now + 3600;

        AgentClaimsSet claimsSet = new AgentClaimsSet(fullClaims(now, exp));
        AgentIdentity identity = claimsSet.toAgentIdentity();

        assertThat(identity.subject()).isEqualTo("agent_001");
        assertThat(identity.agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(identity.agentModel()).isEqualTo("gpt-4");
        assertThat(identity.agentVersion()).isEqualTo("2025-03");
        assertThat(identity.agentProvider()).isEqualTo("openai.com");
        assertThat(identity.agentInstanceId()).isEqualTo("inst-001");
        assertThat(identity.agentContextId()).isEqualTo("ctx-abc");
        assertThat(identity.issuedAt()).isEqualTo(Instant.ofEpochSecond(now));
        assertThat(identity.expiresAt()).isEqualTo(Instant.ofEpochSecond(exp));

        Set<String> capIds = identity.capabilities().stream()
                .map(Capability::id)
                .collect(Collectors.toSet());
        assertThat(capIds).containsExactlyInAnyOrder("email:read", "calendar:manage");
    }

    @Test
    void toAgentIdentity_roundtrip() {
        long now = Instant.now().getEpochSecond();
        long exp = now + 3600;

        AgentIdentity original = AgentIdentity.builder()
                .subject("agent_round")
                .agentType(AgentType.AUTONOMOUS)
                .agentModel("claude-3")
                .agentVersion("2025-06")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-rt")
                .agentContextId("ctx-rt")
                .capabilities(Set.of(
                        new Capability("data:query", "", Set.of()),
                        new Capability("tool:execute", "", Set.of())))
                .issuedAt(Instant.ofEpochSecond(now))
                .expiresAt(Instant.ofEpochSecond(exp))
                .build();

        // Build a claims map from the identity (simulating what a token builder would produce)
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", original.subject());
        claims.put("agent_type", original.agentType().toClaimValue());
        claims.put("agent_model", original.agentModel());
        claims.put("agent_version", original.agentVersion());
        claims.put("agent_provider", original.agentProvider());
        claims.put("agent_instance_id", original.agentInstanceId());
        claims.put("agent_context_id", original.agentContextId());
        claims.put("agent_capabilities", original.capabilities().stream()
                .map(Capability::id).toList());
        claims.put("iat", now);
        claims.put("exp", exp);

        AgentIdentity roundtripped = new AgentClaimsSet(claims).toAgentIdentity();

        assertThat(roundtripped.subject()).isEqualTo(original.subject());
        assertThat(roundtripped.agentType()).isEqualTo(original.agentType());
        assertThat(roundtripped.agentModel()).isEqualTo(original.agentModel());
        assertThat(roundtripped.agentVersion()).isEqualTo(original.agentVersion());
        assertThat(roundtripped.agentProvider()).isEqualTo(original.agentProvider());
        assertThat(roundtripped.agentInstanceId()).isEqualTo(original.agentInstanceId());
        assertThat(roundtripped.agentContextId()).isEqualTo(original.agentContextId());
        assertThat(roundtripped.issuedAt()).isEqualTo(original.issuedAt());
        assertThat(roundtripped.expiresAt()).isEqualTo(original.expiresAt());

        Set<String> originalCapIds = original.capabilities().stream()
                .map(Capability::id).collect(Collectors.toSet());
        Set<String> roundtrippedCapIds = roundtripped.capabilities().stream()
                .map(Capability::id).collect(Collectors.toSet());
        assertThat(roundtrippedCapIds).isEqualTo(originalCapIds);
    }

    // ---- Defensive copy ----

    @Test
    void getRawClaims_returnsDefensiveCopy() {
        Map<String, Object> original = new HashMap<>();
        original.put("sub", "agent_001");
        original.put("agent_type", "assistant");

        AgentClaimsSet claimsSet = new AgentClaimsSet(original);

        // Modify original map after construction
        original.put("sub", "tampered");
        original.put("new_claim", "injected");

        // Claims set should still have original values
        assertThat(claimsSet.getSubject()).isEqualTo("agent_001");
        assertThat(claimsSet.getRawClaims().get("sub")).isEqualTo("agent_001");
        assertThat(claimsSet.getRawClaims()).doesNotContainKey("new_claim");
    }

    // ---- Audience as list ----

    @Test
    void audienceAsList_handledCorrectly() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("aud", List.of("api-1", "api-2"));

        AgentClaimsSet claimsSet = new AgentClaimsSet(claims);

        assertThat(claimsSet.getAudience()).isEqualTo("api-1");
    }

    // ---- Null raw claims ----

    @Test
    void nullRawClaimsThrows() {
        assertThatThrownBy(() -> new AgentClaimsSet(null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("rawClaims");
    }

    // ---- Helpers ----

    private Map<String, Object> fullClaims(long iat, long exp) {
        Map<String, Object> claims = new HashMap<>();
        // Standard OIDC
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent_001");
        claims.put("aud", "resource_api");
        claims.put("exp", exp);
        claims.put("iat", iat);
        claims.put("jti", "jti-123");

        // OIDC-A agent identity
        claims.put("agent_type", "assistant");
        claims.put("agent_model", "gpt-4");
        claims.put("agent_version", "2025-03");
        claims.put("agent_provider", "openai.com");
        claims.put("agent_instance_id", "inst-001");
        claims.put("agent_context_id", "ctx-abc");

        // Delegation
        claims.put("delegator_sub", "user_42");
        claims.put("delegation_chain", List.of(Map.of("delegator", "user_42", "delegate", "agent_001")));
        claims.put("delegation_purpose", "calendar management");

        // Attestation & capabilities
        claims.put("agent_attestation", Map.of("level", "basic", "method", "self-declared"));
        claims.put("agent_capabilities", List.of("email:read", "calendar:manage"));

        return claims;
    }
}
