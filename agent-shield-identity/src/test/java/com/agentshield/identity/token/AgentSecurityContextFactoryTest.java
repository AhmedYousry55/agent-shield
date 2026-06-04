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

import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.util.Clock;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.*;

class AgentSecurityContextFactoryTest {

    private static final Instant FIXED_NOW = Instant.parse("2026-03-20T12:00:00Z");

    private AgentSecurityContextFactory factory;

    @BeforeEach
    void setUp() {
        factory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
    }

    // ── Identity tests ────────────────────────────────────────────────────

    @Test
    void buildFromClaims_fullIdentity_allFieldsPopulated() {
        AgentClaimsSet claims = buildFullClaims();

        AgentSecurityContext ctx = factory.buildFromClaims(claims);

        assertThat(ctx.identity()).isNotNull();
        assertThat(ctx.identity().subject()).isEqualTo("agent:assistant-1");
        assertThat(ctx.identity().agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(ctx.identity().agentModel()).isEqualTo("gpt-4");
        assertThat(ctx.identity().agentVersion()).isEqualTo("2025-03");
        assertThat(ctx.identity().agentProvider()).isEqualTo("openai.com");
        assertThat(ctx.identity().agentInstanceId()).isEqualTo("inst-abc-123");
        assertThat(ctx.identity().agentContextId()).isEqualTo("ctx-session-456");
        assertThat(ctx.identity().capabilities()).hasSize(2);
    }

    // ── Delegation tests ──────────────────────────────────────────────────

    @Test
    void buildFromClaims_withDelegation_chainPopulatedAndScopesIntersected() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "email:send", "calendar:read"));

        // Delegation chain: user delegated email:read and email:send to agent
        Map<String, Object> step = new LinkedHashMap<>();
        step.put("delegator", "user:alice");
        step.put("delegate", "agent:assistant-1");
        step.put("scopes", List.of("email:read", "email:send"));
        step.put("delegated_at", 1742472000L);
        step.put("evidence", "sig-proof-123");

        claims.put("delegation_chain", List.of(step));
        claims.put("delegator_sub", "user:alice");
        claims.put("delegation_purpose", "Handle email on behalf of Alice");

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        // Delegation chain should be populated
        DelegationChain chain = ctx.delegationChain();
        assertThat(chain).isNotNull();
        assertThat(chain.steps()).hasSize(1);
        assertThat(chain.delegationPurpose()).isEqualTo("Handle email on behalf of Alice");

        DelegationStep parsedStep = chain.steps().get(0);
        assertThat(parsedStep.delegatorSubject()).isEqualTo("user:alice");
        assertThat(parsedStep.delegateSubject()).isEqualTo("agent:assistant-1");
        assertThat(parsedStep.grantedScopes()).containsExactlyInAnyOrder("email:read", "email:send");
        assertThat(parsedStep.delegatedAt()).isEqualTo(Instant.ofEpochSecond(1742472000L));
        assertThat(parsedStep.evidence()).isEqualTo("sig-proof-123");

        // Effective scopes = intersection of delegation scopes {email:read, email:send}
        // AND capabilities {email:read, email:send, calendar:read}
        // = {email:read, email:send}
        assertThat(ctx.effectiveScopes()).containsExactlyInAnyOrder("email:read", "email:send");
        // calendar:read is NOT in effective scopes — not delegated
        assertThat(ctx.effectiveScopes()).doesNotContain("calendar:read");
    }

    @Test
    void buildFromClaims_withDelegationAndConstraints_constraintsParsed() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read"));

        Map<String, Object> constraints = new LinkedHashMap<>();
        constraints.put("time_bound", "business_hours");
        constraints.put("data_classification", List.of("public", "internal"));
        constraints.put("requires_approval", List.of("financial"));
        constraints.put("custom_field", "custom_value");

        Map<String, Object> step = new LinkedHashMap<>();
        step.put("delegator", "user:bob");
        step.put("delegate", "agent:assistant-1");
        step.put("scopes", List.of("email:read"));
        step.put("constraints", constraints);

        claims.put("delegation_chain", List.of(step));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        DelegationStep parsedStep = ctx.delegationChain().steps().get(0);
        assertThat(parsedStep.constraints()).isNotNull();
        assertThat(parsedStep.constraints().timeBound()).isEqualTo("business_hours");
        assertThat(parsedStep.constraints().dataClassification())
                .containsExactlyInAnyOrder("public", "internal");
        assertThat(parsedStep.constraints().requiresApproval())
                .containsExactlyInAnyOrder("financial");
        assertThat(parsedStep.constraints().custom())
                .containsEntry("custom_field", "custom_value");
    }

    @Test
    void buildFromClaims_withoutDelegation_scopesEqualCapabilities() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "calendar:read", "files:write"));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.delegationChain()).isNull();
        assertThat(ctx.effectiveScopes())
                .containsExactlyInAnyOrder("email:read", "calendar:read", "files:write");
    }

    @Test
    void buildFromClaims_multiStepDelegation_lastStepScopesUsedForIntersection() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "email:send"));

        // Step 1: user delegates broad scopes
        Map<String, Object> step1 = new LinkedHashMap<>();
        step1.put("delegator", "user:alice");
        step1.put("delegate", "agent:orchestrator");
        step1.put("scopes", List.of("email:read", "email:send", "calendar:read"));

        // Step 2: orchestrator narrows to email:read only
        Map<String, Object> step2 = new LinkedHashMap<>();
        step2.put("delegator", "agent:orchestrator");
        step2.put("delegate", "agent:assistant-1");
        step2.put("scopes", List.of("email:read"));

        claims.put("delegation_chain", List.of(step1, step2));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        // Effective scopes = intersection of last step {email:read}
        // AND capabilities {email:read, email:send} = {email:read}
        assertThat(ctx.effectiveScopes()).containsExactly("email:read");
        assertThat(ctx.delegationChain().steps()).hasSize(2);
    }

    // ── Attestation tests ─────────────────────────────────────────────────

    @Test
    void buildFromClaims_withAttestation_correctTrustLevel() {
        Map<String, Object> claims = baseClaimsMap();

        Map<String, Object> attestation = new LinkedHashMap<>();
        attestation.put("format", "eat+jwt");
        attestation.put("token", "eyJhbGciOi...");
        attestation.put("trust_level", "verified");
        attestation.put("last_verified", 1742472000L);
        attestation.put("provider", "anthropic-attestation-service");
        attestation.put("evidence", Map.of("tpm_quote", "base64data"));

        claims.put("agent_attestation", attestation);

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        Attestation att = ctx.attestation();
        assertThat(att).isNotNull();
        assertThat(att.format()).isEqualTo("eat+jwt");
        assertThat(att.token()).isEqualTo("eyJhbGciOi...");
        assertThat(att.trustLevel()).isEqualTo(TrustLevel.VERIFIED);
        assertThat(att.lastVerified()).isEqualTo(Instant.ofEpochSecond(1742472000L));
        assertThat(att.provider()).isEqualTo("anthropic-attestation-service");
        assertThat(att.evidence()).containsEntry("tpm_quote", "base64data");
    }

    @Test
    void buildFromClaims_attestationSelfDeclared_mapsCorrectly() {
        Map<String, Object> claims = baseClaimsMap();

        Map<String, Object> attestation = new LinkedHashMap<>();
        attestation.put("format", "self-declaration");
        attestation.put("trust_level", "self_declared");

        claims.put("agent_attestation", attestation);

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.attestation().trustLevel()).isEqualTo(TrustLevel.SELF_DECLARED);
    }

    @Test
    void buildFromClaims_attestationHardwareAttested_mapsCorrectly() {
        Map<String, Object> claims = baseClaimsMap();

        Map<String, Object> attestation = new LinkedHashMap<>();
        attestation.put("format", "tpm-eat");
        attestation.put("trust_level", "hardware_attested");

        claims.put("agent_attestation", attestation);

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.attestation().trustLevel()).isEqualTo(TrustLevel.HARDWARE_ATTESTED);
    }

    @Test
    void buildFromClaims_withoutAttestation_attestationIsNull() {
        Map<String, Object> claims = baseClaimsMap();

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.attestation()).isNull();
    }

    // ── hasCapability / hasScope tests ─────────────────────────────────────

    @Test
    void hasCapability_presentCapability_returnsTrue() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "calendar:read"));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.hasCapability("email:read")).isTrue();
    }

    @Test
    void hasCapability_missingCapability_returnsFalse() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read"));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.hasCapability("admin:delete")).isFalse();
    }

    @Test
    void hasScope_presentScope_returnsTrue() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "calendar:read"));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.hasScope("email:read")).isTrue();
    }

    @Test
    void hasScope_missingScope_returnsFalse() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read"));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.hasScope("admin:delete")).isFalse();
    }

    @Test
    void hasScope_scopeNarrowedByDelegation_returnsFalse() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("agent_capabilities", List.of("email:read", "email:send"));

        Map<String, Object> step = new LinkedHashMap<>();
        step.put("delegator", "user:alice");
        step.put("delegate", "agent:assistant-1");
        step.put("scopes", List.of("email:read"));
        claims.put("delegation_chain", List.of(step));

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        // email:send is in capabilities but NOT in delegation scopes
        assertThat(ctx.hasScope("email:read")).isTrue();
        assertThat(ctx.hasScope("email:send")).isFalse();
    }

    // ── authenticatedAt / tokenId tests ───────────────────────────────────

    @Test
    void buildFromClaims_authenticatedAtSetByClock() {
        AgentClaimsSet claims = buildFullClaims();

        AgentSecurityContext ctx = factory.buildFromClaims(claims);

        assertThat(ctx.authenticatedAt()).isEqualTo(FIXED_NOW);
    }

    @Test
    void buildFromClaims_tokenIdSetFromJti() {
        Map<String, Object> claims = baseClaimsMap();
        claims.put("jti", "jwt-id-12345");

        AgentSecurityContext ctx = factory.buildFromClaims(new AgentClaimsSet(claims));

        assertThat(ctx.tokenId()).isEqualTo("jwt-id-12345");
    }

    // ── Null validation ───────────────────────────────────────────────────

    @Test
    void constructor_nullClock_throws() {
        assertThatThrownBy(() -> new AgentSecurityContextFactory(null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("clock");
    }

    @Test
    void buildFromClaims_nullClaims_throws() {
        assertThatThrownBy(() -> factory.buildFromClaims(null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("claims");
    }

    // ── Helpers ───────────────────────────────────────────────────────────

    private AgentClaimsSet buildFullClaims() {
        return new AgentClaimsSet(baseClaimsMap());
    }

    private Map<String, Object> baseClaimsMap() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent:assistant-1");
        claims.put("aud", "https://api.example.com");
        claims.put("iat", FIXED_NOW.getEpochSecond());
        claims.put("exp", FIXED_NOW.plusSeconds(3600).getEpochSecond());
        claims.put("jti", "test-jti-001");
        claims.put("agent_type", "assistant");
        claims.put("agent_model", "gpt-4");
        claims.put("agent_version", "2025-03");
        claims.put("agent_provider", "openai.com");
        claims.put("agent_instance_id", "inst-abc-123");
        claims.put("agent_context_id", "ctx-session-456");
        claims.put("agent_capabilities", List.of("email:read", "calendar:read"));
        return claims;
    }
}
