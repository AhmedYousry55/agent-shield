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

import com.agentshield.core.exception.AgentShieldException;
import com.agentshield.core.exception.InsufficientCapabilityException;
import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.Capability;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationConstraints;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.spi.SigningConfig;
import com.agentshield.core.spi.ValidationConfig;
import com.agentshield.core.util.Clock;
import com.agentshield.core.util.IdGenerator;
import com.agentshield.identity.key.InMemoryKeyStore;
import com.agentshield.identity.provider.NimbusTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentTokenBuilderTest {

    private static final Instant FIXED_NOW = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    private static final String FIXED_JTI = "test-jti-001";
    private static final SigningConfig ES256 = SigningConfig.of("ES256");

    private InMemoryKeyStore keyStore;
    private NimbusTokenProvider tokenProvider;
    private AgentTokenBuilder builder;

    @BeforeEach
    void setUp() {
        keyStore = new InMemoryKeyStore();
        tokenProvider = new NimbusTokenProvider(keyStore);
        builder = new AgentTokenBuilder(
                tokenProvider,
                keyStore,
                Clock.fixed(FIXED_NOW),
                () -> FIXED_JTI
        );
    }

    // ---- Constructor tests ----

    @Test
    void constructor_nullTokenProvider_throws() {
        assertThatThrownBy(() -> new AgentTokenBuilder(null, keyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("tokenProvider");
    }

    @Test
    void constructor_nullKeyProvider_throws() {
        assertThatThrownBy(() -> new AgentTokenBuilder(tokenProvider, null, Clock.fixed(FIXED_NOW), () -> FIXED_JTI))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("keyProvider");
    }

    @Test
    void constructor_nullClock_throws() {
        assertThatThrownBy(() -> new AgentTokenBuilder(tokenProvider, keyStore, null, () -> FIXED_JTI))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("clock");
    }

    @Test
    void constructor_nullIdGenerator_throws() {
        assertThatThrownBy(() -> new AgentTokenBuilder(tokenProvider, keyStore, Clock.fixed(FIXED_NOW), null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("idGenerator");
    }

    // ---- buildAgentToken tests ----

    @Test
    void buildAgentToken_fullIdentity_allOidcaClaimsPresent() {
        AgentIdentity identity = AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-001")
                .agentContextId("ctx-abc")
                .capabilities(Set.of(
                        new Capability("email:read", "Read emails", Set.of()),
                        new Capability("calendar:manage", "Manage calendar", Set.of())
                ))
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        // Standard OIDC claims
        assertThat(claims.getIssuer()).isEqualTo("https://auth.agentshield.dev");
        assertThat(claims.getSubject()).isEqualTo("agent:claude-3");
        assertThat(claims.getAudience()).isEqualTo("https://api.example.com");
        assertThat(claims.getIssuedAt()).isEqualTo(FIXED_NOW);
        assertThat(claims.getExpirationTime()).isEqualTo(FIXED_NOW.plusSeconds(3600));
        assertThat(claims.getJwtId()).isEqualTo(FIXED_JTI);

        // OIDC-A agent identity claims
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claims.getAgentModel()).isEqualTo("claude-3");
        assertThat(claims.getAgentVersion()).isEqualTo("2025-03");
        assertThat(claims.getAgentProvider()).isEqualTo("anthropic.com");
        assertThat(claims.getAgentInstanceId()).isEqualTo("inst-001");
        assertThat(claims.getAgentContextId()).contains("ctx-abc");

        // Capabilities
        assertThat(claims.getAgentCapabilities())
                .containsExactlyInAnyOrder("email:read", "calendar:manage");
    }

    @Test
    void buildAgentToken_withDelegationChain_delegationClaimsSerialized() {
        AgentIdentity identity = minimalIdentity();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read", "calendar:read"))
                .constraints(DelegationConstraints.builder()
                        .timeBound("business_hours")
                        .dataClassification(Set.of("public", "internal"))
                        .build())
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .evidence("delegation-proof-jwt")
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Manage email and calendar on behalf of Alice")
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        assertThat(claims.getDelegatorSubject()).contains("user:alice");
        assertThat(claims.getDelegationPurpose())
                .contains("Manage email and calendar on behalf of Alice");

        List<Map<String, Object>> chainClaims = claims.getDelegationChain().orElseThrow();
        assertThat(chainClaims).hasSize(1);

        Map<String, Object> stepMap = chainClaims.get(0);
        assertThat(stepMap.get("delegator")).isEqualTo("user:alice");
        assertThat(stepMap.get("delegate")).isEqualTo("agent:claude-3");
        assertThat(stepMap.get("evidence")).isEqualTo("delegation-proof-jwt");

        @SuppressWarnings("unchecked")
        List<String> scopes = (List<String>) stepMap.get("scopes");
        assertThat(scopes).containsExactlyInAnyOrder("email:read", "calendar:read");

        @SuppressWarnings("unchecked")
        Map<String, Object> constraints = (Map<String, Object>) stepMap.get("constraints");
        assertThat(constraints.get("time_bound")).isEqualTo("business_hours");

        @SuppressWarnings("unchecked")
        List<String> dataClassification = (List<String>) constraints.get("data_classification");
        assertThat(dataClassification).containsExactlyInAnyOrder("public", "internal");

        assertThat(((Number) stepMap.get("delegated_at")).longValue())
                .isEqualTo(FIXED_NOW.minusSeconds(60).getEpochSecond());
    }

    @Test
    void buildAgentToken_multiStepDelegationChain_allStepsSerialized() {
        AgentIdentity identity = minimalIdentity();

        DelegationStep step1 = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:assistant-A")
                .grantedScopes(Set.of("email:read", "calendar:read"))
                .delegatedAt(FIXED_NOW.minusSeconds(120))
                .evidence("proof-step1")
                .build();

        DelegationStep step2 = DelegationStep.builder()
                .delegatorSubject("agent:assistant-A")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .evidence("proof-step2")
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step1, step2))
                .delegationPurpose("Sub-delegate email access")
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        assertThat(claims.getDelegatorSubject()).contains("user:alice");

        List<Map<String, Object>> chainClaims = claims.getDelegationChain().orElseThrow();
        assertThat(chainClaims).hasSize(2);

        assertThat(chainClaims.get(0).get("delegator")).isEqualTo("user:alice");
        assertThat(chainClaims.get(0).get("delegate")).isEqualTo("agent:assistant-A");
        assertThat(chainClaims.get(0).get("evidence")).isEqualTo("proof-step1");

        assertThat(chainClaims.get(1).get("delegator")).isEqualTo("agent:assistant-A");
        assertThat(chainClaims.get(1).get("delegate")).isEqualTo("agent:claude-3");
        assertThat(chainClaims.get(1).get("evidence")).isEqualTo("proof-step2");

        @SuppressWarnings("unchecked")
        List<String> step2Scopes = (List<String>) chainClaims.get(1).get("scopes");
        assertThat(step2Scopes).containsExactly("email:read");
    }

    @Test
    void buildAgentToken_delegationWithCustomConstraints_customEntriesSerialized() {
        AgentIdentity identity = minimalIdentity();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read"))
                .constraints(DelegationConstraints.builder()
                        .timeBound("business_hours")
                        .requiresApproval(Set.of("financial", "personnel"))
                        .custom(Map.of("max_records", 100, "region", "us-east"))
                        .build())
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Read emails with constraints")
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        List<Map<String, Object>> chainClaims = claims.getDelegationChain().orElseThrow();
        @SuppressWarnings("unchecked")
        Map<String, Object> constraints = (Map<String, Object>) chainClaims.get(0).get("constraints");

        assertThat(constraints.get("time_bound")).isEqualTo("business_hours");

        @SuppressWarnings("unchecked")
        List<String> requiresApproval = (List<String>) constraints.get("requires_approval");
        assertThat(requiresApproval).containsExactlyInAnyOrder("financial", "personnel");

        assertThat(((Number) constraints.get("max_records")).intValue()).isEqualTo(100);
        assertThat(constraints.get("region")).isEqualTo("us-east");
    }

    @Test
    void buildAgentToken_withAttestation_attestationClaimPresent() {
        AgentIdentity identity = minimalIdentity();

        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .token("attestation-token-123")
                .trustLevel(TrustLevel.VERIFIED)
                .lastVerified(FIXED_NOW.minusSeconds(300))
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .attestation(attestation)
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        Map<String, Object> attestationMap = claims.getAgentAttestation().orElseThrow();
        assertThat(attestationMap.get("format")).isEqualTo("eat+jwt");
        assertThat(attestationMap.get("token")).isEqualTo("attestation-token-123");
        assertThat(attestationMap.get("trust_level")).isEqualTo("verified");
        assertThat(((Number) attestationMap.get("last_verified")).longValue())
                .isEqualTo(FIXED_NOW.minusSeconds(300).getEpochSecond());
    }

    @Test
    void buildAgentToken_attestationWithNullOptionals_onlyRequiredFieldsSerialized() {
        AgentIdentity identity = minimalIdentity();

        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .trustLevel(TrustLevel.SELF_DECLARED)
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .attestation(attestation)
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        Map<String, Object> attestationMap = claims.getAgentAttestation().orElseThrow();
        assertThat(attestationMap.get("format")).isEqualTo("eat+jwt");
        assertThat(attestationMap.get("trust_level")).isEqualTo("self_declared");
        assertThat(attestationMap).doesNotContainKey("token");
        assertThat(attestationMap).doesNotContainKey("last_verified");
    }

    @Test
    void buildAgentToken_optionalClaimsOmittedWhenNull() {
        AgentIdentity identity = AgentIdentity.builder()
                .subject("agent:minimal")
                .agentType(AgentType.TOOL)
                .agentModel("tool-v1")
                .agentVersion("1.0")
                .agentProvider("tools.example.com")
                .agentInstanceId("inst-min")
                .build();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        // Optional claims should be absent
        assertThat(claims.getAgentContextId()).isEmpty();
        assertThat(claims.getDelegatorSubject()).isEmpty();
        assertThat(claims.getDelegationChain()).isEmpty();
        assertThat(claims.getDelegationPurpose()).isEmpty();
        assertThat(claims.getAgentAttestation()).isEmpty();
        assertThat(claims.getAgentCapabilities()).isEmpty();
    }

    @Test
    void buildAgentToken_usesInjectedClockAndIdGenerator() {
        AgentIdentity identity = minimalIdentity();

        AgentTokenRequest request = AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build();

        String token = builder.buildAgentToken(request);
        AgentClaimsSet claims = parseToken(token, "https://auth.agentshield.dev", "https://api.example.com");

        assertThat(claims.getIssuedAt()).isEqualTo(FIXED_NOW);
        assertThat(claims.getJwtId()).isEqualTo(FIXED_JTI);
    }

    // ---- buildEphemeralToken tests ----

    @Test
    void buildEphemeralToken_validRequest_shortTtlAndRestrictedScopes() {
        AgentSecurityContext parentContext = parentContext(
                Set.of("email:read", "calendar:read", "data:query"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://email.example.com/api")
                .scopes(Set.of("email:read"))
                .ttl(Duration.ofSeconds(60))
                .signingConfig(ES256)
                .build();

        String token = builder.buildEphemeralToken(request);
        AgentClaimsSet claims = parseToken(token, "anthropic.com", "https://email.example.com/api");

        // Ephemeral-specific claims
        assertThat(claims.getRawClaims().get("ephemeral")).isEqualTo(true);
        assertThat(claims.getRawClaims().get("target_resource"))
                .isEqualTo("https://email.example.com/api");
        assertThat(claims.getRawClaims().get("parent_jti")).isEqualTo("parent-token-001");

        // Short TTL
        long iat = claims.getIssuedAt().getEpochSecond();
        long exp = claims.getExpirationTime().getEpochSecond();
        assertThat(exp - iat).isEqualTo(60);

        // Restricted scopes
        assertThat(claims.getAgentCapabilities()).containsExactly("email:read");

        // Agent identity claims
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claims.getAgentProvider()).isEqualTo("anthropic.com");
        assertThat(claims.getAgentInstanceId()).isEqualTo("inst-001");
    }

    @Test
    void buildEphemeralToken_scopeEscalation_throws() {
        AgentSecurityContext parentContext = parentContext(Set.of("email:read"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://api.example.com")
                .scopes(Set.of("email:read", "admin:delete"))
                .ttl(Duration.ofSeconds(60))
                .signingConfig(ES256)
                .build();

        assertThatThrownBy(() -> builder.buildEphemeralToken(request))
                .isInstanceOf(InsufficientCapabilityException.class)
                .satisfies(ex -> {
                    InsufficientCapabilityException ice = (InsufficientCapabilityException) ex;
                    assertThat(ice.getErrorCode()).isEqualTo("CAPABILITY-002");
                    assertThat(ice.getDetails()).containsEntry("requiredScope", "admin:delete");
                });
    }

    @Test
    void buildEphemeralToken_ttlTooLong_throws() {
        AgentSecurityContext parentContext = parentContext(Set.of("email:read"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://api.example.com")
                .scopes(Set.of("email:read"))
                .ttl(Duration.ofMinutes(10))
                .signingConfig(ES256)
                .build();

        assertThatThrownBy(() -> builder.buildEphemeralToken(request))
                .isInstanceOf(AgentShieldException.class)
                .satisfies(ex -> {
                    AgentShieldException ase = (AgentShieldException) ex;
                    assertThat(ase.getErrorCode()).isEqualTo("TOKEN-030");
                });
    }

    @Test
    void buildEphemeralToken_ttlTooShort_throws() {
        AgentSecurityContext parentContext = parentContext(Set.of("email:read"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://api.example.com")
                .scopes(Set.of("email:read"))
                .ttl(Duration.ofSeconds(5))
                .signingConfig(ES256)
                .build();

        assertThatThrownBy(() -> builder.buildEphemeralToken(request))
                .isInstanceOf(AgentShieldException.class)
                .satisfies(ex -> {
                    AgentShieldException ase = (AgentShieldException) ex;
                    assertThat(ase.getErrorCode()).isEqualTo("TOKEN-030");
                });
    }

    @Test
    void buildEphemeralToken_ttlExactMinimum_succeeds() {
        AgentSecurityContext parentContext = parentContext(Set.of("email:read"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://api.example.com")
                .scopes(Set.of("email:read"))
                .ttl(Duration.ofSeconds(10))
                .signingConfig(ES256)
                .build();

        String token = builder.buildEphemeralToken(request);
        AgentClaimsSet claims = parseToken(token, "anthropic.com", "https://api.example.com");

        long iat = claims.getIssuedAt().getEpochSecond();
        long exp = claims.getExpirationTime().getEpochSecond();
        assertThat(exp - iat).isEqualTo(10);
    }

    @Test
    void buildEphemeralToken_ttlExactMaximum_succeeds() {
        AgentSecurityContext parentContext = parentContext(Set.of("email:read"));

        EphemeralTokenRequest request = EphemeralTokenRequest.builder()
                .parentContext(parentContext)
                .targetResource("https://api.example.com")
                .scopes(Set.of("email:read"))
                .ttl(Duration.ofMinutes(5))
                .signingConfig(ES256)
                .build();

        String token = builder.buildEphemeralToken(request);
        AgentClaimsSet claims = parseToken(token, "anthropic.com", "https://api.example.com");

        long iat = claims.getIssuedAt().getEpochSecond();
        long exp = claims.getExpirationTime().getEpochSecond();
        assertThat(exp - iat).isEqualTo(300);
    }

    // ---- Helpers ----

    private AgentIdentity minimalIdentity() {
        return AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-001")
                .build();
    }

    private AgentSecurityContext parentContext(Set<String> effectiveScopes) {
        return AgentSecurityContext.builder()
                .identity(AgentIdentity.builder()
                        .subject("agent:claude-3")
                        .agentType(AgentType.ASSISTANT)
                        .agentModel("claude-3")
                        .agentVersion("2025-03")
                        .agentProvider("anthropic.com")
                        .agentInstanceId("inst-001")
                        .build())
                .effectiveScopes(effectiveScopes)
                .authenticatedAt(FIXED_NOW.minusSeconds(120))
                .tokenId("parent-token-001")
                .build();
    }

    private AgentClaimsSet parseToken(String token, String expectedIssuer, String expectedAudience) {
        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of(expectedIssuer))
                .expectedAudience(expectedAudience)
                .clockSkew(Duration.ofHours(24))
                .build();
        Map<String, Object> rawClaims = tokenProvider.parseAndValidateJwt(token, config);
        return new AgentClaimsSet(rawClaims);
    }
}
