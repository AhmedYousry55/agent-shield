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
import com.agentshield.core.exception.TokenValidationException;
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
import com.agentshield.identity.key.InMemoryKeyStore;
import com.agentshield.identity.provider.NimbusTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentTokenRoundtripTest {

    private static final Instant FIXED_NOW = Instant.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
    private static final String FIXED_JTI = "roundtrip-jti-001";
    private static final SigningConfig ES256 = SigningConfig.of("ES256");

    private InMemoryKeyStore keyStore;
    private NimbusTokenProvider tokenProvider;
    private AgentTokenBuilder builder;
    private AgentTokenParser parser;

    @BeforeEach
    void setUp() {
        keyStore = new InMemoryKeyStore();
        tokenProvider = new NimbusTokenProvider(keyStore);
        builder = new AgentTokenBuilder(
                tokenProvider, keyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI);
        parser = new AgentTokenParser(tokenProvider, keyStore);
    }

    // ---- Category 1: Full Identity Roundtrip ----

    @Test
    void fullRoundtrip_allFieldsPreserved() {
        AgentIdentity original = AgentIdentity.builder()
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

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(original)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

        // Verify raw claims
        assertThat(claims.getIssuer()).isEqualTo("https://auth.agentshield.dev");
        assertThat(claims.getAudience()).isEqualTo("https://api.example.com");
        assertThat(claims.getJwtId()).isEqualTo(FIXED_JTI);

        // Roundtrip to AgentIdentity
        AgentIdentity parsed = claims.toAgentIdentity();

        assertThat(parsed.subject()).isEqualTo(original.subject());
        assertThat(parsed.agentType()).isEqualTo(original.agentType());
        assertThat(parsed.agentModel()).isEqualTo(original.agentModel());
        assertThat(parsed.agentVersion()).isEqualTo(original.agentVersion());
        assertThat(parsed.agentProvider()).isEqualTo(original.agentProvider());
        assertThat(parsed.agentInstanceId()).isEqualTo(original.agentInstanceId());
        assertThat(parsed.agentContextId()).isEqualTo(original.agentContextId());
        assertThat(parsed.issuedAt()).isEqualTo(FIXED_NOW);
        assertThat(parsed.expiresAt()).isEqualTo(FIXED_NOW.plusSeconds(3600));

        Set<String> originalCapIds = original.capabilities().stream()
                .map(Capability::id).collect(Collectors.toSet());
        Set<String> parsedCapIds = parsed.capabilities().stream()
                .map(Capability::id).collect(Collectors.toSet());
        assertThat(parsedCapIds).isEqualTo(originalCapIds);
    }

    @Test
    void fullRoundtrip_minimalIdentity_optionalClaimsAbsent() {
        AgentIdentity original = minimalIdentity();

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(original)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

        AgentIdentity parsed = claims.toAgentIdentity();

        assertThat(parsed.subject()).isEqualTo("agent:claude-3");
        assertThat(parsed.agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(parsed.agentContextId()).isNull();
        assertThat(parsed.capabilities()).isEmpty();

        assertThat(claims.getDelegatorSubject()).isEmpty();
        assertThat(claims.getDelegationChain()).isEmpty();
        assertThat(claims.getDelegationPurpose()).isEmpty();
        assertThat(claims.getAgentAttestation()).isEmpty();
    }

    @Test
    void fullRoundtrip_parseWithDefaultConfig_succeeds() {
        // Use system clock so the default 30s clock skew works
        Instant now = Instant.now();
        AgentTokenBuilder liveBuilder = new AgentTokenBuilder(
                tokenProvider, keyStore, Clock.fixed(now), () -> FIXED_JTI);
        AgentIdentity original = minimalIdentity();

        String token = liveBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(original)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(now.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        // Use the convenience overload with no config
        AgentClaimsSet claims = parser.parse(token);

        assertThat(claims.getSubject()).isEqualTo("agent:claude-3");
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claims.getAgentProvider()).isEqualTo("anthropic.com");
    }

    // ---- Category 2: Delegation Roundtrip ----

    @Test
    void delegationRoundtrip_singleStep_chainPreserved() {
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
                .delegationPurpose("Manage email on behalf of Alice")
                .build();

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

        assertThat(claims.getDelegatorSubject()).contains("user:alice");
        assertThat(claims.getDelegationPurpose())
                .contains("Manage email on behalf of Alice");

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
    }

    @Test
    void delegationRoundtrip_multiStep_allStepsPreserved() {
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

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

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

    // ---- Category 3: Attestation Roundtrip ----

    @Test
    void attestationRoundtrip_fullAttestation_allFieldsPreserved() {
        AgentIdentity identity = minimalIdentity();

        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .token("attestation-token-xyz")
                .trustLevel(TrustLevel.VERIFIED)
                .lastVerified(FIXED_NOW.minusSeconds(300))
                .provider("anthropic-attestation-service")
                .build();

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .attestation(attestation)
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

        Map<String, Object> attestationMap = claims.getAgentAttestation().orElseThrow();
        assertThat(attestationMap.get("format")).isEqualTo("eat+jwt");
        assertThat(attestationMap.get("token")).isEqualTo("attestation-token-xyz");
        assertThat(attestationMap.get("trust_level")).isEqualTo("verified");
        assertThat(((Number) attestationMap.get("last_verified")).longValue())
                .isEqualTo(FIXED_NOW.minusSeconds(300).getEpochSecond());
        assertThat(attestationMap.get("provider")).isEqualTo("anthropic-attestation-service");
    }

    @Test
    void attestationRoundtrip_minimalAttestation_onlyRequiredFields() {
        AgentIdentity identity = minimalIdentity();

        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .trustLevel(TrustLevel.SELF_DECLARED)
                .build();

        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .attestation(attestation)
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com"));

        Map<String, Object> attestationMap = claims.getAgentAttestation().orElseThrow();
        assertThat(attestationMap.get("format")).isEqualTo("eat+jwt");
        assertThat(attestationMap.get("trust_level")).isEqualTo("self_declared");
        assertThat(attestationMap).doesNotContainKey("token");
        assertThat(attestationMap).doesNotContainKey("last_verified");
    }

    // ---- Category 4: Ephemeral Token Roundtrip ----

    @Test
    void ephemeralRoundtrip_ephemeralClaimsPresent() {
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

        AgentClaimsSet claims = parser.parse(token,
                validationConfig("anthropic.com", "https://email.example.com/api"));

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

        // Agent identity subset
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claims.getAgentProvider()).isEqualTo("anthropic.com");
        assertThat(claims.getAgentInstanceId()).isEqualTo("inst-001");
    }

    // ---- Category 5: Negative Tests ----

    @Test
    void parse_wrongKey_throws() {
        InMemoryKeyStore otherKeyStore = new InMemoryKeyStore();
        NimbusTokenProvider otherTokenProvider = new NimbusTokenProvider(otherKeyStore);
        AgentTokenBuilder otherBuilder = new AgentTokenBuilder(
                otherTokenProvider, otherKeyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI);

        String token = otherBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        assertThatThrownBy(() -> parser.parse(token,
                validationConfig("https://auth.agentshield.dev", "https://api.example.com")))
                .isInstanceOf(AgentShieldException.class);
    }

    @Test
    void parse_expiredToken_throws() {
        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(Instant.now().minusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationConfig strictConfig = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.agentshield.dev"))
                .expectedAudience("https://api.example.com")
                .clockSkew(Duration.ofSeconds(1))
                .build();

        assertThatThrownBy(() -> parser.parse(token, strictConfig))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-001");
                });
    }

    @Test
    void parse_missingAgentType_defaultConfig_throws() {
        // Use current time so default 30s clock skew works
        Instant now = Instant.now();

        // Create JWT directly without agent_type claim
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "https://auth.agentshield.dev");
        claims.put("sub", "agent:test");
        claims.put("aud", "https://api.example.com");
        claims.put("iat", now.getEpochSecond());
        claims.put("exp", now.plusSeconds(3600).getEpochSecond());
        claims.put("jti", "test-jti");
        claims.put("agent_provider", "anthropic.com");
        // Deliberately omit agent_type

        String token = tokenProvider.createSignedJwt(claims, ES256);

        // Default config requires agent_type — NimbusTokenProvider catches it first
        assertThatThrownBy(() -> parser.parse(token))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-005");
                });
    }

    @Test
    void parse_missingAgentType_noRequiredClaimsConfig_throwsToken009() {
        // Create JWT without agent_type but with a config that doesn't require it
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "https://auth.agentshield.dev");
        claims.put("sub", "agent:test");
        claims.put("aud", "https://api.example.com");
        claims.put("iat", FIXED_NOW.getEpochSecond());
        claims.put("exp", FIXED_NOW.plusSeconds(3600).getEpochSecond());
        claims.put("jti", "test-jti");
        claims.put("agent_provider", "anthropic.com");
        // Deliberately omit agent_type

        String token = tokenProvider.createSignedJwt(claims, ES256);

        // Config with no requiredClaims — NimbusTokenProvider won't catch it,
        // but AgentTokenParser's hasRequiredAgentClaims() check will
        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.agentshield.dev"))
                .expectedAudience("https://api.example.com")
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> parser.parse(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-009");
                });
    }

    @Test
    void parse_wrongIssuer_throws() {
        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://trusted.example.com"))
                .expectedAudience("https://api.example.com")
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> parser.parse(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-004");
                });
    }

    @Test
    void parse_wrongAudience_throws() {
        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.agentshield.dev"))
                .expectedAudience("https://other-api.example.com")
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> parser.parse(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-003");
                });
    }

    @Test
    void parseWithoutValidation_returnsClaimsWithoutSignatureCheck() {
        String token = builder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        AgentClaimsSet claims = parser.parseWithoutValidation(token);

        assertThat(claims.getSubject()).isEqualTo("agent:claude-3");
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(claims.getAgentProvider()).isEqualTo("anthropic.com");
        assertThat(claims.getIssuer()).isEqualTo("https://auth.agentshield.dev");
    }

    @Test
    void parseWithoutValidation_wrongKey_stillReturnsClaims() {
        InMemoryKeyStore otherKeyStore = new InMemoryKeyStore();
        NimbusTokenProvider otherTokenProvider = new NimbusTokenProvider(otherKeyStore);
        AgentTokenBuilder otherBuilder = new AgentTokenBuilder(
                otherTokenProvider, otherKeyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI);

        String token = otherBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer("https://auth.agentshield.dev")
                .audience("https://api.example.com")
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        // Should succeed despite wrong key — no signature check
        AgentClaimsSet claims = parser.parseWithoutValidation(token);

        assertThat(claims.getSubject()).isEqualTo("agent:claude-3");
        assertThat(claims.getAgentType()).isEqualTo(AgentType.ASSISTANT);
    }

    @Test
    void parseWithoutValidation_invalidFormat_throws() {
        assertThatThrownBy(() -> parser.parseWithoutValidation("not-a-jwt"))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-006");
                });
    }

    // ---- Constructor null checks ----

    @Test
    void constructor_nullTokenProvider_throws() {
        assertThatThrownBy(() -> new AgentTokenParser(null, keyStore))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("tokenProvider");
    }

    @Test
    void constructor_nullKeyProvider_throws() {
        assertThatThrownBy(() -> new AgentTokenParser(tokenProvider, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("keyProvider");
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

    private ValidationConfig validationConfig(String issuer, String audience) {
        return ValidationConfig.builder()
                .expectedIssuer(Set.of(issuer))
                .expectedAudience(audience)
                .clockSkew(Duration.ofHours(24))
                .build();
    }
}
