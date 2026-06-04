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

import com.agentshield.core.exception.AttestationException;
import com.agentshield.core.exception.DelegationChainException;
import com.agentshield.core.exception.TokenValidationException;
import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.Capability;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.spi.AttestationResult;
import com.agentshield.core.spi.AttestationVerifier;
import com.agentshield.core.spi.SigningConfig;
import com.agentshield.core.util.Clock;
import com.agentshield.identity.delegation.DelegationChainValidator;
import com.agentshield.identity.key.InMemoryKeyStore;
import com.agentshield.identity.provider.NimbusTokenProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentTokenValidatorTest {

    private static final Instant FIXED_NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    private static final String FIXED_JTI = "validator-test-jti-001";
    private static final SigningConfig ES256 = SigningConfig.of("ES256");
    private static final String ISSUER = "https://auth.agentshield.dev";
    private static final String AUDIENCE = "https://api.example.com";

    private InMemoryKeyStore keyStore;
    private NimbusTokenProvider tokenProvider;
    private AgentTokenBuilder tokenBuilder;
    private AgentTokenValidator validator;

    @BeforeEach
    void setUp() {
        keyStore = new InMemoryKeyStore();
        tokenProvider = new NimbusTokenProvider(keyStore);
        tokenBuilder = new AgentTokenBuilder(
                tokenProvider, keyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI);
        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        validator = new AgentTokenValidator(
                tokenProvider, keyStore, null, null, contextFactory, Clock.fixed(FIXED_NOW));
    }

    // ---- Valid Token Tests ----

    @Test
    void validate_validTokenWithAllClaims_returnsPopulatedContext() {
        AgentIdentity identity = fullIdentity();
        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .token("attestation-xyz")
                .trustLevel(TrustLevel.VERIFIED)
                .lastVerified(FIXED_NOW.minusSeconds(300))
                .provider("anthropic-attestation-service")
                .build();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read", "calendar:manage"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .evidence("proof-jwt")
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Manage email on behalf of Alice")
                .build();

        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .attestation(attestation)
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext context = validator.validate(token, policy);

        assertThat(context).isNotNull();
        assertThat(context.identity().subject()).isEqualTo("agent:claude-3");
        assertThat(context.identity().agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(context.identity().agentModel()).isEqualTo("claude-3");
        assertThat(context.identity().agentProvider()).isEqualTo("anthropic.com");
        assertThat(context.delegationChain()).isNotNull();
        assertThat(context.delegationChain().steps()).hasSize(1);
        assertThat(context.attestation()).isNotNull();
        assertThat(context.attestation().trustLevel()).isEqualTo(TrustLevel.VERIFIED);
        assertThat(context.tokenId()).isEqualTo(FIXED_JTI);
    }

    @Test
    void validate_validTokenWithMinimalClaims_returnsContextWithNullsForOptional() {
        AgentIdentity identity = minimalIdentity();

        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext context = validator.validate(token, policy);

        assertThat(context).isNotNull();
        assertThat(context.identity().subject()).isEqualTo("agent:claude-3");
        assertThat(context.delegationChain()).isNull();
        assertThat(context.attestation()).isNull();
        assertThat(context.identity().agentContextId()).isNull();
        assertThat(context.identity().capabilities()).isEmpty();
    }

    // ---- Token Validation Failure Tests ----

    @Test
    void validate_expiredToken_throwsTokenValidationException() {
        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(Instant.now().minusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofSeconds(1))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-001");
                });
    }

    @Test
    void validate_invalidSignature_throwsTokenValidationException() {
        InMemoryKeyStore otherKeyStore = new InMemoryKeyStore();
        NimbusTokenProvider otherTokenProvider = new NimbusTokenProvider(otherKeyStore);
        AgentTokenBuilder otherBuilder = new AgentTokenBuilder(
                otherTokenProvider, otherKeyStore, Clock.fixed(FIXED_NOW), () -> FIXED_JTI);

        String token = otherBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-002");
                });
    }

    @Test
    void validate_wrongAudience_throwsTokenValidationException() {
        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience("https://other-api.example.com")
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-003");
                });
    }

    @Test
    void validate_untrustedIssuer_throwsTokenValidationException() {
        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of("https://trusted.example.com"))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-004");
                });
    }

    @Test
    void validate_missingRequiredAgentClaim_throwsTokenValidationException() {
        // Create JWT without agent_type using raw claims
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", ISSUER);
        claims.put("sub", "agent:test");
        claims.put("aud", AUDIENCE);
        claims.put("iat", FIXED_NOW.getEpochSecond());
        claims.put("exp", FIXED_NOW.plusSeconds(3600).getEpochSecond());
        claims.put("jti", "test-jti");
        claims.put("agent_provider", "anthropic.com");
        // Deliberately omit agent_type

        String token = tokenProvider.createSignedJwt(claims, ES256);

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .requiredClaims(Set.of()) // don't let NimbusTokenProvider catch it
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-005");
                    assertThat(tve.getDetails()).containsEntry("claimName", "agent_type");
                });
    }

    // ---- Attestation Tests ----

    @Test
    void validate_policyRequiresAttestationButTokenHasNone_throwsAttestationException() {
        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .requireAttestation(true)
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(AttestationException.class)
                .satisfies(ex -> {
                    AttestationException ae = (AttestationException) ex;
                    assertThat(ae.getErrorCode()).isEqualTo("ATTESTATION-004");
                });
    }

    @Test
    void validate_policyRequiresVerifiedButTokenHasSelfDeclared_throwsAttestationException() {
        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .trustLevel(TrustLevel.SELF_DECLARED)
                .build();

        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .attestation(attestation)
                .signingConfig(ES256)
                .build());

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .requireAttestation(true)
                .minimumTrustLevel(TrustLevel.VERIFIED)
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(token, policy))
                .isInstanceOf(AttestationException.class)
                .satisfies(ex -> {
                    AttestationException ae = (AttestationException) ex;
                    assertThat(ae.getErrorCode()).isEqualTo("ATTESTATION-001");
                });
    }

    // ---- Delegation Tests ----

    @Test
    void validate_delegationChainWithScopeEscalation_throwsDelegationChainException() {
        AgentIdentity identity = minimalIdentity();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Access email")
                .build();

        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build());

        // Create a DelegationChainValidator that always throws scope escalation
        DelegationChainValidator escalationValidator = (ch, pol) -> {
            throw DelegationChainException.scopeEscalation(Set.of("admin:write"));
        };

        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        AgentTokenValidator validatorWithDelegation = new AgentTokenValidator(
                tokenProvider, keyStore, null, escalationValidator, contextFactory, Clock.fixed(FIXED_NOW));

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .delegationPolicy(DelegationPolicy.builder().build())
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validatorWithDelegation.validate(token, policy))
                .isInstanceOf(DelegationChainException.class)
                .satisfies(ex -> {
                    DelegationChainException dce = (DelegationChainException) ex;
                    assertThat(dce.getErrorCode()).isEqualTo("DELEGATION-001");
                });
    }

    @Test
    void validate_validTokenWithDelegation_effectiveScopesCorrectlyComputed() {
        AgentIdentity identity = AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-001")
                .capabilities(Set.of(
                        new Capability("email:read", "Read emails", Set.of()),
                        new Capability("calendar:manage", "Manage calendar", Set.of()),
                        new Capability("data:query", "Query data", Set.of())
                ))
                .build();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("user:alice")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read", "calendar:manage"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Manage email and calendar")
                .build();

        String token = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build());

        // Delegation validator that passes (no-op)
        DelegationChainValidator passingValidator = (ch, pol) -> { };

        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        AgentTokenValidator validatorWithDelegation = new AgentTokenValidator(
                tokenProvider, keyStore, null, passingValidator, contextFactory, Clock.fixed(FIXED_NOW));

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .delegationPolicy(DelegationPolicy.builder().build())
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext context = validatorWithDelegation.validate(token, policy);

        // Effective scopes = intersection of delegated scopes and agent capabilities
        // Delegated: email:read, calendar:manage
        // Capabilities: email:read, calendar:manage, data:query
        // Intersection: email:read, calendar:manage
        assertThat(context.effectiveScopes())
                .containsExactlyInAnyOrder("email:read", "calendar:manage");
        assertThat(context.effectiveScopes()).doesNotContain("data:query");
    }

    // ---- Null Input Tests ----

    @Test
    void validate_nullToken_throwsIllegalArgumentException() {
        ValidationPolicy policy = ValidationPolicy.builder().build();

        assertThatThrownBy(() -> validator.validate(null, policy))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("token must not be null");
    }

    // ---- Default Policy Tests ----

    @Test
    void validate_defaultPolicyOverload_succeeds() {
        // Use real-time so default 30s clock skew works
        Instant now = Instant.now();
        AgentTokenBuilder liveBuilder = new AgentTokenBuilder(
                tokenProvider, keyStore, Clock.fixed(now), () -> FIXED_JTI);
        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(now));
        AgentTokenValidator liveValidator = new AgentTokenValidator(
                tokenProvider, keyStore, null, null, contextFactory, Clock.fixed(now));

        String token = liveBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(now.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        AgentSecurityContext context = liveValidator.validate(token);

        assertThat(context).isNotNull();
        assertThat(context.identity().subject()).isEqualTo("agent:claude-3");
        assertThat(context.identity().agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(context.identity().agentProvider()).isEqualTo("anthropic.com");
    }

    // ---- Constructor Null Checks ----

    @Test
    void constructor_nullTokenProvider_throws() {
        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        assertThatThrownBy(() -> new AgentTokenValidator(
                null, keyStore, null, null, contextFactory, Clock.fixed(FIXED_NOW)))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("tokenProvider");
    }

    @Test
    void constructor_nullKeyProvider_throws() {
        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        assertThatThrownBy(() -> new AgentTokenValidator(
                tokenProvider, null, null, null, contextFactory, Clock.fixed(FIXED_NOW)))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("keyProvider");
    }

    @Test
    void constructor_nullContextFactory_throws() {
        assertThatThrownBy(() -> new AgentTokenValidator(
                tokenProvider, keyStore, null, null, null, Clock.fixed(FIXED_NOW)))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("contextFactory");
    }

    @Test
    void constructor_nullClock_throws() {
        AgentSecurityContextFactory contextFactory = new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        assertThatThrownBy(() -> new AgentTokenValidator(
                tokenProvider, keyStore, null, null, contextFactory, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("clock");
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

    private AgentIdentity fullIdentity() {
        return AgentIdentity.builder()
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
    }
}
