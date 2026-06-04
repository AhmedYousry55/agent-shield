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
package com.agentshield.identity.integration;

import com.agentshield.core.exception.AttestationException;
import com.agentshield.core.exception.TokenValidationException;
import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.AgentType;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.Capability;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.spi.SigningConfig;
import com.agentshield.core.spi.ValidationConfig;
import com.agentshield.core.util.Clock;
import com.agentshield.identity.key.InMemoryKeyStore;
import com.agentshield.identity.provider.NimbusTokenProvider;
import com.agentshield.identity.token.AgentClaimsSet;
import com.agentshield.identity.token.AgentSecurityContextFactory;
import com.agentshield.identity.token.AgentTokenBuilder;
import com.agentshield.identity.token.AgentTokenParser;
import com.agentshield.identity.token.AgentTokenRequest;
import com.agentshield.identity.token.AgentTokenValidator;
import com.agentshield.identity.token.DelegationPolicy;
import com.agentshield.identity.token.EphemeralTokenRequest;
import com.agentshield.identity.token.ValidationPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * End-to-end integration tests proving the complete OIDC-A token pipeline:
 * {@link AgentTokenBuilder} &rarr; JWT string &rarr; {@link AgentTokenValidator}
 * &rarr; {@link AgentSecurityContext}.
 *
 * @since 1.0.0
 */
class AgentTokenEndToEndTest {

    private static final Instant FIXED_NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    private static final String ISSUER = "https://auth.agentshield.dev";
    private static final String AUDIENCE = "https://api.example.com";
    private static final SigningConfig ES256 = SigningConfig.of("ES256");

    private final AtomicInteger jtiCounter = new AtomicInteger();

    private InMemoryKeyStore keyStore;
    private NimbusTokenProvider tokenProvider;
    private AgentTokenBuilder tokenBuilder;
    private AgentTokenValidator validator;
    private AgentTokenParser parser;

    @BeforeEach
    void setUp() {
        keyStore = new InMemoryKeyStore();
        tokenProvider = new NimbusTokenProvider(keyStore);
        tokenBuilder = new AgentTokenBuilder(
                tokenProvider, keyStore, Clock.fixed(FIXED_NOW),
                () -> "e2e-jti-" + jtiCounter.incrementAndGet());
        AgentSecurityContextFactory contextFactory =
                new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        validator = new AgentTokenValidator(
                tokenProvider, keyStore, null,
                (chain, policy) -> { }, // no-op delegation validator
                contextFactory, Clock.fixed(FIXED_NOW));
        parser = new AgentTokenParser(tokenProvider, keyStore);
    }

    // ---- Test 1: Full Agent Lifecycle ----

    @Test
    void fullAgentLifecycle() {
        // 1. Build identity with capabilities
        AgentIdentity identity = AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-e2e-001")
                .capabilities(Set.of(
                        new Capability("email:read", "Read emails", Set.of()),
                        new Capability("calendar:manage", "Manage calendar", Set.of())))
                .build();

        // 2. Build delegation chain
        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("employee_123")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read", "calendar:manage"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Manage email and calendar on behalf of employee")
                .build();

        // 3. Build attestation
        Attestation attestation = Attestation.builder()
                .format("eat+jwt")
                .token("att-proof-xyz")
                .trustLevel(TrustLevel.VERIFIED)
                .lastVerified(FIXED_NOW.minusSeconds(300))
                .provider("anthropic-attestation-service")
                .build();

        // 4. Build the JWT
        String jwt = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .attestation(attestation)
                .signingConfig(ES256)
                .build());

        // 5. Print JWT for manual jwt.io verification
        System.out.println("=== JWT for jwt.io (Test 1: Full Agent Lifecycle) ===");
        System.out.println(jwt);
        System.out.println("=== End JWT ===");

        // 6. Validate
        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .delegationPolicy(DelegationPolicy.builder().build())
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext context = validator.validate(jwt, policy);

        // 7. Assert identity
        assertThat(context.identity().agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(context.identity().agentModel()).isEqualTo("claude-3");
        assertThat(context.identity().agentProvider()).isEqualTo("anthropic.com");

        // 8. Assert delegation
        assertThat(context.delegationChain()).isNotNull();
        assertThat(context.delegationChain().steps()).hasSize(1);
        assertThat(context.delegationChain().originalDelegator().delegatorSubject())
                .isEqualTo("employee_123");

        // 9. Assert attestation
        assertThat(context.attestation()).isNotNull();
        assertThat(context.attestation().trustLevel()).isEqualTo(TrustLevel.VERIFIED);

        // 10. Assert capabilities
        assertThat(context.hasCapability("email:read")).isTrue();
        assertThat(context.hasCapability("admin:delete")).isFalse();

        // 11. Assert effective scopes (intersection of delegated & capabilities)
        assertThat(context.effectiveScopes())
                .containsExactlyInAnyOrder("email:read", "calendar:manage");

        // 12. Assert token ID present
        assertThat(context.tokenId()).isNotNull();
    }

    // ---- Test 2: Ephemeral Token Lifecycle ----

    @Test
    void ephemeralTokenLifecycle() {
        // Build and validate parent token to get a security context
        AgentIdentity identity = AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-e2e-001")
                .capabilities(Set.of(
                        new Capability("email:read", "Read emails", Set.of()),
                        new Capability("calendar:manage", "Manage calendar", Set.of())))
                .build();

        DelegationStep step = DelegationStep.builder()
                .delegatorSubject("employee_123")
                .delegateSubject("agent:claude-3")
                .grantedScopes(Set.of("email:read", "calendar:manage"))
                .delegatedAt(FIXED_NOW.minusSeconds(60))
                .build();

        DelegationChain chain = DelegationChain.builder()
                .steps(List.of(step))
                .delegationPurpose("Email and calendar access")
                .build();

        String parentJwt = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .delegationChain(chain)
                .signingConfig(ES256)
                .build());

        ValidationPolicy parentPolicy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .delegationPolicy(DelegationPolicy.builder().build())
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext parentContext = validator.validate(parentJwt, parentPolicy);

        // Build ephemeral token scoped to email:read only
        String ephemeralJwt = tokenBuilder.buildEphemeralToken(
                EphemeralTokenRequest.builder()
                        .parentContext(parentContext)
                        .targetResource("https://api.gmail.com")
                        .scopes(Set.of("email:read"))
                        .ttl(Duration.ofSeconds(30))
                        .signingConfig(ES256)
                        .build());

        // Parse ephemeral token to inspect raw claims
        AgentClaimsSet claims = parser.parse(ephemeralJwt,
                ValidationConfig.builder()
                        .expectedIssuer(Set.of("anthropic.com"))
                        .expectedAudience("https://api.gmail.com")
                        .clockSkew(Duration.ofHours(24))
                        .build());

        assertThat(claims.getRawClaims().get("target_resource"))
                .isEqualTo("https://api.gmail.com");
        assertThat(claims.getRawClaims().get("ephemeral")).isEqualTo(true);
        assertThat(claims.getRawClaims().get("parent_jti")).isNotNull();

        // Validate ephemeral token through the full validator pipeline
        ValidationPolicy ephemeralPolicy = ValidationPolicy.builder()
                .trustedIssuers(Set.of("anthropic.com"))
                .expectedAudience("https://api.gmail.com")
                .clockSkew(Duration.ofHours(24))
                .build();

        AgentSecurityContext ephemeralContext = validator.validate(ephemeralJwt, ephemeralPolicy);

        // Ephemeral scopes should be narrowed to email:read only
        assertThat(ephemeralContext.effectiveScopes()).containsExactly("email:read");
        assertThat(ephemeralContext.effectiveScopes()).doesNotContain("calendar:manage");
    }

    // ---- Test 3: Token Rejected by Strict Policy ----

    @Test
    void tokenRejectedByStrictPolicy() {
        AgentIdentity identity = minimalIdentity();

        String jwt = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
                .identity(identity)
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        ValidationPolicy strictPolicy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .requireAttestation(true)
                .minimumTrustLevel(TrustLevel.VERIFIED)
                .clockSkew(Duration.ofHours(24))
                .build();

        assertThatThrownBy(() -> validator.validate(jwt, strictPolicy))
                .isInstanceOf(AttestationException.class)
                .satisfies(ex -> {
                    AttestationException ae = (AttestationException) ex;
                    assertThat(ae.getErrorCode()).isEqualTo("ATTESTATION-004");
                });
    }

    // ---- Test 4: Minimal Agent Token ----

    @Test
    void minimalAgentToken() {
        AgentIdentity identity = minimalIdentity();

        String jwt = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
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

        AgentSecurityContext context = validator.validate(jwt, policy);

        assertThat(context).isNotNull();
        assertThat(context.delegationChain()).isNull();
        assertThat(context.attestation()).isNull();
        assertThat(context.identity().capabilities()).isEmpty();
        assertThat(context.effectiveScopes()).isEmpty();
        assertThat(context.identity().agentType()).isEqualTo(AgentType.ASSISTANT);
        assertThat(context.identity().agentProvider()).isEqualTo("anthropic.com");
    }

    // ---- Test 5: Multiple Agents with Different Key Stores ----

    @Test
    void multipleAgentsWithDifferentKeyStores() {
        // Agent A
        InMemoryKeyStore keyStoreA = new InMemoryKeyStore();
        NimbusTokenProvider tokenProviderA = new NimbusTokenProvider(keyStoreA);
        AgentTokenBuilder builderA = new AgentTokenBuilder(
                tokenProviderA, keyStoreA, Clock.fixed(FIXED_NOW),
                () -> "agent-a-jti");
        AgentSecurityContextFactory ctxFactoryA =
                new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        AgentTokenValidator validatorA = new AgentTokenValidator(
                tokenProviderA, keyStoreA, null, null, ctxFactoryA, Clock.fixed(FIXED_NOW));

        // Agent B
        InMemoryKeyStore keyStoreB = new InMemoryKeyStore();
        NimbusTokenProvider tokenProviderB = new NimbusTokenProvider(keyStoreB);
        AgentTokenBuilder builderB = new AgentTokenBuilder(
                tokenProviderB, keyStoreB, Clock.fixed(FIXED_NOW),
                () -> "agent-b-jti");
        AgentSecurityContextFactory ctxFactoryB =
                new AgentSecurityContextFactory(Clock.fixed(FIXED_NOW));
        AgentTokenValidator validatorB = new AgentTokenValidator(
                tokenProviderB, keyStoreB, null, null, ctxFactoryB, Clock.fixed(FIXED_NOW));

        ValidationPolicy policy = ValidationPolicy.builder()
                .trustedIssuers(Set.of(ISSUER))
                .expectedAudience(AUDIENCE)
                .clockSkew(Duration.ofHours(24))
                .build();

        // Agent A's token
        String tokenA = builderA.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        // Agent B's token
        String tokenB = builderB.buildAgentToken(AgentTokenRequest.builder()
                .identity(minimalIdentity())
                .issuer(ISSUER)
                .audience(AUDIENCE)
                .expiry(FIXED_NOW.plusSeconds(3600))
                .signingConfig(ES256)
                .build());

        // A's token validates with A's validator
        AgentSecurityContext contextA = validatorA.validate(tokenA, policy);
        assertThat(contextA.identity().subject()).isEqualTo("agent:claude-3");

        // A's token rejected by B's validator (different key)
        assertThatThrownBy(() -> validatorB.validate(tokenA, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-002");
                });

        // B's token validates with B's validator
        AgentSecurityContext contextB = validatorB.validate(tokenB, policy);
        assertThat(contextB.identity().subject()).isEqualTo("agent:claude-3");

        // B's token rejected by A's validator (different key)
        assertThatThrownBy(() -> validatorA.validate(tokenB, policy))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getErrorCode()).isEqualTo("TOKEN-002");
                });
    }

    // ---- Helpers ----

    private AgentIdentity minimalIdentity() {
        return AgentIdentity.builder()
                .subject("agent:claude-3")
                .agentType(AgentType.ASSISTANT)
                .agentModel("claude-3")
                .agentVersion("2025-03")
                .agentProvider("anthropic.com")
                .agentInstanceId("inst-e2e-001")
                .build();
    }
}
