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
import com.agentshield.core.exception.AttestationException;
import com.agentshield.core.exception.TokenValidationException;
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.Attestation;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.core.model.DelegationConstraints;
import com.agentshield.core.model.DelegationStep;
import com.agentshield.core.model.TrustLevel;
import com.agentshield.core.spi.AttestationResult;
import com.agentshield.core.spi.AttestationVerifier;
import com.agentshield.core.spi.KeyProvider;
import com.agentshield.core.spi.TokenProvider;
import com.agentshield.core.spi.ValidationConfig;
import com.agentshield.core.util.Clock;
import com.agentshield.identity.delegation.DelegationChainValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Full validation pipeline for OIDC-A agent tokens.
 *
 * <p>This is the primary entry point for resource servers to authenticate
 * incoming agent tokens. It orchestrates:
 * <ol>
 *   <li>JWT parsing and signature verification</li>
 *   <li>OIDC-A agent claim validation</li>
 *   <li>Delegation chain validation (if present)</li>
 *   <li>Attestation verification (if required by policy)</li>
 *   <li>{@link AgentSecurityContext} construction</li>
 * </ol>
 *
 * <p>Optional dependencies ({@link AttestationVerifier} and
 * {@link DelegationChainValidator}) may be {@code null}; the
 * corresponding validation steps are skipped when the dependency is absent.
 *
 * @since 1.0.0
 */
public class AgentTokenValidator {

    private static final Logger LOG = LoggerFactory.getLogger(AgentTokenValidator.class);

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;
    private final AttestationVerifier attestationVerifier;
    private final DelegationChainValidator delegationChainValidator;
    private final AgentSecurityContextFactory contextFactory;
    private final Clock clock;

    /**
     * Constructs a new AgentTokenValidator.
     *
     * @param tokenProvider            the token provider for JWT parsing and signature verification
     * @param keyProvider              the key provider for cryptographic keys
     * @param attestationVerifier      the attestation verifier (may be {@code null} to skip attestation verification)
     * @param delegationChainValidator the delegation chain validator (may be {@code null} to skip chain validation)
     * @param contextFactory           the factory for building {@link AgentSecurityContext} from claims
     * @param clock                    the clock for timestamping
     * @throws NullPointerException if tokenProvider, keyProvider, contextFactory, or clock is null
     * @since 1.0.0
     */
    public AgentTokenValidator(TokenProvider tokenProvider,
                               KeyProvider keyProvider,
                               AttestationVerifier attestationVerifier,
                               DelegationChainValidator delegationChainValidator,
                               AgentSecurityContextFactory contextFactory,
                               Clock clock) {
        this.tokenProvider = Objects.requireNonNull(tokenProvider, "tokenProvider must not be null");
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
        this.attestationVerifier = attestationVerifier; // nullable
        this.delegationChainValidator = delegationChainValidator; // nullable
        this.contextFactory = Objects.requireNonNull(contextFactory, "contextFactory must not be null");
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
    }

    /**
     * Validates an OIDC-A agent token against the given policy.
     *
     * <p>Executes the full validation pipeline:
     * <ol>
     *   <li>Parse JWT and verify signature</li>
     *   <li>Verify required OIDC-A agent claims</li>
     *   <li>Validate delegation chain (if present and validator provided)</li>
     *   <li>Verify attestation (if policy requires it)</li>
     *   <li>Build and return {@link AgentSecurityContext}</li>
     * </ol>
     *
     * @param token  the serialized JWT string to validate
     * @param policy the validation policy to enforce
     * @return the authenticated {@link AgentSecurityContext}
     * @throws IllegalArgumentException                              if token is null
     * @throws TokenValidationException                              if JWT or claim validation fails
     * @throws com.agentshield.core.exception.DelegationChainException if delegation chain validation fails
     * @throws AttestationException                                  if attestation verification fails
     * @since 1.0.0
     */
    public AgentSecurityContext validate(String token, ValidationPolicy policy) {
        if (token == null) {
            throw new IllegalArgumentException("token must not be null");
        }
        Objects.requireNonNull(policy, "policy must not be null");

        // Step 1: Parse JWT and verify signature
        LOG.debug("Validating agent token: parsing and verifying signature");
        ValidationConfig config = buildValidationConfig(policy);
        Map<String, Object> rawClaims;
        try {
            rawClaims = tokenProvider.parseAndValidateJwt(token, config);
        } catch (TokenValidationException e) {
            throw e;
        } catch (AgentShieldException e) {
            throw new TokenValidationException(
                    "Token signature validation failed: " + e.getMessage(),
                    "TOKEN-002", Map.of(), e);
        }

        // Step 2: Wrap in AgentClaimsSet and verify required agent claims
        AgentClaimsSet claims = new AgentClaimsSet(rawClaims);
        verifyRequiredAgentClaims(claims, policy);
        LOG.debug("Agent token claims verified: sub={}, agent_type={}",
                claims.getSubject(), claims.getAgentType());

        // Step 3: Validate delegation chain (if present and validator provided)
        validateDelegationChain(claims, policy);

        // Step 4: Verify attestation (if policy requires it)
        verifyAttestation(claims, policy);

        // Step 5: Build AgentSecurityContext
        AgentSecurityContext context = contextFactory.buildFromClaims(claims);
        LOG.debug("Agent token validated successfully: sub={}, effectiveScopes={}",
                context.identity().subject(), context.effectiveScopes());
        return context;
    }

    /**
     * Validates an OIDC-A agent token using a default {@link ValidationPolicy}.
     *
     * <p>The default policy requires {@code agent_type} and {@code agent_provider}
     * claims, uses 30-second clock skew, does not restrict issuer or audience,
     * and does not require attestation.
     *
     * @param token the serialized JWT string to validate
     * @return the authenticated {@link AgentSecurityContext}
     * @throws IllegalArgumentException                              if token is null
     * @throws TokenValidationException                              if validation fails
     * @throws com.agentshield.core.exception.DelegationChainException if delegation chain validation fails
     * @throws AttestationException                                  if attestation verification fails
     * @since 1.0.0
     */
    public AgentSecurityContext validate(String token) {
        return validate(token, ValidationPolicy.builder().build());
    }

    /**
     * Builds a {@link ValidationConfig} from the given {@link ValidationPolicy}.
     */
    private ValidationConfig buildValidationConfig(ValidationPolicy policy) {
        return ValidationConfig.builder()
                .expectedIssuer(policy.trustedIssuers())
                .expectedAudience(policy.expectedAudience())
                .requiredClaims(policy.requiredClaims())
                .clockSkew(policy.clockSkew())
                .build();
    }

    /**
     * Verifies that the required OIDC-A agent claims are present.
     */
    private void verifyRequiredAgentClaims(AgentClaimsSet claims, ValidationPolicy policy) {
        if (!claims.hasRequiredAgentClaims()) {
            // Determine which specific claim is missing for a better error message
            if (claims.getRawClaims().get("agent_type") == null) {
                throw TokenValidationException.missingClaim("agent_type");
            }
            if (claims.getRawClaims().get("agent_provider") == null) {
                throw TokenValidationException.missingClaim("agent_provider");
            }
        }
    }

    /**
     * Validates the delegation chain if present and a validator is provided.
     */
    @SuppressWarnings("unchecked")
    private void validateDelegationChain(AgentClaimsSet claims, ValidationPolicy policy) {
        Optional<List<Map<String, Object>>> rawChain = claims.getDelegationChain();
        if (rawChain.isEmpty() || delegationChainValidator == null) {
            return;
        }

        LOG.debug("Validating delegation chain ({} steps)", rawChain.get().size());
        DelegationChain chain = deserializeDelegationChain(
                rawChain.get(), claims.getDelegationPurpose().orElse(null));
        delegationChainValidator.validate(chain, policy.delegationPolicy());
    }

    /**
     * Verifies attestation if the policy requires it.
     */
    private void verifyAttestation(AgentClaimsSet claims, ValidationPolicy policy) {
        if (!policy.requireAttestation()) {
            return;
        }

        Optional<Map<String, Object>> rawAttestation = claims.getAgentAttestation();
        if (rawAttestation.isEmpty()) {
            throw AttestationException.attestationRequired();
        }

        Attestation attestation = deserializeAttestation(rawAttestation.get());

        // Verify via AttestationVerifier if available
        if (attestationVerifier != null) {
            AttestationResult result = attestationVerifier.verify(attestation, claims.toAgentIdentity());
            if (!result.isValid()) {
                throw AttestationException.verificationFailed(result.reason());
            }
        }

        // Check trust level meets minimum
        if (attestation.trustLevel().ordinal() < policy.minimumTrustLevel().ordinal()) {
            throw AttestationException.verificationFailed(
                    "Trust level " + attestation.trustLevel()
                            + " does not meet minimum " + policy.minimumTrustLevel());
        }
    }

    /**
     * Deserializes a raw delegation chain from JWT claims.
     */
    private DelegationChain deserializeDelegationChain(List<Map<String, Object>> rawSteps,
                                                        String purpose) {
        List<DelegationStep> steps = new ArrayList<>(rawSteps.size());
        for (Map<String, Object> rawStep : rawSteps) {
            steps.add(deserializeDelegationStep(rawStep));
        }
        return DelegationChain.builder()
                .steps(steps)
                .delegationPurpose(purpose)
                .build();
    }

    /**
     * Deserializes a single delegation step from its raw map representation.
     */
    @SuppressWarnings("unchecked")
    private DelegationStep deserializeDelegationStep(Map<String, Object> raw) {
        DelegationStep.Builder builder = DelegationStep.builder()
                .delegatorSubject((String) raw.get("delegator"))
                .delegateSubject((String) raw.get("delegate"));

        Object scopes = raw.get("scopes");
        if (scopes instanceof List<?> scopeList) {
            builder.grantedScopes(new LinkedHashSet<>(
                    scopeList.stream().map(Object::toString).toList()));
        }

        Object constraints = raw.get("constraints");
        if (constraints instanceof Map<?, ?> constraintMap) {
            builder.constraints(deserializeConstraints((Map<String, Object>) constraintMap));
        }

        Object delegatedAt = raw.get("delegated_at");
        if (delegatedAt instanceof Number n) {
            builder.delegatedAt(Instant.ofEpochSecond(n.longValue()));
        }

        Object evidence = raw.get("evidence");
        if (evidence instanceof String s) {
            builder.evidence(s);
        }

        return builder.build();
    }

    /**
     * Deserializes delegation constraints from their raw map representation.
     */
    @SuppressWarnings("unchecked")
    private DelegationConstraints deserializeConstraints(Map<String, Object> raw) {
        DelegationConstraints.Builder builder = DelegationConstraints.builder();

        Object timeBound = raw.get("time_bound");
        if (timeBound instanceof String s) {
            builder.timeBound(s);
        }

        Object dataClassification = raw.get("data_classification");
        if (dataClassification instanceof List<?> list) {
            builder.dataClassification(new LinkedHashSet<>(
                    list.stream().map(Object::toString).toList()));
        }

        Object requiresApproval = raw.get("requires_approval");
        if (requiresApproval instanceof List<?> list) {
            builder.requiresApproval(new LinkedHashSet<>(
                    list.stream().map(Object::toString).toList()));
        }

        Map<String, Object> custom = new LinkedHashMap<>();
        for (Map.Entry<String, Object> entry : raw.entrySet()) {
            if (!"time_bound".equals(entry.getKey())
                    && !"data_classification".equals(entry.getKey())
                    && !"requires_approval".equals(entry.getKey())) {
                custom.put(entry.getKey(), entry.getValue());
            }
        }
        if (!custom.isEmpty()) {
            builder.custom(custom);
        }

        return builder.build();
    }

    /**
     * Deserializes an attestation from its raw map representation.
     */
    @SuppressWarnings("unchecked")
    private Attestation deserializeAttestation(Map<String, Object> raw) {
        Attestation.Builder builder = Attestation.builder()
                .format((String) raw.get("format"));

        Object token = raw.get("token");
        if (token instanceof String s) {
            builder.token(s);
        }

        Object trustLevel = raw.get("trust_level");
        if (trustLevel instanceof String s) {
            builder.trustLevel(TrustLevel.valueOf(s.toUpperCase()));
        }

        Object lastVerified = raw.get("last_verified");
        if (lastVerified instanceof Number n) {
            builder.lastVerified(Instant.ofEpochSecond(n.longValue()));
        }

        Object provider = raw.get("provider");
        if (provider instanceof String s) {
            builder.provider(s);
        }

        Object evidence = raw.get("evidence");
        if (evidence instanceof Map<?, ?> map) {
            builder.evidence((Map<String, Object>) map);
        }

        return builder.build();
    }
}
