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
package com.agentshield.identity.provider;

import com.agentshield.core.exception.AgentShieldException;
import com.agentshield.core.exception.TokenValidationException;
import com.agentshield.core.spi.EncryptionConfig;
import com.agentshield.core.spi.JwkSet;
import com.agentshield.core.spi.KeyProvider;
import com.agentshield.core.spi.SigningConfig;
import com.agentshield.core.spi.TokenProvider;
import com.agentshield.core.spi.ValidationConfig;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWEHeader;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.JWEEncrypter;
import com.nimbusds.jose.EncryptionMethod;
import com.nimbusds.jose.crypto.DirectEncrypter;
import com.nimbusds.jose.crypto.ECDHEncrypter;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.Ed25519Signer;
import com.nimbusds.jose.crypto.Ed25519Verifier;
import com.nimbusds.jose.crypto.RSAEncrypter;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Nimbus JOSE+JWT backed implementation of {@link TokenProvider}.
 *
 * <p>Supports JWS signing with ES256 and RS256 algorithms, and JWE encryption
 * with direct symmetric key encryption (dir) and A256GCM content encryption.
 *
 * <p>Keys are resolved from the injected {@link KeyProvider}. The provider's
 * {@link JwkSet} maps are converted to Nimbus {@link JWK} objects via
 * {@link JWK#parse(Map)}.
 *
 * @since 1.0.0
 */
public class NimbusTokenProvider implements TokenProvider {

    private static final Logger LOG = LoggerFactory.getLogger(NimbusTokenProvider.class);

    private final KeyProvider keyProvider;

    /**
     * Constructs a new NimbusTokenProvider.
     *
     * @param keyProvider the key provider for signing, verification, and encryption keys
     * @throws NullPointerException if keyProvider is null
     * @since 1.0.0
     */
    public NimbusTokenProvider(KeyProvider keyProvider) {
        this.keyProvider = Objects.requireNonNull(keyProvider, "keyProvider must not be null");
    }

    /**
     * {@inheritDoc}
     *
     * <p>Builds a {@link SignedJWT} from the given claims map using the algorithm
     * and key specified in the signing configuration. Supports ES256 and RS256.
     *
     * @since 1.0.0
     */
    @Override
    public String createSignedJwt(Map<String, Object> claims, SigningConfig config) {
        JWSAlgorithm algorithm = JWSAlgorithm.parse(config.algorithm());
        JWK signingKey = resolveSigningKey(config.keyId());

        JWSHeader.Builder headerBuilder = new JWSHeader.Builder(algorithm)
                .keyID(signingKey.getKeyID());
        config.additionalHeaders().forEach(headerBuilder::customParam);
        JWSHeader header = headerBuilder.build();

        JWTClaimsSet claimsSet = mapToClaimsSet(claims);
        SignedJWT signedJWT = new SignedJWT(header, claimsSet);

        JWSSigner signer = createSigner(signingKey, algorithm);
        try {
            signedJWT.sign(signer);
        } catch (JOSEException e) {
            throw new AgentShieldException("Failed to sign JWT", "TOKEN-014", Map.of(), e);
        }

        LOG.debug("Created signed JWT with alg={}, kid={}", algorithm.getName(), signingKey.getKeyID());
        return signedJWT.serialize();
    }

    /**
     * {@inheritDoc}
     *
     * <p>Parses a compact JWT string, verifies the signature against the public
     * keys from the {@link KeyProvider}, and validates standard claims (issuer,
     * audience, expiration, issued-at) and any required custom claims.
     *
     * @since 1.0.0
     */
    @Override
    public Map<String, Object> parseAndValidateJwt(String token, ValidationConfig config) {
        SignedJWT signedJWT;
        try {
            signedJWT = SignedJWT.parse(token);
        } catch (ParseException e) {
            throw new TokenValidationException("Invalid JWT format", "TOKEN-006", Map.of(), e);
        }

        String kid = signedJWT.getHeader().getKeyID();
        JWK verificationKey = resolveVerificationKey(kid);

        JWSVerifier verifier = createVerifier(verificationKey, signedJWT.getHeader().getAlgorithm());
        boolean signatureValid;
        try {
            signatureValid = signedJWT.verify(verifier);
        } catch (JOSEException e) {
            throw TokenValidationException.invalidSignature();
        }
        if (!signatureValid) {
            throw TokenValidationException.invalidSignature();
        }

        JWTClaimsSet claimsSet;
        try {
            claimsSet = signedJWT.getJWTClaimsSet();
        } catch (ParseException e) {
            throw new TokenValidationException("Failed to parse JWT claims", "TOKEN-007", Map.of(), e);
        }

        validateTimeClaims(claimsSet, config.clockSkew());
        validateIssuer(claimsSet, config.expectedIssuers());
        validateAudience(claimsSet, config.expectedAudience());
        validateRequiredClaims(claimsSet, config.requiredClaims());

        LOG.debug("Validated JWT with kid={}, iss={}", kid, claimsSet.getIssuer());
        return claimsSet.toJSONObject();
    }

    /**
     * {@inheritDoc}
     *
     * <p>Creates an encrypted JWT (JWE) using the algorithm and encryption method
     * from the configuration. Supports direct symmetric key encryption (dir)
     * with A256GCM content encryption.
     *
     * @since 1.0.0
     */
    @Override
    public String createEncryptedJwt(Map<String, Object> claims, EncryptionConfig config) {
        JWEAlgorithm algorithm = JWEAlgorithm.parse(config.algorithm());
        EncryptionMethod encryptionMethod = EncryptionMethod.parse(config.encryptionMethod());
        JWK encryptionKey = resolveEncryptionKey(config.keyId());

        JWEHeader.Builder headerBuilder = new JWEHeader.Builder(algorithm, encryptionMethod);
        if (encryptionKey.getKeyID() != null) {
            headerBuilder.keyID(encryptionKey.getKeyID());
        }
        JWEHeader header = headerBuilder.build();

        JWTClaimsSet claimsSet = mapToClaimsSet(claims);
        EncryptedJWT encryptedJWT = new EncryptedJWT(header, claimsSet);

        JWEEncrypter encrypter = createEncrypter(encryptionKey, algorithm);
        try {
            encryptedJWT.encrypt(encrypter);
        } catch (JOSEException e) {
            throw new AgentShieldException("Failed to encrypt JWT", "TOKEN-020", Map.of(), e);
        }

        LOG.debug("Created encrypted JWT with alg={}, enc={}", algorithm.getName(), encryptionMethod.getName());
        return encryptedJWT.serialize();
    }

    // ---- Key resolution helpers ----

    /**
     * Resolves a signing key (with private material) from the key provider.
     *
     * @param requestedKeyId the requested key ID, or {@code null} for the active key
     * @return the Nimbus JWK signing key
     * @since 1.0.0
     */
    private JWK resolveSigningKey(String requestedKeyId) {
        JwkSet signingKeys = keyProvider.getSigningKeys();
        if (signingKeys.isEmpty()) {
            throw new AgentShieldException("No signing keys available", "TOKEN-010", Map.of());
        }
        return resolveKey(signingKeys, requestedKeyId, "Signing");
    }

    /**
     * Resolves a public verification key from the key provider.
     *
     * @param kid the key ID from the JWT header, or {@code null}
     * @return the Nimbus JWK public key
     * @since 1.0.0
     */
    private JWK resolveVerificationKey(String kid) {
        JwkSet publicKeys = keyProvider.getPublicJwkSet();
        if (publicKeys.isEmpty()) {
            throw new AgentShieldException("No verification keys available", "TOKEN-015", Map.of());
        }
        return resolveKey(publicKeys, kid, "Verification");
    }

    /**
     * Resolves an encryption key from the key provider.
     *
     * @param requestedKeyId the requested key ID, or {@code null} for the first key
     * @return the Nimbus JWK encryption key
     * @since 1.0.0
     */
    private JWK resolveEncryptionKey(String requestedKeyId) {
        JwkSet encryptionKeys = keyProvider.getEncryptionKeys();
        if (encryptionKeys.isEmpty()) {
            throw new AgentShieldException("No encryption keys available", "TOKEN-021", Map.of());
        }
        return resolveKey(encryptionKeys, requestedKeyId, "Encryption");
    }

    /**
     * Resolves a key from a JWK set by key ID, or returns the first key if no ID specified.
     *
     * @param jwkSet      the JWK set to search
     * @param keyId       the requested key ID, or {@code null}
     * @param keyPurpose  description for error messages (e.g. "Signing", "Verification")
     * @return the resolved Nimbus JWK
     * @since 1.0.0
     */
    private JWK resolveKey(JwkSet jwkSet, String keyId, String keyPurpose) {
        Map<String, Object> keyMap;
        if (keyId != null) {
            keyMap = jwkSet.keys().stream()
                    .filter(k -> keyId.equals(k.get("kid")))
                    .findFirst()
                    .orElseThrow(() -> new AgentShieldException(
                            keyPurpose + " key not found: " + keyId,
                            "TOKEN-011",
                            Map.of("kid", keyId)));
        } else {
            keyMap = jwkSet.keys().get(0);
        }

        try {
            return JWK.parse(keyMap);
        } catch (ParseException e) {
            throw new AgentShieldException(
                    "Failed to parse " + keyPurpose.toLowerCase() + " key",
                    "TOKEN-012",
                    Map.of(), e);
        }
    }

    // ---- Signer / Verifier / Encrypter factories ----

    /**
     * Creates a JWS signer for the given key and algorithm.
     *
     * @param jwk       the signing key (must contain private material)
     * @param algorithm the JWS algorithm
     * @return the Nimbus JWS signer
     * @since 1.0.0
     */
    private JWSSigner createSigner(JWK jwk, JWSAlgorithm algorithm) {
        try {
            if (JWSAlgorithm.Family.EC.contains(algorithm)) {
                return new ECDSASigner(jwk.toECKey());
            } else if (JWSAlgorithm.Family.RSA.contains(algorithm)) {
                return new RSASSASigner(jwk.toRSAKey());
            } else if (JWSAlgorithm.EdDSA.equals(algorithm)) {
                return new Ed25519Signer((OctetKeyPair) jwk);
            }
            throw new AgentShieldException(
                    "Unsupported signing algorithm: " + algorithm,
                    "TOKEN-013",
                    Map.of("algorithm", algorithm.getName()));
        } catch (JOSEException e) {
            throw new AgentShieldException("Failed to create JWT signer", "TOKEN-014", Map.of(), e);
        }
    }

    /**
     * Creates a JWS verifier for the given key and algorithm.
     *
     * @param jwk       the verification key (public key)
     * @param algorithm the JWS algorithm
     * @return the Nimbus JWS verifier
     * @since 1.0.0
     */
    private JWSVerifier createVerifier(JWK jwk, JWSAlgorithm algorithm) {
        try {
            if (JWSAlgorithm.Family.EC.contains(algorithm)) {
                return new ECDSAVerifier(jwk.toECKey());
            } else if (JWSAlgorithm.Family.RSA.contains(algorithm)) {
                return new RSASSAVerifier(jwk.toRSAKey());
            } else if (JWSAlgorithm.EdDSA.equals(algorithm)) {
                return new Ed25519Verifier(((OctetKeyPair) jwk).toPublicJWK());
            }
            throw new AgentShieldException(
                    "Unsupported verification algorithm: " + algorithm,
                    "TOKEN-018",
                    Map.of("algorithm", algorithm.getName()));
        } catch (JOSEException e) {
            throw new AgentShieldException("Failed to create JWT verifier", "TOKEN-019", Map.of(), e);
        }
    }

    /**
     * Creates a JWE encrypter for the given key and algorithm.
     *
     * @param jwk       the encryption key
     * @param algorithm the JWE algorithm
     * @return the Nimbus JWE encrypter
     * @since 1.0.0
     */
    private JWEEncrypter createEncrypter(JWK jwk, JWEAlgorithm algorithm) {
        try {
            if (JWEAlgorithm.DIR.equals(algorithm)) {
                return new DirectEncrypter(jwk.toOctetSequenceKey());
            } else if (JWEAlgorithm.Family.RSA.contains(algorithm)) {
                return new RSAEncrypter(jwk.toRSAKey());
            } else if (JWEAlgorithm.Family.ECDH_ES.contains(algorithm)) {
                return new ECDHEncrypter(jwk.toECKey());
            }
            throw new AgentShieldException(
                    "Unsupported encryption algorithm: " + algorithm,
                    "TOKEN-024",
                    Map.of("algorithm", algorithm.getName()));
        } catch (JOSEException e) {
            throw new AgentShieldException("Failed to create JWT encrypter", "TOKEN-025", Map.of(), e);
        }
    }

    // ---- Claims conversion helpers ----

    /**
     * Converts a claims map to a Nimbus {@link JWTClaimsSet}.
     *
     * <p>Registered claim names ({@code iss}, {@code sub}, {@code aud}, {@code exp},
     * {@code iat}, {@code nbf}, {@code jti}) are set via typed setters. All other
     * claims are set as custom claims.
     *
     * @param claims the claims map
     * @return the Nimbus JWT claims set
     * @since 1.0.0
     */
    @SuppressWarnings("unchecked")
    private JWTClaimsSet mapToClaimsSet(Map<String, Object> claims) {
        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder();
        for (Map.Entry<String, Object> entry : claims.entrySet()) {
            String key = entry.getKey();
            Object value = entry.getValue();
            switch (key) {
                case "iss" -> builder.issuer((String) value);
                case "sub" -> builder.subject((String) value);
                case "aud" -> {
                    if (value instanceof List<?> list) {
                        builder.audience(list.stream().map(Object::toString).toList());
                    } else {
                        builder.audience((String) value);
                    }
                }
                case "exp" -> builder.expirationTime(toDate(value));
                case "iat" -> builder.issueTime(toDate(value));
                case "nbf" -> builder.notBeforeTime(toDate(value));
                case "jti" -> builder.jwtID((String) value);
                default -> builder.claim(key, value);
            }
        }
        return builder.build();
    }

    /**
     * Converts a value to a {@link Date}. Accepts {@link Date}, {@link Instant},
     * or a {@link Number} (interpreted as epoch seconds per JWT NumericDate).
     *
     * @param value the value to convert
     * @return the corresponding Date
     * @since 1.0.0
     */
    private Date toDate(Object value) {
        if (value instanceof Date date) {
            return date;
        } else if (value instanceof Instant instant) {
            return Date.from(instant);
        } else if (value instanceof Number number) {
            return Date.from(Instant.ofEpochSecond(number.longValue()));
        }
        throw new IllegalArgumentException("Cannot convert to Date: " + value.getClass());
    }

    // ---- Validation helpers ----

    /**
     * Validates time-based claims (expiration and issued-at).
     *
     * @param claims    the parsed JWT claims
     * @param clockSkew the allowable clock skew
     * @since 1.0.0
     */
    private void validateTimeClaims(JWTClaimsSet claims, Duration clockSkew) {
        Date now = new Date();
        long skewMillis = clockSkew.toMillis();

        Date exp = claims.getExpirationTime();
        if (exp != null && new Date(now.getTime() - skewMillis).after(exp)) {
            throw TokenValidationException.expired();
        }

        Date iat = claims.getIssueTime();
        if (iat != null && iat.after(new Date(now.getTime() + skewMillis))) {
            throw new TokenValidationException(
                    "Token issued-at is in the future", "TOKEN-008", Map.of());
        }
    }

    /**
     * Validates the issuer claim against the set of trusted issuers.
     *
     * @param claims          the parsed JWT claims
     * @param expectedIssuers the set of trusted issuer identifiers
     * @since 1.0.0
     */
    private void validateIssuer(JWTClaimsSet claims, Set<String> expectedIssuers) {
        if (expectedIssuers.isEmpty()) {
            return;
        }
        String issuer = claims.getIssuer();
        if (issuer == null || !expectedIssuers.contains(issuer)) {
            throw TokenValidationException.untrustedIssuer(issuer != null ? issuer : "<null>");
        }
    }

    /**
     * Validates the audience claim against the expected audience.
     *
     * @param claims           the parsed JWT claims
     * @param expectedAudience the expected audience value
     * @since 1.0.0
     */
    private void validateAudience(JWTClaimsSet claims, String expectedAudience) {
        if (expectedAudience == null) {
            return;
        }
        List<String> audiences = claims.getAudience();
        if (audiences == null || !audiences.contains(expectedAudience)) {
            throw TokenValidationException.invalidAudience(expectedAudience);
        }
    }

    /**
     * Validates that all required claims are present in the token.
     *
     * @param claims         the parsed JWT claims
     * @param requiredClaims the set of required claim names
     * @since 1.0.0
     */
    private void validateRequiredClaims(JWTClaimsSet claims, Set<String> requiredClaims) {
        for (String claimName : requiredClaims) {
            if (claims.getClaim(claimName) == null) {
                throw TokenValidationException.missingClaim(claimName);
            }
        }
    }
}
