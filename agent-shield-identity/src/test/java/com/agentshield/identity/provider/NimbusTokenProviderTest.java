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
import com.agentshield.core.spi.ValidationConfig;
import com.agentshield.core.util.IdGenerator;
import com.agentshield.identity.key.InMemoryKeyStore;
import com.nimbusds.jose.JWEAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.DirectDecrypter;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.OctetKeyPair;
import com.nimbusds.jose.jwk.OctetSequenceKey;
import com.nimbusds.jose.jwk.gen.OctetKeyPairGenerator;
import com.nimbusds.jose.jwk.gen.OctetSequenceKeyGenerator;
import com.nimbusds.jwt.EncryptedJWT;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.*;

class NimbusTokenProviderTest {
    

    private InMemoryKeyStore keyStore;
    private NimbusTokenProvider provider;

    @BeforeEach
    void setUp() {
        keyStore = new InMemoryKeyStore();
        provider = new NimbusTokenProvider(keyStore);
    }

    // ---- Construction ----

    @Test
    void nullKeyProviderThrows() {
        assertThatThrownBy(() -> new NimbusTokenProvider(null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("keyProvider");
    }

    // ---- createSignedJwt ----

    @Test
    void createSignedJwt_producesValidCompactSerialization() {
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));
        System.out.println("Token " + token);

        assertThat(token).isNotBlank();
        // JWS compact serialization has 3 parts
        assertThat(token.split("\\.")).hasSize(3);
    }

    @Test
    void createSignedJwt_usesKidFromKeyProvider() throws Exception {
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));
        SignedJWT parsed = SignedJWT.parse(token);

        String expectedKid = keyStore.getSigningKeys().keys().get(0).get("kid").toString();
        assertThat(parsed.getHeader().getKeyID()).isEqualTo(expectedKid);
    }

    @Test
    void createSignedJwt_usesEs256Algorithm() throws Exception {
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));
        SignedJWT parsed = SignedJWT.parse(token);

        assertThat(parsed.getHeader().getAlgorithm().getName()).isEqualTo("ES256");
    }

    @Test
    void createSignedJwt_withRs256() throws Exception {
        InMemoryKeyStore rsaKeyStore = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());
        NimbusTokenProvider rsaProvider = new NimbusTokenProvider(rsaKeyStore);

        String token = rsaProvider.createSignedJwt(validClaims(), SigningConfig.of("RS256"));
        SignedJWT parsed = SignedJWT.parse(token);

        assertThat(parsed.getHeader().getAlgorithm().getName()).isEqualTo("RS256");
    }

    @Test
    void createSignedJwt_includesAllClaims() throws Exception {
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent_001");
        claims.put("aud", "resource_api");
        claims.put("exp", Instant.now().plusSeconds(3600).getEpochSecond());
        claims.put("iat", Instant.now().getEpochSecond());
        claims.put("jti", "unique-id-123");
        claims.put("agent_type", "assistant");
        claims.put("agent_model", "gpt-4");

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));
        SignedJWT parsed = SignedJWT.parse(token);

        assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("https://auth.example.com");
        assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("agent_001");
        assertThat(parsed.getJWTClaimsSet().getStringClaim("agent_type")).isEqualTo("assistant");
        assertThat(parsed.getJWTClaimsSet().getStringClaim("agent_model")).isEqualTo("gpt-4");
        assertThat(parsed.getJWTClaimsSet().getJWTID()).isEqualTo("unique-id-123");
    }

    // ---- Sign then parse roundtrip ----

    @Test
    void signThenParse_roundtripPreservesAllClaims() {
        long now = Instant.now().getEpochSecond();
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent_001");
        claims.put("aud", "resource_api");
        claims.put("exp", now + 3600);
        claims.put("iat", now);
        claims.put("jti", "unique-id-123");
        claims.put("agent_type", "assistant");
        claims.put("agent_model", "gpt-4");
        claims.put("agent_version", "2025-03-15");
        claims.put("agent_provider", "openai.com");

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.example.com"))
                .expectedAudience("resource_api")
                .build();
        Map<String, Object> parsed = provider.parseAndValidateJwt(token, config);

        assertThat(parsed.get("iss")).isEqualTo("https://auth.example.com");
        assertThat(parsed.get("sub")).isEqualTo("agent_001");
        assertThat(parsed.get("jti")).isEqualTo("unique-id-123");
        assertThat(parsed.get("agent_type")).isEqualTo("assistant");
        assertThat(parsed.get("agent_model")).isEqualTo("gpt-4");
        assertThat(parsed.get("agent_version")).isEqualTo("2025-03-15");
        assertThat(parsed.get("agent_provider")).isEqualTo("openai.com");
        assertThat(((Number) parsed.get("exp")).longValue()).isEqualTo(now + 3600);
        assertThat(((Number) parsed.get("iat")).longValue()).isEqualTo(now);
    }

    @Test
    void signThenParse_roundtripWithRs256() {
        InMemoryKeyStore rsaKeyStore = new InMemoryKeyStore(JWSAlgorithm.RS256, IdGenerator.defaultGenerator());
        NimbusTokenProvider rsaProvider = new NimbusTokenProvider(rsaKeyStore);

        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("agent_type", "autonomous");

        String token = rsaProvider.createSignedJwt(claims, SigningConfig.of("RS256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.example.com"))
                .expectedAudience("resource_api")
                .build();
        Map<String, Object> parsed = rsaProvider.parseAndValidateJwt(token, config);

        assertThat(parsed.get("sub")).isEqualTo("agent_001");
        assertThat(parsed.get("agent_type")).isEqualTo("autonomous");
    }

    @Test
    void signThenParse_audienceAsList() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("aud", List.of("api-1", "api-2"));

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedAudience("api-1")
                .build();
        Map<String, Object> parsed = provider.parseAndValidateJwt(token, config);

        assertThat(parsed.get("sub")).isEqualTo("agent_001");
    }

    // ---- Validation failure tests ----

    @Test
    void parseAndValidate_tamperedToken_throwsInvalidSignature() {
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));

        // Tamper with the payload (second part)
        String[] parts = token.split("\\.");
        String tamperedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"tampered\",\"iss\":\"x\",\"exp\":9999999999}".getBytes());
        String tamperedToken = parts[0] + "." + tamperedPayload + "." + parts[2];

        assertThatThrownBy(() -> provider.parseAndValidateJwt(tamperedToken, minimalConfig()))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> assertThat(((TokenValidationException) ex).getErrorCode())
                        .isEqualTo("TOKEN-002"));
    }

    @Test
    void parseAndValidate_expiredToken_throwsExpired() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("exp", Instant.now().minusSeconds(3600).getEpochSecond());

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        assertThatThrownBy(() -> provider.parseAndValidateJwt(token, minimalConfig()))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> assertThat(((TokenValidationException) ex).getErrorCode())
                        .isEqualTo("TOKEN-001"));
    }

    @Test
    void parseAndValidate_wrongIssuer_throwsUntrustedIssuer() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("iss", "https://evil.com");

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://trusted.com"))
                .build();

        assertThatThrownBy(() -> provider.parseAndValidateJwt(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> assertThat(((TokenValidationException) ex).getErrorCode())
                        .isEqualTo("TOKEN-004"));
    }

    @Test
    void parseAndValidate_wrongAudience_throwsInvalidAudience() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("aud", "wrong-api");

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedAudience("correct-api")
                .build();

        assertThatThrownBy(() -> provider.parseAndValidateJwt(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> assertThat(((TokenValidationException) ex).getErrorCode())
                        .isEqualTo("TOKEN-003"));
    }

    @Test
    void parseAndValidate_missingRequiredClaim_throwsMissingClaim() {
        // Token without "agent_type" claim
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .requiredClaims(Set.of("agent_type"))
                .build();

        assertThatThrownBy(() -> provider.parseAndValidateJwt(token, config))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> assertThat(((TokenValidationException) ex).getErrorCode())
                        .isEqualTo("TOKEN-005"));
    }

    @Test
    void parseAndValidate_tokenSignedByDifferentKey_throwsError() {
        InMemoryKeyStore otherKeyStore = new InMemoryKeyStore();
        NimbusTokenProvider otherProvider = new NimbusTokenProvider(otherKeyStore);

        String token = otherProvider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));

        // Validation with our keyStore should fail — different keys, kid not found
        assertThatThrownBy(() -> provider.parseAndValidateJwt(token, minimalConfig()))
                .isInstanceOf(AgentShieldException.class);
    }

    @Test
    void parseAndValidate_afterKeyRotation_oldTokenStillValid() {
        String token = provider.createSignedJwt(validClaims(), SigningConfig.of("ES256"));

        keyStore.rotateKeys(); // Old key retained in the set

        Map<String, Object> parsed = provider.parseAndValidateJwt(token, minimalConfig());
        assertThat(parsed.get("sub")).isEqualTo("agent_001");
    }

    // ---- Encrypted JWT tests ----

    @Test
    void createEncryptedJwt_roundtrip() throws Exception {
        OctetSequenceKey symmetricKey = new OctetSequenceKeyGenerator(256)
                .keyID("enc-key-1")
                .keyUse(KeyUse.ENCRYPTION)
                .algorithm(JWEAlgorithm.DIR)
                .generate();

        KeyProvider encKeyProvider = new KeyProvider() {
            @Override
            public JwkSet getSigningKeys() {
                return keyStore.getSigningKeys();
            }

            @Override
            public JwkSet getEncryptionKeys() {
                return new JwkSet(List.of(symmetricKey.toJSONObject()));
            }

            @Override
            public JwkSet getPublicJwkSet() {
                return keyStore.getPublicJwkSet();
            }

            @Override
            public void rotateKeys() {
                keyStore.rotateKeys();
            }
        };

        NimbusTokenProvider encProvider = new NimbusTokenProvider(encKeyProvider);

        String encToken = encProvider.createEncryptedJwt(
                validClaims(),
                new EncryptionConfig("dir", "A256GCM", null));
        System.out.println("Enc Token" + encToken);

        assertThat(encToken).isNotBlank();
        // JWE compact serialization has 5 parts
        assertThat(encToken.split("\\.")).hasSize(5);

        // Verify by decrypting with Nimbus directly
        EncryptedJWT parsed = EncryptedJWT.parse(encToken);
        parsed.decrypt(new DirectDecrypter(symmetricKey));
        assertThat(parsed.getJWTClaimsSet().getSubject()).isEqualTo("agent_001");
        assertThat(parsed.getJWTClaimsSet().getIssuer()).isEqualTo("https://auth.example.com");
    }

    @Test
    void createEncryptedJwt_noEncryptionKeysThrows() {
        // InMemoryKeyStore returns empty for encryption keys
        assertThatThrownBy(() -> provider.createEncryptedJwt(
                validClaims(),
                new EncryptionConfig("dir", "A256GCM", null)))
                .isInstanceOf(AgentShieldException.class)
                .hasMessageContaining("No encryption keys");
    }

    // ---- EdDSA support ----

    @Test
    void signThenParse_roundtripWithEdDsa() throws Exception {
        OctetKeyPair edKey = new OctetKeyPairGenerator(Curve.Ed25519)
                .keyID("ed-key-1")
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.EdDSA)
                .generate();

        KeyProvider edKeyProvider = new KeyProvider() {
            @Override
            public JwkSet getSigningKeys() {
                return new JwkSet(List.of(edKey.toJSONObject()));
            }

            @Override
            public JwkSet getEncryptionKeys() {
                return JwkSet.empty();
            }

            @Override
            public JwkSet getPublicJwkSet() {
                return new JwkSet(List.of(edKey.toPublicJWK().toJSONObject()));
            }

            @Override
            public void rotateKeys() { }
        };

        NimbusTokenProvider edProvider = new NimbusTokenProvider(edKeyProvider);

        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("agent_type", "assistant");

        String token = edProvider.createSignedJwt(claims, SigningConfig.of("EdDSA"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.example.com"))
                .expectedAudience("resource_api")
                .build();
        Map<String, Object> parsed = edProvider.parseAndValidateJwt(token, config);

        assertThat(parsed.get("sub")).isEqualTo("agent_001");
        assertThat(parsed.get("agent_type")).isEqualTo("assistant");

        // Verify header uses EdDSA
        SignedJWT jwt = SignedJWT.parse(token);
        assertThat(jwt.getHeader().getAlgorithm().getName()).isEqualTo("EdDSA");
    }

    // ---- Clock skew tolerance ----

    @Test
    void parseAndValidate_tokenWithinClockSkew_succeeds() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        // Token expired 10 seconds ago
        claims.put("exp", Instant.now().minusSeconds(10).getEpochSecond());

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        // Clock skew of 30 seconds should tolerate 10s expiration
        ValidationConfig config = ValidationConfig.builder()
                .clockSkew(Duration.ofSeconds(30))
                .build();

        Map<String, Object> parsed = provider.parseAndValidateJwt(token, config);
        assertThat(parsed.get("sub")).isEqualTo("agent_001");
    }

    // ---- OIDC-A required claims validation ----

    @Test
    void parseAndValidate_withOidcaRequiredClaims_succeeds() {
        Map<String, Object> claims = new HashMap<>(validClaims());
        claims.put("agent_type", "assistant");
        claims.put("agent_model", "gpt-4");
        claims.put("agent_provider", "openai.com");
        claims.put("agent_instance_id", "prod_001");

        String token = provider.createSignedJwt(claims, SigningConfig.of("ES256"));

        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.example.com"))
                .expectedAudience("resource_api")
                .requiredClaims(Set.of("agent_type", "agent_provider"))
                .build();

        Map<String, Object> parsed = provider.parseAndValidateJwt(token, config);

        assertThat(parsed.get("agent_type")).isEqualTo("assistant");
        assertThat(parsed.get("agent_model")).isEqualTo("gpt-4");
        assertThat(parsed.get("agent_provider")).isEqualTo("openai.com");
        assertThat(parsed.get("agent_instance_id")).isEqualTo("prod_001");
    }

    // ---- Helpers ----

    private Map<String, Object> validClaims() {
        Map<String, Object> claims = new HashMap<>();
        claims.put("iss", "https://auth.example.com");
        claims.put("sub", "agent_001");
        claims.put("aud", "resource_api");
        claims.put("exp", Instant.now().plusSeconds(3600).getEpochSecond());
        claims.put("iat", Instant.now().getEpochSecond());
        return claims;
    }

    private ValidationConfig minimalConfig() {
        return ValidationConfig.builder().build();
    }
}
