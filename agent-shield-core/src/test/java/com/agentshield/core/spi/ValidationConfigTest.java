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
package com.agentshield.core.spi;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class ValidationConfigTest {

    @Test
    void builderAllFields() {
        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("https://auth.example.com"))
                .expectedAudience("my-app")
                .requiredClaims(Set.of("sub", "iss"))
                .clockSkew(Duration.ofSeconds(60))
                .build();
        assertEquals(Set.of("https://auth.example.com"), config.expectedIssuers());
        assertEquals("my-app", config.expectedAudience());
        assertEquals(Set.of("sub", "iss"), config.requiredClaims());
        assertEquals(Duration.ofSeconds(60), config.clockSkew());
    }

    @Test
    void allNullDefaultsApplied() {
        ValidationConfig config = new ValidationConfig(null, null, null, null);
        assertTrue(config.expectedIssuers().isEmpty());
        assertTrue(config.requiredClaims().isEmpty());
        assertEquals(Duration.ofSeconds(30), config.clockSkew());
    }

    @Test
    void expectedIssuersUnmodifiable() {
        ValidationConfig config = ValidationConfig.builder()
                .expectedIssuer(Set.of("issuer"))
                .build();
        assertThrows(UnsupportedOperationException.class,
                () -> config.expectedIssuers().add("other"));
    }

    @Test
    void requiredClaimsUnmodifiable() {
        ValidationConfig config = ValidationConfig.builder()
                .requiredClaims(Set.of("sub"))
                .build();
        assertThrows(UnsupportedOperationException.class,
                () -> config.requiredClaims().add("iss"));
    }

    @Test
    void partialBuilder() {
        ValidationConfig config = ValidationConfig.builder()
                .expectedAudience("aud-only")
                .build();
        assertTrue(config.expectedIssuers().isEmpty());
        assertEquals("aud-only", config.expectedAudience());
        assertTrue(config.requiredClaims().isEmpty());
        assertEquals(Duration.ofSeconds(30), config.clockSkew());
    }
}
