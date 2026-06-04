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

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class SigningConfigTest {

    @Test
    void ofCreatesWithAlgorithmOnly() {
        SigningConfig config = SigningConfig.of("ES256");
        assertEquals("ES256", config.algorithm());
        assertNull(config.keyId());
        assertTrue(config.additionalHeaders().isEmpty());
    }

    @Test
    void fullConstructor() {
        SigningConfig config = new SigningConfig("RS256", "key-1", Map.of("typ", "JWT"));
        assertEquals("RS256", config.algorithm());
        assertEquals("key-1", config.keyId());
        assertEquals(Map.of("typ", "JWT"), config.additionalHeaders());
    }

    @Test
    void nullAlgorithmThrows() {
        assertThrows(NullPointerException.class, () -> new SigningConfig(null, null, null));
    }

    @Test
    void defensiveCopyOfHeaders() {
        var headers = new HashMap<String, Object>();
        headers.put("k", "v");
        SigningConfig config = new SigningConfig("ES256", null, headers);
        assertThrows(UnsupportedOperationException.class, () -> config.additionalHeaders().put("x", "y"));
    }

    @Test
    void nullAdditionalHeadersNormalisesToEmptyMap() {
        SigningConfig config = new SigningConfig("ES256", null, null);
        assertNotNull(config.additionalHeaders());
        assertTrue(config.additionalHeaders().isEmpty());
    }
}
