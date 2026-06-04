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

import com.agentshield.core.model.TrustLevel;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AttestationResultTest {

    @Test
    void successFactory() {
        AttestationResult result = AttestationResult.success(TrustLevel.HARDWARE_ATTESTED);
        assertTrue(result.isValid());
        assertTrue(result.valid());
        assertEquals(TrustLevel.HARDWARE_ATTESTED, result.trustLevel());
        assertEquals("Attestation verified", result.reason());
    }

    @Test
    void failureFactory() {
        AttestationResult result = AttestationResult.failure("invalid signature");
        assertFalse(result.isValid());
        assertFalse(result.valid());
        assertEquals("invalid signature", result.reason());
        assertNull(result.trustLevel());
    }

    @Test
    void detailsDefensiveCopy() {
        var details = new HashMap<String, Object>();
        details.put("k", "v");
        AttestationResult result = new AttestationResult(true, TrustLevel.VERIFIED, "ok", details);
        assertThrows(UnsupportedOperationException.class, () -> result.details().put("x", "y"));
    }

    @Test
    void nullDetailsNormalisesToEmptyMap() {
        AttestationResult result = new AttestationResult(true, TrustLevel.VERIFIED, "ok", null);
        assertNotNull(result.details());
        assertTrue(result.details().isEmpty());
    }
}
