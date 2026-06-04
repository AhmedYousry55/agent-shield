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

class PolicyDecisionTest {

    @Test
    void allowFactory() {
        PolicyDecision decision = PolicyDecision.allow();
        assertTrue(decision.allowed());
        assertEquals("Allowed by policy", decision.reason());
        assertTrue(decision.obligations().isEmpty());
    }

    @Test
    void denyFactory() {
        PolicyDecision decision = PolicyDecision.deny("insufficient scope");
        assertFalse(decision.allowed());
        assertEquals("insufficient scope", decision.reason());
    }

    @Test
    void obligationsDefensiveCopy() {
        var obligations = new HashMap<String, Object>();
        obligations.put("log", true);
        PolicyDecision decision = new PolicyDecision(true, "ok", obligations);
        assertThrows(UnsupportedOperationException.class, () -> decision.obligations().put("x", "y"));
    }

    @Test
    void nullObligationsNormalisesToEmptyMap() {
        PolicyDecision decision = new PolicyDecision(true, "ok", null);
        assertNotNull(decision.obligations());
        assertTrue(decision.obligations().isEmpty());
    }
}
