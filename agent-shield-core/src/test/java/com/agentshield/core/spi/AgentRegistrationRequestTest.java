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

import com.agentshield.core.model.AgentType;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AgentRegistrationRequestTest {

    @Test
    void builderAllFields() {
        AgentRegistrationRequest req = AgentRegistrationRequest.builder()
                .agentType(AgentType.ASSISTANT)
                .agentModel("gpt-4")
                .agentProvider("openai.com")
                .agentVersion("1.0")
                .capabilities(Set.of())
                .metadata(Map.of("env", "test"))
                .build();
        assertEquals(AgentType.ASSISTANT, req.agentType());
        assertEquals("gpt-4", req.agentModel());
        assertEquals("openai.com", req.agentProvider());
        assertEquals("1.0", req.agentVersion());
        assertEquals(Map.of("env", "test"), req.metadata());
    }

    @Test
    void nullAgentTypeThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentRegistrationRequest(null, "m", "p", "v", null, null));
    }

    @Test
    void nullAgentProviderThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentRegistrationRequest(AgentType.TOOL, "m", null, "v", null, null));
    }

    @Test
    void defensiveCopy() {
        AgentRegistrationRequest req = new AgentRegistrationRequest(
                AgentType.TOOL, "m", "p", "v", Set.of(), Map.of());
        assertThrows(UnsupportedOperationException.class, () -> req.metadata().put("x", "y"));
        assertThrows(UnsupportedOperationException.class, () -> req.capabilities().add(null));
    }

    @Test
    void nullCapabilitiesNormalisesToEmptySet() {
        AgentRegistrationRequest req = new AgentRegistrationRequest(
                AgentType.TOOL, "m", "p", "v", null, null);
        assertNotNull(req.capabilities());
        assertTrue(req.capabilities().isEmpty());
    }

    @Test
    void nullMetadataNormalisesToEmptyMap() {
        AgentRegistrationRequest req = new AgentRegistrationRequest(
                AgentType.TOOL, "m", "p", "v", null, null);
        assertNotNull(req.metadata());
        assertTrue(req.metadata().isEmpty());
    }
}
