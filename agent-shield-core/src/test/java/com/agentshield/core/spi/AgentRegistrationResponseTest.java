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

import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.AgentType;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class AgentRegistrationResponseTest {

    private final AgentIdentity identity = AgentIdentity.builder()
            .subject("agent-1")
            .agentType(AgentType.ASSISTANT)
            .build();

    @Test
    void fullConstruction() {
        AgentRegistrationResponse resp = new AgentRegistrationResponse(
                "agent-1", "client-1", "secret", identity, Instant.now());
        assertEquals("agent-1", resp.subject());
        assertEquals("client-1", resp.clientId());
        assertEquals("secret", resp.clientSecret());
        assertNotNull(resp.identity());
        assertNotNull(resp.registeredAt());
    }

    @Test
    void nullSubjectThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentRegistrationResponse(null, "c", "s", identity, Instant.now()));
    }

    @Test
    void nullClientIdThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentRegistrationResponse("sub", null, "s", identity, Instant.now()));
    }

    @Test
    void nullIdentityThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentRegistrationResponse("sub", "c", "s", null, Instant.now()));
    }

    @Test
    void nullClientSecretIsPermitted() {
        AgentRegistrationResponse resp = new AgentRegistrationResponse(
                "sub", "c", null, identity, Instant.now());
        assertNull(resp.clientSecret());
    }
}
