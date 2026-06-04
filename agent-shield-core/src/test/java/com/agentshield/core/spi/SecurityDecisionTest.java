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
import com.agentshield.core.model.AgentSecurityContext;
import com.agentshield.core.model.AgentType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class SecurityDecisionTest {

    private final AgentSecurityContext ctx = AgentSecurityContext.builder()
            .identity(AgentIdentity.builder().subject("a").agentType(AgentType.ASSISTANT).build())
            .build();

    @Test
    void allowFactory() {
        SecurityDecision d = SecurityDecision.allow(ctx);
        assertTrue(d.allowed());
        assertNotNull(d.context());
        assertEquals("Allowed", d.reason());
    }

    @Test
    void denyFactory() {
        SecurityDecision d = SecurityDecision.deny("unauthorized");
        assertFalse(d.allowed());
        assertNull(d.context());
        assertEquals("unauthorized", d.reason());
    }

    @Test
    void canonicalConstructor() {
        SecurityDecision d = new SecurityDecision(true, ctx, "custom reason");
        assertTrue(d.allowed());
        assertNotNull(d.context());
        assertEquals("custom reason", d.reason());
    }
}
