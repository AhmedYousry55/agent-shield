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

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class AgentSecurityRequestTest {

    @Test
    void basicRequest() {
        AgentSecurityRequest req = new AgentSecurityRequest("token123", "read", "/api/users", null, null);
        assertEquals("token123", req.token());
        assertEquals("read", req.action());
        assertEquals("/api/users", req.resource());
        assertFalse(req.isToolCall());
        assertFalse(req.hasContent());
    }

    @Test
    void withToolCall() {
        ToolCallRequest tcr = new ToolCallRequest("read_file", Map.of(), null);
        AgentSecurityRequest req = new AgentSecurityRequest("token", "execute", "tool", tcr, null);
        assertTrue(req.isToolCall());
        assertFalse(req.hasContent());
    }

    @Test
    void withContent() {
        AgentSecurityRequest req = new AgentSecurityRequest("token", "scan", "content", null, "hello world");
        assertFalse(req.isToolCall());
        assertTrue(req.hasContent());
    }

    @Test
    void nullTokenThrows() {
        assertThrows(NullPointerException.class, () ->
                new AgentSecurityRequest(null, "read", "/api", null, null));
    }

    @Test
    void emptyContentMeansNoContent() {
        AgentSecurityRequest req = new AgentSecurityRequest("token", "scan", "res", null, "");
        assertFalse(req.hasContent());
    }

    @Test
    void nullActionAndResourceArePermitted() {
        AgentSecurityRequest req = new AgentSecurityRequest("token", null, null, null, null);
        assertNull(req.action());
        assertNull(req.resource());
    }
}
