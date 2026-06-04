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

class ToolCallRequestTest {

    @Test
    void fullConstruction() {
        ToolCallRequest req = new ToolCallRequest("read_file", Map.of("path", "/tmp"), "ctx");
        assertEquals("read_file", req.toolName());
        assertEquals(Map.of("path", "/tmp"), req.parameters());
        assertEquals("ctx", req.agentContext());
    }

    @Test
    void nullToolNameThrows() {
        assertThrows(NullPointerException.class, () -> new ToolCallRequest(null, null, null));
    }

    @Test
    void parametersDefensiveCopy() {
        ToolCallRequest req = new ToolCallRequest("t", Map.of("k", "v"), null);
        assertThrows(UnsupportedOperationException.class, () -> req.parameters().put("x", "y"));
    }

    @Test
    void nullParametersNormalisesToEmptyMap() {
        ToolCallRequest req = new ToolCallRequest("t", null, null);
        assertNotNull(req.parameters());
        assertTrue(req.parameters().isEmpty());
    }

    @Test
    void nullAgentContextIsPermitted() {
        ToolCallRequest req = new ToolCallRequest("t", Map.of(), null);
        assertNull(req.agentContext());
    }
}
