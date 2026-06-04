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

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class GuardResultTest {

    @Test
    void passedFactory() {
        GuardResult r = GuardResult.passed();
        assertTrue(r.safe());
        assertEquals("Content passed all guard checks", r.reason());
        assertTrue(r.findings().isEmpty());
    }

    @Test
    void unsafeWithReason() {
        GuardResult r = GuardResult.unsafe("injection detected");
        assertFalse(r.safe());
        assertEquals("injection detected", r.reason());
        assertTrue(r.findings().isEmpty());
    }

    @Test
    void unsafeWithFindings() {
        GuardResult r = GuardResult.unsafe("issues", List.of("finding1", "finding2"));
        assertFalse(r.safe());
        assertEquals(2, r.findings().size());
    }

    @Test
    void findingsDefensiveCopy() {
        GuardResult r = new GuardResult(true, "ok", List.of("a"));
        assertThrows(UnsupportedOperationException.class, () -> r.findings().add("b"));
    }

    @Test
    void nullFindingsNormalisesToEmptyList() {
        GuardResult r = new GuardResult(true, "ok", null);
        assertNotNull(r.findings());
        assertTrue(r.findings().isEmpty());
    }
}
