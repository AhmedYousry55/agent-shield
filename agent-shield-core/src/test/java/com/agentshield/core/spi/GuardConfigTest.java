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

class GuardConfigTest {

    @Test
    void fullConstruction() {
        GuardConfig config = new GuardConfig(4096, List.of("SSN", "credit_card"), true);
        assertEquals(4096, config.maxTokens());
        assertEquals(List.of("SSN", "credit_card"), config.blockedPatterns());
        assertTrue(config.sensitiveDataDetection());
    }

    @Test
    void blockedPatternsDefensiveCopy() {
        GuardConfig config = new GuardConfig(100, List.of("x"), false);
        assertThrows(UnsupportedOperationException.class, () -> config.blockedPatterns().add("y"));
    }

    @Test
    void nullBlockedPatternsNormalisesToEmptyList() {
        GuardConfig config = new GuardConfig(100, null, false);
        assertNotNull(config.blockedPatterns());
        assertTrue(config.blockedPatterns().isEmpty());
    }
}
