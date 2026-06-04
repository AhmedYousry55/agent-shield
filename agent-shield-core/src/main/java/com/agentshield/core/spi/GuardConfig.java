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

import java.util.List;

/**
 * Configuration for content guard scanning by {@link ContentGuardProvider}
 * (guard module, Phase 3).
 *
 * @param maxTokens              maximum allowed token count in content
 * @param blockedPatterns        regex patterns that should be blocked
 * @param sensitiveDataDetection whether to detect PII/sensitive data
 * @since 1.0.0
 */
public record GuardConfig(
        int maxTokens,
        List<String> blockedPatterns,
        boolean sensitiveDataDetection
) {

    /**
     * Compact constructor with defensive copy.
     *
     * @since 1.0.0
     */
    public GuardConfig {
        blockedPatterns = blockedPatterns != null ? List.copyOf(blockedPatterns) : List.of();
    }
}
