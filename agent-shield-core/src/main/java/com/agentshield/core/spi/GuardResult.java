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
 * Result of a content guard scan by {@link ContentGuardProvider}
 * (guard module, Phase 3).
 *
 * @param safe     whether the content passed all guard checks
 * @param reason   human-readable explanation
 * @param findings list of specific issues found (empty if safe)
 * @since 1.0.0
 */
public record GuardResult(
        boolean safe,
        String reason,
        List<String> findings
) {

    /**
     * Compact constructor with defensive copy.
     */
    public GuardResult {
        findings = findings != null ? List.copyOf(findings) : List.of();
    }

    /**
     * Creates a "safe" result indicating content passed all checks.
     *
     * @return a safe {@link GuardResult}
     * @since 1.0.0
     */
    public static GuardResult passed() {
        return new GuardResult(true, "Content passed all guard checks", List.of());
    }

    /**
     * Creates an "unsafe" result with a reason.
     *
     * @param reason the reason the content was flagged
     * @return an unsafe {@link GuardResult}
     * @since 1.0.0
     */
    public static GuardResult unsafe(String reason) {
        return new GuardResult(false, reason, List.of());
    }

    /**
     * Creates an "unsafe" result with a reason and specific findings.
     *
     * @param reason   the reason the content was flagged
     * @param findings the specific issues found
     * @return an unsafe {@link GuardResult}
     * @since 1.0.0
     */
    public static GuardResult unsafe(String reason, List<String> findings) {
        return new GuardResult(false, reason, findings);
    }
}
