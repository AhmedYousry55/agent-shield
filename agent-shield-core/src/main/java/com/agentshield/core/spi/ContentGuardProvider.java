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

import com.agentshield.core.model.AgentSecurityContext;

/**
 * SPI for scanning and guarding LLM content.
 *
 * <p>Implementations detect prompt injection, sensitive data leakage,
 * blocked patterns, and other content safety concerns. Scanning can be
 * configured explicitly via {@link GuardConfig} or contextually via
 * the agent's {@link AgentSecurityContext}.
 *
 * <p>This is a Phase 3 extension point — implementations will live in the
 * {@code agent-shield-guard} module.
 *
 * @since 1.0.0
 */
public interface ContentGuardProvider {

    /**
     * Scans content using the provided guard configuration.
     *
     * @param content the content to scan (prompt, response, tool output, etc.)
     * @param config  the guard configuration specifying scanning rules
     * @return the scan result indicating whether the content is safe
     * @since 1.0.0
     */
    GuardResult scan(String content, GuardConfig config);

    /**
     * Scans content using guard rules derived from the agent's security context.
     *
     * <p>Implementations may use the agent's capabilities, scopes, or attestation
     * level to determine appropriate scanning rules.
     *
     * @param content the content to scan (prompt, response, tool output, etc.)
     * @param context the agent's security context
     * @return the scan result indicating whether the content is safe
     * @since 1.0.0
     */
    GuardResult scan(String content, AgentSecurityContext context);
}
