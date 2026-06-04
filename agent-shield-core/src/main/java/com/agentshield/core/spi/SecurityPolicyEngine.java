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
import com.agentshield.core.model.SecurityPolicy;

import java.util.List;

/**
 * SPI for security policy evaluation.
 *
 * <p>Implementations can be backed by OPA (Open Policy Agent), Cedar,
 * simple rule engines, or custom policy logic.
 *
 * @since 1.0.0
 */
public interface SecurityPolicyEngine {

    /**
     * Evaluates whether the given agent is allowed to perform the specified
     * action on the specified resource, according to loaded policies.
     *
     * @param context  the agent's security context (identity, scopes, attestation)
     * @param action   the action being performed (e.g. "read", "write", "execute")
     * @param resource the target resource (e.g. "/api/users", "database:customers")
     * @return the policy decision including allow/deny and any obligations
     * @since 1.0.0
     */
    PolicyDecision evaluate(AgentSecurityContext context, String action, String resource);

    /**
     * Loads or replaces the set of security policies used for evaluation.
     *
     * @param policies the security policies to load
     * @since 1.0.0
     */
    void loadPolicies(List<SecurityPolicy> policies);
}
