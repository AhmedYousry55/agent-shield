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
package com.agentshield.identity.delegation;

import com.agentshield.core.exception.DelegationChainException;
import com.agentshield.core.model.DelegationChain;
import com.agentshield.identity.token.DelegationPolicy;

/**
 * Validates delegation chains against a {@link DelegationPolicy}.
 *
 * <p>Implementations check for scope escalation, depth limits, circular
 * delegations, evidence requirements, and delegator restrictions.
 *
 * @since 1.0.0
 */
public interface DelegationChainValidator {

    /**
     * Validates the given delegation chain against the policy.
     *
     * @param chain  the delegation chain to validate
     * @param policy the delegation policy to enforce; may be {@code null} for default behaviour
     * @throws DelegationChainException if the chain violates the policy
     * @since 1.0.0
     */
    void validate(DelegationChain chain, DelegationPolicy policy) throws DelegationChainException;
}
