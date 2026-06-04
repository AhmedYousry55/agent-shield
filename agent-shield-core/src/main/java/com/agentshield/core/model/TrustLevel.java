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
package com.agentshield.core.model;

/**
 * Trust level for agent attestation, ordered from lowest to highest assurance.
 *
 * @since 1.0.0
 */
public enum TrustLevel {

    /** Agent self-declares its identity — no external verification. */
    SELF_DECLARED,

    /** Identity verified by a trusted third party. */
    VERIFIED,

    /** Identity backed by hardware attestation (e.g., TPM, SGX). */
    HARDWARE_ATTESTED;
}
