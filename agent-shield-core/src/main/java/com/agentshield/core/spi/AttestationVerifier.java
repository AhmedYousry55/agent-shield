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

import com.agentshield.core.model.AgentIdentity;
import com.agentshield.core.model.Attestation;

/**
 * SPI for verifying agent attestation claims.
 *
 * <p>Implementations handle specific attestation formats such as
 * Entity Attestation Tokens (EAT), X.509 certificates, or TPM quotes.
 *
 * @since 1.0.0
 */
public interface AttestationVerifier {

    /**
     * Verifies an attestation against the claimed agent identity.
     *
     * @param attestation the attestation to verify
     * @param identity    the agent identity that claims this attestation
     * @return the verification result including trust level and any findings
     * @throws com.agentshield.core.exception.AttestationException if verification encounters an unrecoverable error
     * @since 1.0.0
     */
    AttestationResult verify(Attestation attestation, AgentIdentity identity);

    /**
     * Checks whether this verifier supports the given attestation format.
     *
     * @param attestationFormat the attestation format string (e.g. "eat+jwt", "x509", "tpm")
     * @return {@code true} if this verifier can handle the format
     * @since 1.0.0
     */
    boolean supports(String attestationFormat);
}
