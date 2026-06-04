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
package com.agentshield.core.exception;

import java.util.Map;

/**
 * Thrown when JWT/token validation fails — expired tokens, invalid signatures,
 * wrong audience, or untrusted issuers.
 *
 * @since 1.0.0
 */
public class TokenValidationException extends AgentShieldException {

    /**
     * Constructs a new TokenValidationException.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @since 1.0.0
     */
    public TokenValidationException(String message, String errorCode, Map<String, Object> details) {
        super(message, errorCode, details);
    }

    /**
     * Constructs a new TokenValidationException with a cause.
     *
     * @param message   the detail message
     * @param errorCode the error code
     * @param details   additional context
     * @param cause     the underlying cause
     * @since 1.0.0
     */
    public TokenValidationException(String message, String errorCode, Map<String, Object> details, Throwable cause) {
        super(message, errorCode, details, cause);
    }

    /**
     * Creates an exception for an expired token.
     *
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException expired() {
        return new TokenValidationException("Token has expired", "TOKEN-001", Map.of());
    }

    /**
     * Creates an exception for an invalid token signature.
     *
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException invalidSignature() {
        return new TokenValidationException("Token signature validation failed", "TOKEN-002", Map.of());
    }

    /**
     * Creates an exception for an invalid audience claim.
     *
     * @param audience the expected audience
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException invalidAudience(String audience) {
        return new TokenValidationException(
                "Token audience mismatch: expected " + audience,
                "TOKEN-003",
                Map.of("expectedAudience", audience)
        );
    }

    /**
     * Creates an exception for an untrusted token issuer.
     *
     * @param issuer the untrusted issuer
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException untrustedIssuer(String issuer) {
        return new TokenValidationException(
                "Token issuer is not trusted: " + issuer,
                "TOKEN-004",
                Map.of("issuer", issuer)
        );
    }

    /**
     * Creates an exception for a missing required claim.
     *
     * @param claimName the name of the missing claim
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException missingClaim(String claimName) {
        return new TokenValidationException(
                "Required claim is missing: " + claimName,
                "TOKEN-005",
                Map.of("claimName", claimName)
        );
    }

    /**
     * Creates an exception for a token missing required OIDC-A agent claims.
     *
     * @return a new {@link TokenValidationException}
     * @since 1.0.0
     */
    public static TokenValidationException missingAgentClaims() {
        return new TokenValidationException(
                "Token is missing required OIDC-A agent claims (agent_type and/or agent_provider)",
                "TOKEN-009",
                Map.of()
        );
    }
}
