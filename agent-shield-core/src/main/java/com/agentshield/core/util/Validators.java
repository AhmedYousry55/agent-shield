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
package com.agentshield.core.util;

import java.time.Instant;
import java.util.Collection;

/**
 * Static validation utilities used across the AgentShield SDK.
 *
 * <p>All methods throw {@link IllegalArgumentException} with clear, descriptive messages
 * that include the field name for easy debugging.
 *
 * @since 1.0.0
 */
public final class Validators {

    private Validators() {
        // utility class
    }

    /**
     * Validates that a string is not null, empty, or blank.
     *
     * @param value     the string to validate
     * @param fieldName the field name for error messages
     * @return the validated string
     * @throws IllegalArgumentException if the string is null, empty, or blank
     * @since 1.0.0
     */
    public static String requireNonBlank(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " must not be null or blank");
        }
        return value;
    }

    /**
     * Validates that a value is not null.
     *
     * @param <T>       the value type
     * @param value     the value to validate
     * @param fieldName the field name for error messages
     * @return the validated value
     * @throws IllegalArgumentException if the value is null
     * @since 1.0.0
     */
    public static <T> T requireNonNull(T value, String fieldName) {
        if (value == null) {
            throw new IllegalArgumentException(fieldName + " must not be null");
        }
        return value;
    }

    /**
     * Validates that a collection is not null or empty.
     *
     * @param <T>       the element type
     * @param value     the collection to validate
     * @param fieldName the field name for error messages
     * @return the validated collection
     * @throws IllegalArgumentException if the collection is null or empty
     * @since 1.0.0
     */
    public static <T> Collection<T> requireNotEmpty(Collection<T> value, String fieldName) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be null or empty");
        }
        return value;
    }

    /**
     * Validates that an instant is not null and is in the future relative to the system clock.
     *
     * @param value     the instant to validate
     * @param fieldName the field name for error messages
     * @return the validated instant
     * @throws IllegalArgumentException if the instant is null or not in the future
     * @since 1.0.0
     */
    public static Instant requireFuture(Instant value, String fieldName) {
        return requireFuture(value, fieldName, Clock.system());
    }

    /**
     * Validates that an instant is not null and is in the future relative to the given clock.
     *
     * <p>This overload allows tests to inject a {@link Clock#fixed(Instant)} for
     * deterministic validation.
     *
     * @param value     the instant to validate
     * @param fieldName the field name for error messages
     * @param clock     the clock to use for "now"
     * @return the validated instant
     * @throws IllegalArgumentException if the instant is null or not after {@code clock.now()}
     * @since 1.0.0
     */
    public static Instant requireFuture(Instant value, String fieldName, Clock clock) {
        if (value == null) {
            throw new IllegalArgumentException(fieldName + " must not be null");
        }
        if (!value.isAfter(clock.now())) {
            throw new IllegalArgumentException(fieldName + " must be in the future");
        }
        return value;
    }

    /**
     * Validates that a scope string conforms to the OAuth 2.1 scope token format
     * (RFC 6749 Section 3.3).
     *
     * <p>A valid scope token consists of printable ASCII characters: {@code %x21 / %x23-5B / %x5D-7E}.
     * This excludes space ({@code 0x20}), double-quote ({@code 0x22}), and backslash ({@code 0x5C}).
     *
     * @param scope the scope string to validate
     * @return the validated scope string
     * @throws IllegalArgumentException if the scope is null, empty, or contains invalid characters
     * @since 1.0.0
     */
    public static String requireValidScope(String scope) {
        if (scope == null || scope.isEmpty()) {
            throw new IllegalArgumentException("scope must not be null or empty");
        }
        for (int i = 0; i < scope.length(); i++) {
            char c = scope.charAt(i);
            if (!isValidScopeChar(c)) {
                throw new IllegalArgumentException(
                        "scope contains invalid character '" + c + "' at position " + i
                                + ". Valid scope tokens consist of printable ASCII excluding space, "
                                + "double-quote, and backslash (RFC 6749 Section 3.3)"
                );
            }
        }
        return scope;
    }

    /**
     * Checks whether a character is valid in an OAuth 2.1 scope token.
     * Valid chars: 0x21, 0x23-0x5B, 0x5D-0x7E.
     */
    private static boolean isValidScopeChar(char c) {
        return c == 0x21
                || (c >= 0x23 && c <= 0x5B)
                || (c >= 0x5D && c <= 0x7E);
    }
}
