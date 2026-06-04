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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ValidatorsTest {

    // --- requireNonBlank ---

    @Test
    void requireNonBlankPassesForValidString() {
        assertThat(Validators.requireNonBlank("hello", "field")).isEqualTo("hello");
    }

    @Test
    void requireNonBlankThrowsOnNull() {
        assertThatThrownBy(() -> Validators.requireNonBlank(null, "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    @Test
    void requireNonBlankThrowsOnEmpty() {
        assertThatThrownBy(() -> Validators.requireNonBlank("", "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    @Test
    void requireNonBlankThrowsOnBlank() {
        assertThatThrownBy(() -> Validators.requireNonBlank("   ", "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    // --- requireNonNull ---

    @Test
    void requireNonNullPassesForNonNull() {
        var obj = "test";
        assertThat(Validators.requireNonNull(obj, "field")).isSameAs(obj);
    }

    @Test
    void requireNonNullThrowsOnNull() {
        assertThatThrownBy(() -> Validators.requireNonNull(null, "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    // --- requireNotEmpty ---

    @Test
    void requireNotEmptyPassesForNonEmptyCollection() {
        var list = List.of("a", "b");
        assertThat(Validators.requireNotEmpty(list, "field")).isSameAs(list);
    }

    @Test
    void requireNotEmptyThrowsOnNull() {
        assertThatThrownBy(() -> Validators.requireNotEmpty(null, "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    @Test
    void requireNotEmptyThrowsOnEmptyCollection() {
        assertThatThrownBy(() -> Validators.requireNotEmpty(List.of(), "myField"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("myField");
    }

    // --- requireFuture ---

    @Test
    void requireFuturePassesForFutureInstant() {
        var now = Instant.parse("2025-01-01T00:00:00Z");
        var future = Instant.parse("2025-06-01T00:00:00Z");
        var clock = Clock.fixed(now);
        assertThat(Validators.requireFuture(future, "expiry", clock)).isEqualTo(future);
    }

    @Test
    void requireFutureThrowsOnNull() {
        var clock = Clock.fixed(Instant.now());
        assertThatThrownBy(() -> Validators.requireFuture(null, "expiry", clock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("expiry")
                .hasMessageContaining("null");
    }

    @Test
    void requireFutureThrowsOnPastInstant() {
        var now = Instant.parse("2025-06-01T00:00:00Z");
        var past = Instant.parse("2025-01-01T00:00:00Z");
        var clock = Clock.fixed(now);
        assertThatThrownBy(() -> Validators.requireFuture(past, "expiry", clock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("expiry")
                .hasMessageContaining("future");
    }

    @Test
    void requireFutureThrowsOnPresentInstant() {
        var now = Instant.parse("2025-06-01T00:00:00Z");
        var clock = Clock.fixed(now);
        assertThatThrownBy(() -> Validators.requireFuture(now, "expiry", clock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("future");
    }

    @Test
    void requireFutureWithoutClockUsesSystemClock() {
        var future = Instant.now().plusSeconds(3600);
        assertThat(Validators.requireFuture(future, "expiry")).isEqualTo(future);
    }

    // --- requireValidScope ---

    @ParameterizedTest
    @ValueSource(strings = {"read", "write", "email:send", "openid", "profile", "api.data.read", "a"})
    void requireValidScopePassesForValidScopes(String scope) {
        assertThat(Validators.requireValidScope(scope)).isEqualTo(scope);
    }

    @Test
    void requireValidScopeThrowsOnNull() {
        assertThatThrownBy(() -> Validators.requireValidScope(null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("null or empty");
    }

    @Test
    void requireValidScopeThrowsOnEmpty() {
        assertThatThrownBy(() -> Validators.requireValidScope(""))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("null or empty");
    }

    @Test
    void requireValidScopeThrowsOnSpace() {
        assertThatThrownBy(() -> Validators.requireValidScope("read write"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid character");
    }

    @Test
    void requireValidScopeThrowsOnBackslash() {
        assertThatThrownBy(() -> Validators.requireValidScope("path\\scope"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid character");
    }

    @Test
    void requireValidScopeThrowsOnDoubleQuote() {
        assertThatThrownBy(() -> Validators.requireValidScope("scope\"value"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid character");
    }

    @Test
    void requireValidScopeThrowsOnControlCharacter() {
        assertThatThrownBy(() -> Validators.requireValidScope("scope\u0001value"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid character");
    }

    @Test
    void requireValidScopeThrowsOnDelCharacter() {
        assertThatThrownBy(() -> Validators.requireValidScope("scope\u007Fvalue"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("invalid character");
    }

    @Test
    void requireValidScopeAcceptsExclamationMark() {
        // 0x21 is explicitly allowed
        assertThat(Validators.requireValidScope("!scope")).isEqualTo("!scope");
    }

    @Test
    void requireValidScopeAcceptsTilde() {
        // 0x7E (~) is the upper bound of valid chars
        assertThat(Validators.requireValidScope("scope~")).isEqualTo("scope~");
    }
}
