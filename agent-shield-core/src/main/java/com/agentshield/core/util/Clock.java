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
import java.util.Objects;

/**
 * Abstraction over the system clock for testability.
 *
 * <p>Production code should use {@link #system()}. Tests should use
 * {@link #fixed(Instant)} to inject deterministic timestamps.
 *
 * @since 1.0.0
 */
public interface Clock {

    /**
     * Returns the current instant.
     *
     * @return the current {@link Instant}
     * @since 1.0.0
     */
    Instant now();

    /**
     * Returns a clock that delegates to {@link Instant#now()}.
     *
     * @return the system clock singleton
     * @since 1.0.0
     */
    static Clock system() {
        return SystemClock.INSTANCE;
    }

    /**
     * Returns a clock that always returns the given instant.
     *
     * @param instant the fixed instant to return
     * @return a fixed clock
     * @since 1.0.0
     */
    static Clock fixed(Instant instant) {
        return new FixedClock(instant);
    }
}

/**
 * System clock backed by {@link Instant#now()}.
 */
enum SystemClock implements Clock {
    INSTANCE;

    @Override
    public Instant now() {
        return Instant.now();
    }
}

/**
 * Fixed clock that always returns the same instant. Useful for testing.
 *
 * @param instant the fixed instant to return
 * @since 1.0.0
 */
record FixedClock(Instant instant) implements Clock {

    /**
     * Compact constructor with validation.
     *
     * @since 1.0.0
     */
    FixedClock {
        Objects.requireNonNull(instant, "instant must not be null");
    }

    @Override
    public Instant now() {
        return instant;
    }

    /**
     * Returns a new {@link FixedClock} with a different instant.
     *
     * @param newInstant the new instant
     * @return a new fixed clock
     * @since 1.0.0
     */
    FixedClock withNow(Instant newInstant) {
        return new FixedClock(newInstant);
    }
}
