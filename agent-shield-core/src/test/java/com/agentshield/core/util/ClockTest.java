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

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

class ClockTest {

    @Test
    void systemClockReturnsCurrentTime() {
        var clock = Clock.system();
        var now = clock.now();
        assertThat(now).isCloseTo(Instant.now(), within(1, ChronoUnit.SECONDS));
    }

    @Test
    void systemClockReturnsSameInstance() {
        assertThat(Clock.system()).isSameAs(Clock.system());
    }

    @Test
    void fixedClockReturnsFixedInstant() {
        var instant = Instant.parse("2025-06-15T12:00:00Z");
        var clock = Clock.fixed(instant);
        assertThat(clock.now()).isEqualTo(instant);
    }

    @Test
    void fixedClockReturnsSameInstantOnMultipleCalls() {
        var instant = Instant.parse("2025-01-01T00:00:00Z");
        var clock = Clock.fixed(instant);
        assertThat(clock.now()).isEqualTo(clock.now()).isEqualTo(instant);
    }

    @Test
    void fixedClockWithNowCreatesDifferentClock() {
        var instant1 = Instant.parse("2025-01-01T00:00:00Z");
        var instant2 = Instant.parse("2025-06-01T00:00:00Z");
        var clock1 = (FixedClock) Clock.fixed(instant1);
        var clock2 = clock1.withNow(instant2);
        assertThat(clock1.now()).isEqualTo(instant1);
        assertThat(clock2.now()).isEqualTo(instant2);
    }

    @Test
    void systemClockIsClockInstance() {
        assertThat(Clock.system()).isInstanceOf(Clock.class);
    }

    @Test
    void fixedClockIsClockInstance() {
        assertThat(Clock.fixed(Instant.now())).isInstanceOf(Clock.class);
    }
}
