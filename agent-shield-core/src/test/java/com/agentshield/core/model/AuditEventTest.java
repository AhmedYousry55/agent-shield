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

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuditEventTest {

    @Test
    void builderCreatesEvent() {
        var now = Instant.now();
        var event = AuditEvent.builder()
                .eventId("evt-001")
                .timestamp(now)
                .eventType("AGENT_AUTHENTICATED")
                .agentSubject("agent-001")
                .action("authenticate")
                .resource("/api/data")
                .outcome("SUCCESS")
                .details(Map.of("ip", "127.0.0.1"))
                .build();

        assertThat(event.eventId()).isEqualTo("evt-001");
        assertThat(event.timestamp()).isEqualTo(now);
        assertThat(event.eventType()).isEqualTo("AGENT_AUTHENTICATED");
        assertThat(event.agentSubject()).isEqualTo("agent-001");
        assertThat(event.action()).isEqualTo("authenticate");
        assertThat(event.resource()).isEqualTo("/api/data");
        assertThat(event.outcome()).isEqualTo("SUCCESS");
        assertThat(event.details()).containsEntry("ip", "127.0.0.1");
    }

    @Test
    void constructorRejectsNullEventId() {
        assertThatThrownBy(() -> AuditEvent.builder()
                .timestamp(Instant.now()).eventType("TEST").build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("eventId");
    }

    @Test
    void constructorRejectsNullTimestamp() {
        assertThatThrownBy(() -> AuditEvent.builder()
                .eventId("evt").eventType("TEST").build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("timestamp");
    }

    @Test
    void constructorRejectsNullEventType() {
        assertThatThrownBy(() -> AuditEvent.builder()
                .eventId("evt").timestamp(Instant.now()).build())
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("eventType");
    }

    @Test
    void nullDetailsDefaultsToEmptyMap() {
        var event = AuditEvent.builder()
                .eventId("evt")
                .timestamp(Instant.now())
                .eventType("TEST")
                .build();
        assertThat(event.details()).isEmpty();
    }

    @Test
    void detailsAreDefensivelyCopied() {
        var mutable = new HashMap<String, Object>(Map.of("k", "v"));
        var event = new AuditEvent("evt", Instant.now(), "TEST", null, null, null, null, mutable);
        mutable.put("k2", "v2");
        assertThat(event.details()).hasSize(1);
    }

    @Test
    void detailsAreUnmodifiable() {
        var event = AuditEvent.builder()
                .eventId("evt")
                .timestamp(Instant.now())
                .eventType("TEST")
                .details(Map.of("k", "v"))
                .build();
        assertThatThrownBy(() -> event.details().put("x", "y"))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void optionalFieldsCanBeNull() {
        var event = AuditEvent.builder()
                .eventId("evt")
                .timestamp(Instant.now())
                .eventType("TEST")
                .build();
        assertThat(event.agentSubject()).isNull();
        assertThat(event.action()).isNull();
        assertThat(event.resource()).isNull();
        assertThat(event.outcome()).isNull();
    }
}
