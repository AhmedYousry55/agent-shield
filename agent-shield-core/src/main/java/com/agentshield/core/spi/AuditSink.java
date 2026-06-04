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

import com.agentshield.core.model.AuditEvent;

import java.util.List;

/**
 * SPI for audit event emission.
 *
 * <p>Implementations route audit events to the appropriate sink — SLF4J logging,
 * Kafka topics, SIEM systems, database tables, etc.
 *
 * @since 1.0.0
 */
public interface AuditSink {

    /**
     * Emits a single audit event.
     *
     * @param event the audit event to emit
     * @since 1.0.0
     */
    void emit(AuditEvent event);

    /**
     * Emits a batch of audit events. Implementations may optimize batch writes
     * for throughput (e.g. bulk Kafka sends, batch inserts).
     *
     * @param events the audit events to emit
     * @since 1.0.0
     */
    void emitBatch(List<AuditEvent> events);
}
