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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AgentTypeTest {

    @Test
    void allEnumValuesExist() {
        assertThat(AgentType.values()).containsExactly(
                AgentType.ASSISTANT, AgentType.AUTONOMOUS,
                AgentType.TOOL, AgentType.ORCHESTRATOR
        );
    }

    @Test
    void toClaimValueReturnsLowercase() {
        assertThat(AgentType.ASSISTANT.toClaimValue()).isEqualTo("assistant");
        assertThat(AgentType.AUTONOMOUS.toClaimValue()).isEqualTo("autonomous");
        assertThat(AgentType.TOOL.toClaimValue()).isEqualTo("tool");
        assertThat(AgentType.ORCHESTRATOR.toClaimValue()).isEqualTo("orchestrator");
    }

    @Test
    void fromClaimValueParsesCorrectly() {
        assertThat(AgentType.fromClaimValue("assistant")).isEqualTo(AgentType.ASSISTANT);
        assertThat(AgentType.fromClaimValue("AUTONOMOUS")).isEqualTo(AgentType.AUTONOMOUS);
        assertThat(AgentType.fromClaimValue("Tool")).isEqualTo(AgentType.TOOL);
        assertThat(AgentType.fromClaimValue("ORCHESTRATOR")).isEqualTo(AgentType.ORCHESTRATOR);
    }

    @Test
    void fromClaimValueThrowsOnNull() {
        assertThatThrownBy(() -> AgentType.fromClaimValue(null))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void fromClaimValueThrowsOnInvalid() {
        assertThatThrownBy(() -> AgentType.fromClaimValue("unknown"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void roundTrip() {
        for (AgentType type : AgentType.values()) {
            assertThat(AgentType.fromClaimValue(type.toClaimValue())).isEqualTo(type);
        }
    }
}
