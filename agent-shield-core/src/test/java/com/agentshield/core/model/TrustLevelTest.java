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

class TrustLevelTest {

    @Test
    void allValuesExist() {
        assertThat(TrustLevel.values()).containsExactly(
                TrustLevel.SELF_DECLARED,
                TrustLevel.VERIFIED,
                TrustLevel.HARDWARE_ATTESTED
        );
    }

    @Test
    void ordinalOrderMatchesTrustLevel() {
        assertThat(TrustLevel.SELF_DECLARED.ordinal())
                .isLessThan(TrustLevel.VERIFIED.ordinal());
        assertThat(TrustLevel.VERIFIED.ordinal())
                .isLessThan(TrustLevel.HARDWARE_ATTESTED.ordinal());
    }
}
