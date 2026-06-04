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

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EncryptionConfigTest {

    @Test
    void fullConstruction() {
        EncryptionConfig config = new EncryptionConfig("RSA-OAEP", "A256GCM", "enc-key-1");
        assertEquals("RSA-OAEP", config.algorithm());
        assertEquals("A256GCM", config.encryptionMethod());
        assertEquals("enc-key-1", config.keyId());
    }

    @Test
    void nullAlgorithmThrows() {
        assertThrows(NullPointerException.class, () -> new EncryptionConfig(null, "A256GCM", null));
    }

    @Test
    void nullEncryptionMethodThrows() {
        assertThrows(NullPointerException.class, () -> new EncryptionConfig("RSA-OAEP", null, null));
    }

    @Test
    void nullKeyIdIsPermitted() {
        EncryptionConfig config = new EncryptionConfig("RSA-OAEP", "A256GCM", null);
        assertNull(config.keyId());
    }
}
