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
package com.agentshield.identity.key;

import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Embedded HTTP server for JWKS integration tests.
 *
 * <p>Serves configurable JSON responses on {@code /jwks} with controllable
 * status codes, response delays, and a request counter.
 *
 * @since 1.0.0
 */
class TestJwksServer implements AutoCloseable {

    private final HttpServer server;
    private volatile String responseBody = "{}";
    private volatile int statusCode = 200;
    private volatile Duration delay = Duration.ZERO;
    private final AtomicInteger requestCount = new AtomicInteger(0);

    /**
     * Creates and starts a test JWKS server on a random available port.
     *
     * @throws IOException if the server cannot be started
     * @since 1.0.0
     */
    TestJwksServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/jwks", exchange -> {
            requestCount.incrementAndGet();

            if (!delay.isZero()) {
                try {
                    Thread.sleep(delay.toMillis());
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }

            byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(statusCode, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
    }

    /**
     * Sets the JSON response body.
     *
     * @param body the response body
     * @since 1.0.0
     */
    void setResponse(String body) {
        this.responseBody = body;
    }

    /**
     * Sets the HTTP status code for responses.
     *
     * @param code the HTTP status code
     * @since 1.0.0
     */
    void setStatusCode(int code) {
        this.statusCode = code;
    }

    /**
     * Sets an artificial delay before responding.
     *
     * @param delay the delay duration
     * @since 1.0.0
     */
    void setDelay(Duration delay) {
        this.delay = delay;
    }

    /**
     * Returns the total number of requests received.
     *
     * @return the request count
     * @since 1.0.0
     */
    int getRequestCount() {
        return requestCount.get();
    }

    /**
     * Returns the full URI for the JWKS endpoint.
     *
     * @return the URI string (e.g. {@code http://127.0.0.1:12345/jwks})
     * @since 1.0.0
     */
    String getUri() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/jwks";
    }

    /**
     * Stops the HTTP server.
     *
     * @since 1.0.0
     */
    @Override
    public void close() {
        server.stop(0);
    }
}
