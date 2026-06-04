# AgentShield

[![Build](https://github.com/AhmedYousry55/agent-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedYousry55/agent-shield/actions/workflows/ci.yml)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.ahmedyousry55.agentshield/agent-shield-identity)](https://central.sonatype.com/artifact/io.github.ahmedyousry55.agentshield/agent-shield-identity)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

**AI Agent Identity & Delegated Authority SDK for Java**

The first open-source Java implementation of [OIDC-A 1.0](https://arxiv.org/abs/2509.25974) (OpenID Connect for Agents). Think "Spring Security for AI Agents."

## What It Does

- **Agent Identity Tokens** -- Issue and validate OIDC-A compliant JWTs for AI agents
- **Delegation Chains** -- Cryptographically signed user -> agent -> sub-agent delegation with scope narrowing
- **Attestation** -- Verify agent runtime integrity and trust levels
- **Capability-Based Authorization** -- Fine-grained `@RequireCapability("email:read")` access control
- **Spring Boot Starter** -- Auto-configuration, security filter, and annotations

## Modules

| Module | Description |
|--------|-------------|
| `agent-shield-core` | Domain model and SPIs (zero external framework deps) |
| `agent-shield-identity` | OIDC-A tokens, delegation, attestation (Nimbus JOSE+JWT) |
| `agent-shield-spring-boot-starter` | Auto-config, annotations, Spring Security filter |
| `agent-shield-mcp` | MCP security (Phase 2) |
| `agent-shield-guard` | LLM guardrails (Phase 3) |
| `agent-shield-samples` | Example apps (Spring AI, LangChain4j) |

## Quick Start

Add the dependency:

```xml
<dependency>
    <groupId>io.github.ahmedyousry55.agentshield</groupId>
    <artifactId>agent-shield-identity</artifactId>
    <version>0.1.0-SNAPSHOT</version>
</dependency>
```

Build and validate an agent token in 10 lines:

```java
// Create key store and token infrastructure
var keyStore      = new InMemoryKeyStore();
var tokenProvider = new NimbusTokenProvider(keyStore);
var tokenBuilder  = new AgentTokenBuilder(tokenProvider, keyStore, Clock.system(), IdGenerator.defaultGenerator());
var contextFactory = new AgentSecurityContextFactory(Clock.system());
var validator     = new AgentTokenValidator(tokenProvider, keyStore, null, null, contextFactory, Clock.system());

// Build an agent identity
var identity = AgentIdentity.builder()
        .subject("agent:my-assistant")
        .agentType(AgentType.ASSISTANT)
        .agentModel("claude-3")
        .agentProvider("anthropic.com")
        .agentInstanceId("inst-001")
        .capabilities(Set.of(new Capability("email:read", "Read emails", Set.of())))
        .build();

// Issue a signed JWT
String jwt = tokenBuilder.buildAgentToken(AgentTokenRequest.builder()
        .identity(identity)
        .issuer("https://auth.mycompany.com")
        .audience("my-api")
        .expiry(Instant.now().plusSeconds(3600))
        .signingConfig(SigningConfig.of("ES256"))
        .build());

// Validate and get security context
AgentSecurityContext ctx = validator.validate(jwt,
        ValidationPolicy.builder()
                .trustedIssuers(Set.of("https://auth.mycompany.com"))
                .expectedAudience("my-api")
                .build());

System.out.println("Agent: " + ctx.identity().agentType());       // ASSISTANT
System.out.println("Has email:read? " + ctx.hasCapability("email:read")); // true
```

## Building

```bash
# Requires Java 21+ and Maven 3.9+
mvn clean verify
```

## Standards Implemented

- **OIDC-A 1.0** -- OpenID Connect for Agents (arXiv 2509.25974)
- **OAuth 2.1** -- draft-ietf-oauth-v2-1
- **RFC 8693** -- Token Exchange
- **RFC 7523** -- JWT Client Authentication

## Documentation

See [JAVA_AGENT_IDENTITY_SDK_SPEC.md](JAVA_AGENT_IDENTITY_SDK_SPEC.md) for the complete architecture, API contracts, and build plan.

## License

[Apache License 2.0](LICENSE)
