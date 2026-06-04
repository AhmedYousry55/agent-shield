# AgentShield: AI Agent Identity & Delegated Authority SDK for Java

## Complete Project Specification & Implementation Guide

**Version:** 1.0.0-SNAPSHOT
**Author:** Ahmed Yousry Menisy
**Date:** March 2026
**License:** Apache 2.0

---

## Table of Contents

1. [Project Vision & Why We're Building This](#1-project-vision--why-were-building-this)
2. [Market Context & Acquisition Strategy](#2-market-context--acquisition-strategy)
3. [Standards & Specifications We Implement](#3-standards--specifications-we-implement)
4. [High-Level Architecture](#4-high-level-architecture)
5. [Repository & Module Structure](#5-repository--module-structure)
6. [Low-Level Design: Core Module](#6-low-level-design-core-module)
7. [Low-Level Design: Identity Module](#7-low-level-design-identity-module)
8. [Low-Level Design: Spring Boot Starter](#8-low-level-design-spring-boot-starter)
9. [API Design & Public Interfaces](#9-api-design--public-interfaces)
10. [Data Flow & Sequence Diagrams](#10-data-flow--sequence-diagrams)
11. [Technology Stack & Dependencies](#11-technology-stack--dependencies)
12. [Month-by-Month Build Plan](#12-month-by-month-build-plan)
13. [Testing Strategy](#13-testing-strategy)
14. [Future Modules: MCP Security & Guardrails](#14-future-modules-mcp-security--guardrails)
15. [Extension Points & Interface Contracts for Future Modules](#15-extension-points--interface-contracts-for-future-modules)
16. [Developer Experience & Integration Examples](#16-developer-experience--integration-examples)
17. [Open Source Strategy & Community Building](#17-open-source-strategy--community-building)
18. [Claude Code Implementation Guide](#18-claude-code-implementation-guide)

---

## 1. Project Vision & Why We're Building This

### What We're Building

AgentShield is a **Java-native SDK** that provides authentication, authorization, and identity management for AI agents. It is the **first open-source Java implementation** of the emerging OIDC-A 1.0 (OpenID Connect for Agents) specification and related IETF drafts for agent authentication.

Think of it as **"Spring Security for AI Agents"** — a single Maven dependency that lets Java enterprise teams securely deploy AI agents with proper identity tokens, delegation chains, and capability-based authorization instead of shared API keys.

### Why We're Building This

**The problem is enormous and urgent:**

- **88% of organizations** deploying AI agents have confirmed or suspected security incidents.
- **45.6% still use shared or static API keys** for agent authentication — the equivalent of giving every employee the same password.
- Only **14.4% of teams** deploying AI agents have full security approval.
- The OpenID Foundation published a whitepaper in October 2025 calling agent identity "the new frontier."
- Multiple IETF drafts are actively being written (OIDC-A 1.0, draft-yao-agent-auth-considerations, draft-oauth-ai-agents-on-behalf-of-user, AAuth, draft-jia-oauth-scope-aggregation) but **zero open-source implementations exist** — especially not in Java.

**The Java ecosystem has a critical gap:**

- 90% of enterprise backend systems run on Java/JVM.
- Spring AI 1.0 GA and LangChain4j 1.0 beta shipped in 2025 — Java can now build AI agents.
- But ALL security tooling for AI agents exists only in Python (if at all).
- Enterprise Java teams deploying agents through Spring AI have NO native way to handle agent identity, delegation, or scoped authorization.

**Why this specific SDK matters for acquisition:**

- Identity/security SDKs command 3–5x higher acquisition multiples than developer productivity tools.
- CrowdStrike paid **$740M for SGNL** (identity security). Microsoft's **Entra Workload ID** is a strategic priority.
- The identity security market is projected to reach **$56B by 2029**.
- Being the **reference implementation** of OIDC-A 1.0 for Java makes this the default choice for every enterprise deploying agents.

### Target Acquirers

1. **Microsoft** — Entra ID dominates enterprise identity, needs agent identity for Copilot ecosystem
2. **Google** — Cloud IAM, Vertex AI, ADK for Java all need agent auth
3. **Anthropic** — Created MCP, invested in Astrix Security for NHI, needs the security layer
4. **Amazon** — Bedrock agent deployments need enterprise-grade auth
5. **Okta/Auth0** — Core business is identity, agents are the next frontier
6. **CrowdStrike** — Already acquired SGNL for $740M, building AI-aware identity

---

## 2. Market Context & Acquisition Strategy

### Acquisition Case Studies That Inform Our Strategy

| Company | Acquirer | Price | Time to Acquisition | Key Factor |
|---------|----------|-------|---------------------|------------|
| OpenClaw | OpenAI (acqui-hire) | Undisclosed | ~3 months | 196K GitHub stars, 2M weekly users, workflow infrastructure |
| Base44 | Wix | ~$80M | 6 months | Solo founder, $3.5M ARR, 300K users, shipped 13x/day |
| Fig | Amazon/AWS | Undisclosed | ~2 years | 22K GitHub stars, CLI autocomplete, developer UX |
| Windsurf | Google | $2.4B (talent deal) | ~2 years | 350 enterprise customers, AI coding tools |
| SGNL | CrowdStrike | $740M | ~3 years | Identity security for AI era |
| Statsig | OpenAI | $1.1B | ~4 years | Feature flags + experimentation platform |

### Our Target Outcome

- **Timeline:** 6–12 months to acquisition-ready traction
- **Minimum viable traction:** 2,000+ GitHub stars, 5+ enterprise pilots, 500+ Maven Central downloads/week
- **Target valuation range:** $5M–$30M+ (acqui-hire to strategic acquisition)
- **Positioning:** "The reference OIDC-A 1.0 implementation for Java enterprise"

---

## 3. Standards & Specifications We Implement

### Primary Standards

#### OIDC-A 1.0 (OpenID Connect for Agents)
- **Source:** arXiv paper 2509.25974, GitHub: subramanya1997/oidc-a
- **Published:** September 2025, actively developing
- **What it defines:**
  - Agent identity claims (agent_type, agent_model, agent_version, agent_provider, agent_instance_id, agent_context_id)
  - Delegation chain representation and validation
  - Agent attestation framework (attestation evidence, verification endpoints)
  - Capability-based authorization
  - Agent-specific client registration metadata
  - Discovery endpoint extensions (agent_attestation_endpoint, agent_capabilities_endpoint)
  - Standard ID Token structure with agent-specific claims

#### OAuth 2.1 (RFC draft-ietf-oauth-v2-1)
- The base authorization framework we extend
- Key differences from OAuth 2.0: PKCE required for all clients, no implicit grant, no password grant

#### IETF Agent Auth Drafts
- **draft-yao-agent-auth-considerations-01** (October 2025): Agent Communication Network auth workflows, agent-to-agent delegation, MCP server authentication
- **draft-oauth-ai-agents-on-behalf-of-user-02**: On-Behalf-Of user authorization for AI agents, actor tokens
- **draft-rosenberg-oauth-aauth-01** (AAuth): Agentic Authorization OAuth 2.1 extension for voice/text channel agents
- **draft-jia-oauth-scope-aggregation-00**: Scope aggregation for multi-step AI agent workflows
- **draft-song-oauth-ai-agent-authorization-00**: Target-based authorization for physical/virtual AI agents

### Supporting Standards

- **RFC 7519** — JSON Web Token (JWT)
- **RFC 7515/7516** — JSON Web Signature (JWS) / JSON Web Encryption (JWE)
- **RFC 7517** — JSON Web Key (JWK)
- **RFC 7523** — JWT Profile for OAuth 2.0 Client Authentication
- **RFC 8705** — OAuth 2.0 Mutual-TLS Client Authentication
- **RFC 7636** — PKCE (Proof Key for Code Exchange)
- **RFC 9068** — JWT Profile for OAuth 2.0 Access Tokens
- **RFC 8693** — OAuth 2.0 Token Exchange
- **OpenID Connect Core 1.0** — Base OIDC specification we extend

---

## 4. High-Level Architecture

### System Context Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                    Enterprise Java Application                   │
│  ┌──────────────┐  ┌──────────────┐  ┌───────────────────────┐  │
│  │  Spring AI /  │  │  Your Agent  │  │   MCP Client /        │  │
│  │  LangChain4j │  │  Business    │  │   Tool Executor       │  │
│  │  Agent Code  │  │  Logic       │  │                       │  │
│  └──────┬───────┘  └──────┬───────┘  └───────────┬───────────┘  │
│         │                 │                       │              │
│  ┌──────┴─────────────────┴───────────────────────┴───────────┐  │
│  │                                                             │  │
│  │              AgentShield SDK (this project)                 │  │
│  │                                                             │  │
│  │  ┌─────────────────────────────────────────────────────┐   │  │
│  │  │              agent-security-core                     │   │  │
│  │  │  • AgentIdentity model • SecurityContext             │   │  │
│  │  │  • DelegationChain     • AuditEvent                  │   │  │
│  │  │  • Capability model    • Common exceptions           │   │  │
│  │  └─────────────────────────────────────────────────────┘   │  │
│  │                                                             │  │
│  │  ┌─────────────────────────────────────────────────────┐   │  │
│  │  │           agent-security-identity (Phase 1 - NOW)    │   │  │
│  │  │  • OIDC-A token builder/parser                       │   │  │
│  │  │  • Agent registration (dynamic client reg)           │   │  │
│  │  │  • Delegation chain builder & validator               │   │  │
│  │  │  • Attestation evidence builder & verifier            │   │  │
│  │  │  • Ephemeral scoped token service                     │   │  │
│  │  │  • Capability-based authorization engine              │   │  │
│  │  │  • Token exchange service (RFC 8693)                  │   │  │
│  │  │  • Key management (JWK rotation, PKCS#11 optional)    │   │  │
│  │  └─────────────────────────────────────────────────────┘   │  │
│  │                                                             │  │
│  │  ┌─────────────────────────────────────────────────────┐   │  │
│  │  │           agent-security-mcp (Phase 2 - Later)       │   │  │
│  │  │  • MCP tool-call authorization                       │   │  │
│  │  │  • MCP request validation pipeline                   │   │  │
│  │  │  • MCP server attestation                            │   │  │
│  │  │  • MCP audit logging                                 │   │  │
│  │  └─────────────────────────────────────────────────────┘   │  │
│  │                                                             │  │
│  │  ┌─────────────────────────────────────────────────────┐   │  │
│  │  │           agent-security-guard (Phase 3 - Later)     │   │  │
│  │  │  • Prompt injection detection                        │   │  │
│  │  │  • PII scanning & redaction                          │   │  │
│  │  │  • Toxicity filtering                                │   │  │
│  │  │  • Output validation                                 │   │  │
│  │  └─────────────────────────────────────────────────────┘   │  │
│  │                                                             │  │
│  │  ┌─────────────────────────────────────────────────────┐   │  │
│  │  │      agent-security-spring-boot-starter              │   │  │
│  │  │  • Auto-configuration for all modules                │   │  │
│  │  │  • application.yml property binding                  │   │  │
│  │  │  • Spring Security integration                       │   │  │
│  │  │  • Actuator health/metrics endpoints                 │   │  │
│  │  └─────────────────────────────────────────────────────┘   │  │
│  │                                                             │  │
│  └─────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────┘
         │                    │                      │
         ▼                    ▼                      ▼
┌─────────────┐    ┌──────────────────┐    ┌─────────────────┐
│ Authorization│    │  Resource Server  │    │  MCP Servers /   │
│ Server       │    │  (APIs the agent  │    │  External Tools  │
│ (Keycloak,   │    │   accesses)       │    │                  │
│  Auth0,      │    │                   │    │                  │
│  Entra ID)   │    │                   │    │                  │
└─────────────┘    └──────────────────┘    └─────────────────┘
```

### Layered Architecture (Hexagonal/Ports & Adapters)

```
┌──────────────────────────────────────────────────────────┐
│                     APPLICATION LAYER                      │
│  AgentSecurityService, DelegationService, TokenService     │
│  (Orchestrates domain objects, implements use cases)        │
├──────────────────────────────────────────────────────────┤
│                       DOMAIN LAYER                         │
│  AgentIdentity, DelegationChain, Attestation,              │
│  Capability, AgentToken, SecurityPolicy                    │
│  (Pure Java POJOs, no framework dependencies)              │
├──────────────────────────────────────────────────────────┤
│                        PORT LAYER                          │
│  TokenProvider (SPI), KeyProvider (SPI),                    │
│  AttestationVerifier (SPI), AuditSink (SPI),               │
│  AgentRegistry (SPI), AuthorizationServerClient (SPI)      │
│  (Interfaces that adapters implement)                      │
├──────────────────────────────────────────────────────────┤
│                      ADAPTER LAYER                         │
│  NimbusTokenProvider, FileSystemKeyProvider,                │
│  HttpAttestationVerifier, Slf4jAuditSink,                  │
│  InMemoryAgentRegistry, OkHttpAuthServerClient             │
│  (Concrete implementations, swappable)                     │
├──────────────────────────────────────────────────────────┤
│                   INTEGRATION LAYER                        │
│  SpringBootAutoConfiguration, SpringSecurityFilter,        │
│  MicrometerMetrics, ActuatorEndpoints                      │
│  (Framework bindings, optional)                            │
└──────────────────────────────────────────────────────────┘
```

---

## 5. Repository & Module Structure

### Maven Multi-Module Project

```
agent-shield/
├── pom.xml                                    # Parent POM (BOM, dependency management)
├── README.md
├── LICENSE                                    # Apache 2.0
├── CONTRIBUTING.md
├── .github/
│   ├── workflows/
│   │   ├── ci.yml                             # Build + test on every PR
│   │   ├── release.yml                        # Publish to Maven Central
│   │   └── codeql.yml                         # Security scanning
│   └── ISSUE_TEMPLATE/
│
├── agent-shield-core/                         # Module 1: Core domain model
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/agentshield/core/
│       │   ├── model/                         # Domain objects
│       │   │   ├── AgentIdentity.java
│       │   │   ├── AgentType.java             # Enum: ASSISTANT, AUTONOMOUS, TOOL, ORCHESTRATOR
│       │   │   ├── DelegationChain.java
│       │   │   ├── DelegationStep.java
│       │   │   ├── Attestation.java
│       │   │   ├── AttestationEvidence.java
│       │   │   ├── Capability.java
│       │   │   ├── CapabilityConstraint.java
│       │   │   ├── AgentSecurityContext.java
│       │   │   ├── SecurityPolicy.java
│       │   │   └── AuditEvent.java
│       │   ├── spi/                           # Service Provider Interfaces (ports)
│       │   │   ├── TokenProvider.java
│       │   │   ├── KeyProvider.java
│       │   │   ├── AttestationVerifier.java
│       │   │   ├── AuditSink.java
│       │   │   ├── AgentRegistry.java
│       │   │   ├── AuthorizationServerClient.java
│       │   │   └── SecurityPolicyEngine.java
│       │   ├── exception/                     # Exception hierarchy
│       │   │   ├── AgentShieldException.java
│       │   │   ├── TokenValidationException.java
│       │   │   ├── DelegationChainException.java
│       │   │   ├── AttestationException.java
│       │   │   ├── InsufficientCapabilityException.java
│       │   │   └── AgentRegistrationException.java
│       │   └── util/                          # Shared utilities
│       │       ├── Clock.java                 # Abstraction for testability
│       │       ├── IdGenerator.java
│       │       └── Validators.java
│       └── test/java/com/agentshield/core/
│           ├── model/
│           └── util/
│
├── agent-shield-identity/                     # Module 2: Identity & Auth (PHASE 1)
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/agentshield/identity/
│       │   ├── token/                         # OIDC-A token operations
│       │   │   ├── AgentTokenBuilder.java     # Build OIDC-A compliant ID tokens
│       │   │   ├── AgentTokenParser.java      # Parse & validate agent tokens
│       │   │   ├── AgentTokenValidator.java   # Full validation pipeline
│       │   │   ├── AgentClaimsSet.java        # OIDC-A claims representation
│       │   │   ├── DelegationTokenBuilder.java # Build delegation tokens
│       │   │   └── EphemeralTokenService.java # Short-lived scoped tokens
│       │   ├── delegation/                    # Delegation chain management
│       │   │   ├── DelegationChainBuilder.java
│       │   │   ├── DelegationChainValidator.java
│       │   │   ├── DelegationPolicy.java      # Rules for delegation (max depth, scope constraints)
│       │   │   └── ScopeAggregator.java       # Multi-step workflow scope aggregation
│       │   ├── attestation/                   # Agent attestation
│       │   │   ├── AttestationBuilder.java
│       │   │   ├── AttestationVerifierImpl.java
│       │   │   ├── RemoteAttestationClient.java
│       │   │   └── TrustLevel.java            # Enum: SELF_DECLARED, VERIFIED, HARDWARE_ATTESTED
│       │   ├── registration/                  # Agent dynamic registration
│       │   │   ├── AgentRegistrationRequest.java
│       │   │   ├── AgentRegistrationResponse.java
│       │   │   ├── AgentRegistrationClient.java
│       │   │   └── AgentMetadata.java
│       │   ├── authorization/                 # Capability-based authorization
│       │   │   ├── CapabilityChecker.java
│       │   │   ├── CapabilityPolicy.java
│       │   │   ├── ConstraintEvaluator.java
│       │   │   └── ScopeResolver.java
│       │   ├── exchange/                      # Token exchange (RFC 8693)
│       │   │   ├── TokenExchangeService.java
│       │   │   ├── TokenExchangeRequest.java
│       │   │   └── TokenExchangeResponse.java
│       │   ├── key/                           # Key management
│       │   │   ├── AgentKeyManager.java
│       │   │   ├── JwkSetProvider.java
│       │   │   ├── KeyRotationScheduler.java
│       │   │   └── InMemoryKeyStore.java
│       │   ├── provider/                      # SPI implementations (adapters)
│       │   │   ├── NimbusTokenProvider.java   # Nimbus JOSE+JWT based
│       │   │   ├── OkHttpAuthServerClient.java
│       │   │   └── Slf4jAuditSink.java
│       │   └── AgentSecurityService.java      # Main entry point / facade
│       └── test/java/com/agentshield/identity/
│           ├── token/
│           ├── delegation/
│           ├── attestation/
│           ├── authorization/
│           └── integration/                   # Integration tests with Keycloak testcontainer
│
├── agent-shield-spring-boot-starter/          # Module 3: Spring Boot integration
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/agentshield/spring/
│       │   ├── autoconfigure/
│       │   │   ├── AgentShieldAutoConfiguration.java
│       │   │   ├── AgentShieldProperties.java
│       │   │   └── AgentShieldConditions.java
│       │   ├── security/
│       │   │   ├── AgentAuthenticationFilter.java   # Servlet filter for agent tokens
│       │   │   ├── AgentAuthenticationToken.java    # Spring Security auth token
│       │   │   ├── AgentSecurityConfigurer.java
│       │   │   └── AgentMethodSecurityAspect.java   # @RequireCapability aspect
│       │   ├── annotation/
│       │   │   ├── RequireCapability.java            # @RequireCapability("email:read")
│       │   │   ├── RequireAttestation.java           # @RequireAttestation(level = VERIFIED)
│       │   │   ├── RequireDelegation.java            # @RequireDelegation(maxDepth = 3)
│       │   │   └── AgentSecured.java                 # Meta-annotation combining all
│       │   ├── actuator/
│       │   │   ├── AgentShieldHealthIndicator.java
│       │   │   └── AgentShieldMetricsEndpoint.java
│       │   └── web/
│       │       └── AgentSecurityContextHolder.java   # ThreadLocal / Virtual Thread context
│       ├── main/resources/
│       │   └── META-INF/
│       │       └── spring/
│       │           └── org.springframework.boot.autoconfigure.AutoConfiguration.imports
│       └── test/
│
├── agent-shield-mcp/                          # Module 4: MCP Security (PHASE 2 — FUTURE)
│   ├── pom.xml                                # Depends on core + identity
│   └── src/main/java/com/agentshield/mcp/    # Placeholder structure only
│       ├── McpSecurityFilter.java
│       ├── ToolCallAuthorizer.java
│       ├── McpRequestValidator.java
│       ├── McpServerAttestationVerifier.java
│       └── McpAuditLogger.java
│
├── agent-shield-guard/                        # Module 5: Guardrails (PHASE 3 — FUTURE)
│   ├── pom.xml                                # Depends on core
│   └── src/main/java/com/agentshield/guard/  # Placeholder structure only
│       ├── PromptInjectionDetector.java
│       ├── PiiScanner.java
│       ├── ToxicityFilter.java
│       └── OutputValidator.java
│
├── agent-shield-samples/                      # Module 6: Example applications
│   ├── sample-spring-ai/                      # Spring AI + AgentShield
│   ├── sample-langchain4j/                    # LangChain4j + AgentShield
│   └── sample-mcp-server/                     # MCP server with AgentShield
│
└── docs/
    ├── getting-started.md
    ├── oidc-a-implementation-notes.md
    ├── delegation-chains.md
    ├── attestation.md
    └── migration-from-api-keys.md
```

---

## 6. Low-Level Design: Core Module

### 6.1 Domain Models

```java
// === AgentIdentity.java ===
// Represents the identity of an AI agent per OIDC-A 1.0 Section 3
// This is the central domain object — immutable, serializable

package com.agentshield.core.model;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

public record AgentIdentity(
    String subject,              // OIDC "sub" — unique agent identifier
    AgentType agentType,         // OIDC-A "agent_type" — assistant, autonomous, tool, orchestrator
    String agentModel,           // OIDC-A "agent_model" — e.g. "gpt-4", "claude-3"
    String agentVersion,         // OIDC-A "agent_version" — e.g. "2025-03"
    String agentProvider,        // OIDC-A "agent_provider" — e.g. "openai.com", "anthropic.com"
    String agentInstanceId,      // OIDC-A "agent_instance_id" — specific running instance
    String agentContextId,       // OIDC-A "agent_context_id" — conversation/task ID
    Set<Capability> capabilities,// OIDC-A capabilities the agent has been granted
    Instant issuedAt,
    Instant expiresAt,
    Map<String, Object> additionalClaims  // Extension point for custom claims
) {
    // Builder pattern for ergonomic construction
    public static Builder builder() { return new Builder(); }
    
    public static class Builder { /* ... */ }
}

// === AgentType.java ===
public enum AgentType {
    ASSISTANT,      // Responds to user queries, semi-autonomous
    AUTONOMOUS,     // Fully autonomous, acts without user prompting
    TOOL,           // Single-purpose tool agent (e.g., code executor)
    ORCHESTRATOR;   // Coordinates other agents
    
    public String toClaimValue() {
        return name().toLowerCase();
    }
    
    public static AgentType fromClaimValue(String value) {
        return valueOf(value.toUpperCase());
    }
}

// === DelegationChain.java ===
// Represents the chain of delegation from original user through agents
// Per OIDC-A Section 5 (Delegation Framework)

public record DelegationChain(
    List<DelegationStep> steps,       // Ordered: [0]=original delegator, [n]=current agent
    String delegationPurpose,          // Human-readable purpose
    Instant chainCreatedAt,
    Instant chainExpiresAt,
    int maxDepth                       // Policy: max number of delegation hops allowed
) {
    public DelegationStep originalDelegator() { return steps.getFirst(); }
    public DelegationStep currentAgent() { return steps.getLast(); }
    public int depth() { return steps.size() - 1; }
    public boolean isWithinDepthLimit() { return depth() <= maxDepth; }
    
    // Validate the entire chain: signatures, expiry, scope narrowing
    public ValidationResult validate() { /* ... */ }
}

// === DelegationStep.java ===
public record DelegationStep(
    String delegatorSubject,        // Who delegated (user sub or agent sub)
    String delegateSubject,         // Who received delegation (agent sub)
    Set<String> grantedScopes,      // Scopes this step grants (must be subset of parent)
    DelegationConstraints constraints, // Time bounds, data classification, approval requirements
    Instant delegatedAt,
    String evidence                 // JWT signature proving this delegation
) {}

// === DelegationConstraints.java ===
public record DelegationConstraints(
    String timeBound,                  // e.g. "business_hours", "30_minutes", "session"
    Set<String> dataClassification,    // e.g. ["public", "internal"] — not "confidential"
    Set<String> requiresApproval,      // Actions needing human approval: ["financial", "personnel"]
    Map<String, Object> custom         // Extension point
) {}

// === Attestation.java ===
// Per OIDC-A Section 6 (Attestation Framework)
public record Attestation(
    String format,                // e.g. "eat+jwt" (Entity Attestation Token)
    String token,                 // The signed attestation JWT
    TrustLevel trustLevel,        // SELF_DECLARED, VERIFIED, HARDWARE_ATTESTED
    Instant lastVerified,
    String provider,              // Who issued attestation
    Map<String, Object> evidence  // Additional attestation data
) {}

// === Capability.java ===
public record Capability(
    String id,                    // e.g. "email:read", "calendar:manage", "data:query"
    String description,           // Human-readable description
    Set<String> constraints       // e.g. ["max_tokens:4096", "allowed_tools:search,calculator"]
) {}

// === AgentSecurityContext.java ===
// The runtime context available to application code — similar to Spring SecurityContext
public record AgentSecurityContext(
    AgentIdentity identity,
    DelegationChain delegationChain,
    Attestation attestation,
    Set<String> effectiveScopes,       // Intersection of all delegation scopes
    Instant authenticatedAt,
    String tokenId                     // jti for audit correlation
) {
    public boolean hasCapability(String capabilityId) {
        return identity.capabilities().stream()
            .anyMatch(c -> c.id().equals(capabilityId));
    }
    
    public boolean hasScope(String scope) {
        return effectiveScopes.contains(scope);
    }
}

// === AuditEvent.java ===
public record AuditEvent(
    String eventId,
    Instant timestamp,
    String eventType,             // AGENT_AUTHENTICATED, DELEGATION_CREATED, TOKEN_ISSUED, etc.
    String agentSubject,
    String action,
    String resource,
    String outcome,               // SUCCESS, DENIED, ERROR
    Map<String, Object> details
) {}
```

### 6.2 Service Provider Interfaces (SPIs / Ports)

```java
// === TokenProvider.java ===
// SPI for JWT creation and parsing — implemented by NimbusTokenProvider
package com.agentshield.core.spi;

public interface TokenProvider {
    String createSignedJwt(Map<String, Object> claims, SigningConfig config);
    Map<String, Object> parseAndValidateJwt(String token, ValidationConfig config);
    String createEncryptedJwt(Map<String, Object> claims, EncryptionConfig config);
}

// === KeyProvider.java ===
// SPI for cryptographic key management
public interface KeyProvider {
    JwkSet getSigningKeys();
    JwkSet getEncryptionKeys();
    JwkSet getPublicJwkSet();     // For /.well-known/jwks.json
    void rotateKeys();
}

// === AttestationVerifier.java ===
// SPI for verifying agent attestation claims
public interface AttestationVerifier {
    AttestationResult verify(Attestation attestation, AgentIdentity identity);
    boolean supports(String attestationFormat);  // e.g. "eat+jwt", "x509", "tpm"
}

// === AuditSink.java ===
// SPI for audit event emission — default is SLF4J, can be Kafka, SIEM, etc.
public interface AuditSink {
    void emit(AuditEvent event);
    void emitBatch(List<AuditEvent> events);
}

// === AgentRegistry.java ===
// SPI for agent registration and lookup
public interface AgentRegistry {
    AgentRegistrationResponse register(AgentRegistrationRequest request);
    Optional<AgentIdentity> lookup(String agentSubject);
    void deregister(String agentSubject);
    List<AgentIdentity> listByProvider(String provider);
}

// === SecurityPolicyEngine.java ===
// SPI for policy evaluation — can be backed by OPA, Cedar, or simple rules
public interface SecurityPolicyEngine {
    PolicyDecision evaluate(AgentSecurityContext context, String action, String resource);
    void loadPolicies(List<SecurityPolicy> policies);
}
```

---

## 7. Low-Level Design: Identity Module

### 7.1 Token Operations

```java
// === AgentTokenBuilder.java ===
// Builds OIDC-A compliant agent identity tokens
package com.agentshield.identity.token;

public class AgentTokenBuilder {

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;
    
    /**
     * Build an OIDC-A compliant ID Token for an agent.
     * 
     * The resulting JWT includes standard OIDC claims plus:
     * - agent_type, agent_model, agent_version, agent_provider
     * - agent_instance_id, agent_context_id
     * - delegation_chain (if delegated)
     * - agent_attestation (if attested)
     * - agent_capabilities (list of granted capabilities)
     */
    public String buildAgentToken(AgentTokenRequest request) {
        Map<String, Object> claims = new LinkedHashMap<>();
        
        // Standard OIDC claims
        claims.put("iss", request.issuer());
        claims.put("sub", request.identity().subject());
        claims.put("aud", request.audience());
        claims.put("iat", Instant.now().getEpochSecond());
        claims.put("exp", request.expiry().getEpochSecond());
        claims.put("jti", IdGenerator.generate());
        
        // OIDC-A agent identity claims
        claims.put("agent_type", request.identity().agentType().toClaimValue());
        claims.put("agent_model", request.identity().agentModel());
        claims.put("agent_version", request.identity().agentVersion());
        claims.put("agent_provider", request.identity().agentProvider());
        claims.put("agent_instance_id", request.identity().agentInstanceId());
        if (request.identity().agentContextId() != null) {
            claims.put("agent_context_id", request.identity().agentContextId());
        }
        
        // Delegation claims (if agent acts on behalf of user/other agent)
        if (request.delegationChain() != null) {
            claims.put("delegator_sub", request.delegationChain().originalDelegator().delegatorSubject());
            claims.put("delegation_chain", serializeDelegationChain(request.delegationChain()));
            claims.put("delegation_purpose", request.delegationChain().delegationPurpose());
        }
        
        // Attestation claims
        if (request.attestation() != null) {
            claims.put("agent_attestation", serializeAttestation(request.attestation()));
        }
        
        // Capability claims
        if (request.identity().capabilities() != null && !request.identity().capabilities().isEmpty()) {
            claims.put("agent_capabilities", request.identity().capabilities().stream()
                .map(Capability::id)
                .toList());
        }
        
        return tokenProvider.createSignedJwt(claims, request.signingConfig());
    }
    
    /**
     * Build an ephemeral token — short-lived, narrowly scoped,
     * for a single tool call or API invocation.
     */
    public String buildEphemeralToken(EphemeralTokenRequest request) {
        // Ephemeral tokens have:
        // - Short TTL (30s–5min)
        // - Restricted scope (subset of parent token)
        // - Single-use jti
        // - Bound to specific action/resource
        // ...
    }
}

// === AgentTokenValidator.java ===
// Full validation pipeline for incoming agent tokens
public class AgentTokenValidator {

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;
    private final AttestationVerifier attestationVerifier;
    private final DelegationChainValidator delegationValidator;
    
    /**
     * Validate an agent token with full OIDC-A compliance.
     * 
     * Validation steps:
     * 1. Parse JWT and verify signature
     * 2. Check standard claims (iss, aud, exp, iat, nbf)
     * 3. Extract and validate agent-specific claims
     * 4. Validate delegation chain (if present)
     * 5. Verify attestation (if present and required by policy)
     * 6. Build AgentSecurityContext
     */
    public AgentSecurityContext validate(String token, ValidationPolicy policy) {
        // Step 1: Parse and verify signature
        Map<String, Object> claims = tokenProvider.parseAndValidateJwt(
            token, 
            ValidationConfig.builder()
                .expectedIssuer(policy.trustedIssuers())
                .expectedAudience(policy.expectedAudience())
                .requiredClaims(Set.of("agent_type", "agent_provider"))
                .build()
        );
        
        // Step 2: Extract agent identity
        AgentIdentity identity = extractAgentIdentity(claims);
        
        // Step 3: Validate delegation chain
        DelegationChain chain = null;
        if (claims.containsKey("delegation_chain")) {
            chain = delegationValidator.validate(
                deserializeDelegationChain(claims),
                policy.delegationPolicy()
            );
        }
        
        // Step 4: Verify attestation
        Attestation attestation = null;
        if (claims.containsKey("agent_attestation")) {
            attestation = deserializeAttestation(claims);
            if (policy.requireAttestation()) {
                AttestationResult result = attestationVerifier.verify(attestation, identity);
                if (!result.isValid()) {
                    throw new AttestationException("Attestation verification failed: " + result.reason());
                }
            }
        }
        
        // Step 5: Compute effective scopes
        Set<String> effectiveScopes = computeEffectiveScopes(identity, chain);
        
        // Step 6: Build security context
        return new AgentSecurityContext(
            identity, chain, attestation, effectiveScopes,
            Instant.now(), (String) claims.get("jti")
        );
    }
}
```

### 7.2 Delegation Chain Management

```java
// === DelegationChainBuilder.java ===
public class DelegationChainBuilder {

    private final TokenProvider tokenProvider;
    private final KeyProvider keyProvider;
    
    /**
     * Create a new delegation from a user to an agent.
     * This is the root of a delegation chain.
     */
    public DelegationChain createUserToAgentDelegation(
        String userSubject,
        AgentIdentity agent,
        Set<String> grantedScopes,
        DelegationConstraints constraints,
        Duration validity
    ) {
        DelegationStep step = new DelegationStep(
            userSubject,
            agent.subject(),
            grantedScopes,
            constraints,
            Instant.now(),
            signDelegationStep(userSubject, agent.subject(), grantedScopes)
        );
        
        return new DelegationChain(
            List.of(step),
            "User delegation to " + agent.agentType().toClaimValue(),
            Instant.now(),
            Instant.now().plus(validity),
            3  // Default max depth
        );
    }
    
    /**
     * Extend an existing delegation chain — agent delegates to sub-agent.
     * Scopes MUST be a subset of the delegating agent's scopes (scope narrowing).
     */
    public DelegationChain extendChain(
        DelegationChain existingChain,
        AgentIdentity delegatingAgent,
        AgentIdentity targetAgent,
        Set<String> requestedScopes,
        DelegationConstraints constraints
    ) {
        // Validate scope narrowing — requested must be subset of current
        Set<String> currentScopes = existingChain.currentAgent().grantedScopes();
        if (!currentScopes.containsAll(requestedScopes)) {
            Set<String> denied = new HashSet<>(requestedScopes);
            denied.removeAll(currentScopes);
            throw new DelegationChainException(
                "Scope escalation denied. Requested scopes not in parent: " + denied
            );
        }
        
        // Validate depth limit
        if (existingChain.depth() + 1 > existingChain.maxDepth()) {
            throw new DelegationChainException(
                "Delegation chain depth limit exceeded: " + existingChain.maxDepth()
            );
        }
        
        DelegationStep newStep = new DelegationStep(
            delegatingAgent.subject(),
            targetAgent.subject(),
            requestedScopes,
            constraints,
            Instant.now(),
            signDelegationStep(delegatingAgent.subject(), targetAgent.subject(), requestedScopes)
        );
        
        List<DelegationStep> newSteps = new ArrayList<>(existingChain.steps());
        newSteps.add(newStep);
        
        return new DelegationChain(
            Collections.unmodifiableList(newSteps),
            existingChain.delegationPurpose(),
            existingChain.chainCreatedAt(),
            existingChain.chainExpiresAt(),
            existingChain.maxDepth()
        );
    }
}

// === DelegationChainValidator.java ===
public class DelegationChainValidator {

    /**
     * Validate an entire delegation chain:
     * 1. Each step's signature is valid
     * 2. Scopes narrow (never escalate) at each step
     * 3. Chain depth is within limit
     * 4. No step has expired
     * 5. Constraints are consistent
     */
    public DelegationChain validate(DelegationChain chain, DelegationPolicy policy) {
        // Validate depth
        if (chain.depth() > policy.maxDepth()) {
            throw new DelegationChainException("Chain depth " + chain.depth() 
                + " exceeds policy maximum " + policy.maxDepth());
        }
        
        // Validate each step
        Set<String> parentScopes = null;
        for (int i = 0; i < chain.steps().size(); i++) {
            DelegationStep step = chain.steps().get(i);
            
            // Verify signature
            verifyStepSignature(step);
            
            // Verify scope narrowing (skip first step — root delegation)
            if (parentScopes != null) {
                if (!parentScopes.containsAll(step.grantedScopes())) {
                    throw new DelegationChainException(
                        "Scope escalation detected at step " + i);
                }
            }
            parentScopes = step.grantedScopes();
            
            // Verify timing constraints
            if (step.constraints() != null && step.constraints().timeBound() != null) {
                validateTimeBound(step);
            }
        }
        
        // Verify chain expiry
        if (chain.chainExpiresAt().isBefore(Instant.now())) {
            throw new DelegationChainException("Delegation chain has expired");
        }
        
        return chain;
    }
}
```

### 7.3 Main Facade: AgentSecurityService

```java
// === AgentSecurityService.java ===
// The main entry point for users of the SDK
package com.agentshield.identity;

public class AgentSecurityService {

    private final AgentTokenBuilder tokenBuilder;
    private final AgentTokenValidator tokenValidator;
    private final DelegationChainBuilder delegationBuilder;
    private final EphemeralTokenService ephemeralTokenService;
    private final AgentRegistrationClient registrationClient;
    private final AuditSink auditSink;
    
    // ==========================================
    // Agent Identity Operations
    // ==========================================
    
    /** Register a new agent with an authorization server */
    public AgentRegistrationResponse registerAgent(AgentRegistrationRequest request) { ... }
    
    /** Create an identity token for an agent */
    public String issueAgentToken(AgentIdentity identity, TokenConfig config) { ... }
    
    /** Validate an incoming agent token and return security context */
    public AgentSecurityContext authenticateAgent(String bearerToken) { ... }
    
    // ==========================================
    // Delegation Operations
    // ==========================================
    
    /** Create a user-to-agent delegation */
    public DelegationChain delegateToAgent(
        String userSubject, AgentIdentity agent, 
        Set<String> scopes, DelegationConstraints constraints) { ... }
    
    /** Extend delegation: agent delegates to sub-agent */
    public DelegationChain delegateToSubAgent(
        DelegationChain currentChain, AgentIdentity subAgent,
        Set<String> scopes) { ... }
    
    // ==========================================
    // Ephemeral Token Operations
    // ==========================================
    
    /** Issue a short-lived token for a specific tool call / API invocation */
    public String issueEphemeralToken(
        AgentSecurityContext context, String targetResource,
        Set<String> scopes, Duration ttl) { ... }
    
    // ==========================================
    // Attestation Operations
    // ==========================================
    
    /** Build attestation evidence for this agent */
    public Attestation buildAttestation(AgentIdentity identity, 
        AttestationConfig config) { ... }
    
    /** Verify another agent's attestation */
    public AttestationResult verifyAttestation(Attestation attestation,
        AgentIdentity claimedIdentity) { ... }
    
    // ==========================================
    // Capability Check Operations
    // ==========================================
    
    /** Check if the current agent context has a specific capability */
    public boolean hasCapability(AgentSecurityContext context, String capability) { ... }
    
    /** Require a capability — throws InsufficientCapabilityException if missing */
    public void requireCapability(AgentSecurityContext context, String capability) { ... }
}
```

---

## 8. Low-Level Design: Spring Boot Starter

### 8.1 Auto-Configuration

```java
// === AgentShieldProperties.java ===
@ConfigurationProperties(prefix = "agentshield")
public class AgentShieldProperties {
    
    private boolean enabled = true;
    
    private Identity identity = new Identity();
    private Delegation delegation = new Delegation();
    private Attestation attestation = new Attestation();
    private Audit audit = new Audit();
    
    public static class Identity {
        private String issuer;                    // Token issuer URL
        private List<String> trustedIssuers;      // Issuers we accept tokens from
        private String audience;                  // Expected audience
        private String jwksUri;                   // JWKS endpoint for key discovery
        private Duration tokenTtl = Duration.ofHours(1);
        private Duration ephemeralTokenTtl = Duration.ofMinutes(5);
        private String signingAlgorithm = "ES256"; // Default to EC for performance
    }
    
    public static class Delegation {
        private int maxChainDepth = 3;
        private boolean requireScopeNarrowing = true;
        private Duration maxChainLifetime = Duration.ofHours(8);
    }
    
    public static class Attestation {
        private boolean required = false;
        private TrustLevel minimumTrustLevel = TrustLevel.SELF_DECLARED;
        private String attestationEndpoint;
    }
    
    public static class Audit {
        private boolean enabled = true;
        private String sink = "slf4j";  // slf4j, kafka, custom
    }
}
```

### 8.2 Application YAML Example

```yaml
# application.yml — minimal configuration
agentshield:
  enabled: true
  identity:
    issuer: "https://auth.mycompany.com"
    trusted-issuers:
      - "https://auth.mycompany.com"
      - "https://partner-auth.example.com"
    audience: "my-api"
    jwks-uri: "https://auth.mycompany.com/.well-known/jwks.json"
    token-ttl: 1h
    signing-algorithm: ES256
  delegation:
    max-chain-depth: 3
    require-scope-narrowing: true
  attestation:
    required: false
    minimum-trust-level: SELF_DECLARED
  audit:
    enabled: true
    sink: slf4j
```

### 8.3 Annotations

```java
// Usage in a Spring controller or service:

@RestController
@RequestMapping("/api/emails")
public class EmailController {

    @GetMapping
    @RequireCapability("email:read")          // Agent must have email:read capability
    @RequireAttestation(level = VERIFIED)      // Agent must be verified
    public List<Email> listEmails(@AgentContext AgentSecurityContext ctx) {
        // ctx contains the authenticated agent's identity, delegation chain, etc.
        return emailService.listForDelegator(ctx.delegationChain().originalDelegator().delegatorSubject());
    }
    
    @PostMapping
    @RequireCapability("email:send")
    @RequireDelegation(maxDepth = 1)          // Only direct user→agent delegation, no sub-agents
    public Email sendEmail(@RequestBody EmailRequest request, 
                           @AgentContext AgentSecurityContext ctx) {
        // ...
    }
}
```

---

## 9. API Design & Public Interfaces

### 9.1 Programmatic API (non-Spring)

```java
// === Standalone usage (no Spring required) ===

// Step 1: Configure the SDK
AgentShieldConfig config = AgentShieldConfig.builder()
    .issuer("https://auth.mycompany.com")
    .trustedIssuers(List.of("https://auth.mycompany.com"))
    .audience("my-api")
    .signingKey(ECKeyGenerator.generate())  // Or load from file/HSM
    .build();

// Step 2: Create the service
AgentSecurityService agentSecurity = AgentSecurityService.create(config);

// Step 3: Register an agent
AgentRegistrationResponse registration = agentSecurity.registerAgent(
    AgentRegistrationRequest.builder()
        .agentType(AgentType.ASSISTANT)
        .agentModel("gpt-4")
        .agentProvider("openai.com")
        .capabilities(Set.of(
            new Capability("email:read", "Read emails", Set.of()),
            new Capability("calendar:manage", "Manage calendar", Set.of())
        ))
        .build()
);

// Step 4: Create a user-to-agent delegation
DelegationChain delegation = agentSecurity.delegateToAgent(
    "user_12345",                       // user subject
    registration.agentIdentity(),       // the registered agent
    Set.of("email:read", "calendar:manage"),  // scopes
    DelegationConstraints.builder()
        .timeBound("business_hours")
        .dataClassification(Set.of("public", "internal"))
        .build()
);

// Step 5: Issue an agent token with the delegation
String agentToken = agentSecurity.issueAgentToken(
    registration.agentIdentity(),
    TokenConfig.builder()
        .delegationChain(delegation)
        .ttl(Duration.ofHours(1))
        .build()
);

// Step 6: On the resource server side — validate the token
AgentSecurityContext ctx = agentSecurity.authenticateAgent(agentToken);
System.out.println("Agent type: " + ctx.identity().agentType());
System.out.println("Delegated by: " + ctx.delegationChain().originalDelegator().delegatorSubject());
System.out.println("Has email:read? " + ctx.hasCapability("email:read"));

// Step 7: Issue an ephemeral token for a specific API call
String ephemeralToken = agentSecurity.issueEphemeralToken(
    ctx,
    "https://api.gmail.com/v1/messages",
    Set.of("email:read"),
    Duration.ofSeconds(30)
);
```

---

## 10. Data Flow & Sequence Diagrams

### 10.1 Agent Registration & Token Issuance

```
User                Agent App              AgentShield SDK         Authorization Server
 │                     │                        │                        │
 │  "Deploy agent"     │                        │                        │
 │────────────────────>│                        │                        │
 │                     │                        │                        │
 │                     │  registerAgent(req)     │                        │
 │                     │───────────────────────>│                        │
 │                     │                        │                        │
 │                     │                        │  POST /register        │
 │                     │                        │  (Dynamic Client Reg)  │
 │                     │                        │───────────────────────>│
 │                     │                        │                        │
 │                     │                        │  client_id + metadata  │
 │                     │                        │<───────────────────────│
 │                     │                        │                        │
 │                     │  AgentRegistrationResp  │                        │
 │                     │<───────────────────────│                        │
 │                     │                        │                        │
 │  "Grant agent       │                        │                        │
 │   email access"     │                        │                        │
 │────────────────────>│                        │                        │
 │                     │                        │                        │
 │                     │  delegateToAgent(       │                        │
 │                     │    user, agent, scopes) │                        │
 │                     │───────────────────────>│                        │
 │                     │                        │  (builds & signs       │
 │                     │                        │   delegation chain)    │
 │                     │  DelegationChain        │                        │
 │                     │<───────────────────────│                        │
 │                     │                        │                        │
 │                     │  issueAgentToken(       │                        │
 │                     │    identity, config)    │                        │
 │                     │───────────────────────>│                        │
 │                     │                        │  (builds OIDC-A JWT    │
 │                     │                        │   with agent claims,   │
 │                     │                        │   delegation, attest.) │
 │                     │  signed JWT             │                        │
 │                     │<───────────────────────│                        │
```

### 10.2 Agent Authentication at Resource Server

```
Agent App           Resource Server          AgentShield SDK       Auth Server (JWKS)
 │                     │                        │                        │
 │  GET /api/emails    │                        │                        │
 │  Authorization:     │                        │                        │
 │  Bearer <jwt>       │                        │                        │
 │────────────────────>│                        │                        │
 │                     │                        │                        │
 │                     │  authenticateAgent(jwt) │                        │
 │                     │───────────────────────>│                        │
 │                     │                        │                        │
 │                     │                        │  GET /.well-known/jwks │
 │                     │                        │───────────────────────>│
 │                     │                        │  JWK Set               │
 │                     │                        │<───────────────────────│
 │                     │                        │                        │
 │                     │                        │  1. Verify JWT sig     │
 │                     │                        │  2. Check exp/iss/aud  │
 │                     │                        │  3. Extract agent ID   │
 │                     │                        │  4. Validate delegation│
 │                     │                        │  5. Verify attestation │
 │                     │                        │  6. Compute eff scopes │
 │                     │                        │                        │
 │                     │  AgentSecurityContext   │                        │
 │                     │<───────────────────────│                        │
 │                     │                        │                        │
 │                     │  @RequireCapability     │                        │
 │                     │  check: email:read ✓    │                        │
 │                     │                        │                        │
 │  200 OK + emails    │                        │                        │
 │<────────────────────│                        │                        │
```

### 10.3 Agent-to-Agent Delegation (Multi-Hop)

```
User          Orchestrator Agent        Sub-Agent (Email)       AgentShield
 │                  │                        │                     │
 │  "Summarize my   │                        │                     │
 │   emails and     │                        │                     │
 │   schedule mtgs" │                        │                     │
 │─────────────────>│                        │                     │
 │                  │                        │                     │
 │                  │  delegateToSubAgent(    │                     │
 │                  │    chain, emailAgent,   │                     │
 │                  │    scopes=["email:read"])│                     │
 │                  │───────────────────────────────────────────────>│
 │                  │                        │                     │
 │                  │                        │  Validates:          │
 │                  │                        │  - scope narrowing   │
 │                  │                        │  - depth limit       │
 │                  │                        │  - time constraints  │
 │                  │                        │                     │
 │                  │  Extended DelegationChain                     │
 │                  │<──────────────────────────────────────────────│
 │                  │                        │                     │
 │                  │  issueEphemeralToken(   │                     │
 │                  │    ctx, emailAPI,       │                     │
 │                  │    ["email:read"], 30s) │                     │
 │                  │───────────────────────────────────────────────>│
 │                  │                        │                     │
 │                  │  ephemeral JWT (30s TTL)│                     │
 │                  │<──────────────────────────────────────────────│
 │                  │                        │                     │
 │                  │  "Read user's emails    │                     │
 │                  │   with this token"      │                     │
 │                  │───────────────────────>│                     │
 │                  │                        │                     │
 │                  │                        │  authenticateAgent() │
 │                  │                        │────────────────────>│
 │                  │                        │  SecurityContext ✓   │
 │                  │                        │<────────────────────│
```

---

## 11. Technology Stack & Dependencies

### Core Dependencies

| Dependency | Version | Purpose | Module |
|------------|---------|---------|--------|
| `com.nimbusds:nimbus-jose-jwt` | 10.x | JWT creation, signing, validation, JWK management | core, identity |
| `com.nimbusds:oauth2-oidc-sdk` | Latest | OAuth 2.0/OIDC protocol messages and handling | identity |
| `org.slf4j:slf4j-api` | 2.x | Logging abstraction | all |
| `com.google.code.gson:gson` | 2.x | JSON serialization (lightweight, no reflection) | core |

### Optional/Provided Dependencies

| Dependency | Version | Purpose | Module |
|------------|---------|---------|--------|
| `org.springframework.boot:spring-boot-starter` | 3.3+ | Auto-configuration | spring-boot-starter |
| `org.springframework.security:spring-security-core` | 6.x | Security filter integration | spring-boot-starter |
| `io.micrometer:micrometer-core` | 1.x | Metrics (token issuance rate, validation failures) | spring-boot-starter |
| `com.squareup.okhttp3:okhttp` | 4.x | HTTP client for attestation/registration endpoints | identity |

### Test Dependencies

| Dependency | Version | Purpose |
|------------|---------|---------|
| `org.junit.jupiter:junit-jupiter` | 5.x | Unit testing |
| `org.assertj:assertj-core` | 3.x | Fluent assertions |
| `org.mockito:mockito-core` | 5.x | Mocking |
| `org.testcontainers:testcontainers` | 1.x | Integration testing with Keycloak |
| `com.github.dasniko:testcontainers-keycloak` | 3.x | Keycloak testcontainer |
| `io.rest-assured:rest-assured` | 5.x | API testing |

### Build Requirements

- **Java:** 21+ (required for records, virtual threads, pattern matching)
- **Maven:** 3.9+
- **GraalVM:** Optional, for native image compilation

---

## 12. Month-by-Month Build Plan

### Month 1 (Weeks 1–4): Foundation & Core Token Operations

**Goal:** Ship v0.1.0 to Maven Central with basic agent token creation and validation.

**Week 1: Project scaffolding**
- Initialize Maven multi-module project with parent POM
- Set up CI/CD (GitHub Actions: build, test, CodeQL)
- Configure code coverage (JaCoCo, target 80%+)
- Set up Checkstyle, SpotBugs, ErrorProne
- Create all module POMs with placeholder code
- Write README.md with project vision and getting-started

**Week 2: Core domain model**
- Implement all records in `agent-shield-core/model/`
- Implement all SPIs in `agent-shield-core/spi/`
- Implement exception hierarchy
- Implement utility classes (Clock, IdGenerator, Validators)
- Write comprehensive unit tests for all domain objects
- Write Javadoc for all public APIs

**Week 3: Token builder and parser**
- Implement `NimbusTokenProvider` (backed by nimbus-jose-jwt)
- Implement `AgentTokenBuilder` — create OIDC-A compliant JWTs
- Implement `AgentTokenParser` — parse agent tokens to claims
- Implement `AgentClaimsSet` — typed access to OIDC-A claims
- Implement `InMemoryKeyStore` — in-memory JWK management
- Write tests for every claim combination

**Week 4: Token validation pipeline**
- Implement `AgentTokenValidator` — full validation pipeline
- Implement `AgentSecurityContext` population from validated token
- Implement `JwkSetProvider` — fetch remote JWKS with caching
- Write integration tests with self-signed tokens
- **Publish v0.1.0-SNAPSHOT to Maven Central**
- Write blog post: "Why Java Needs an AI Agent Identity Standard"

### Month 2 (Weeks 5–8): Delegation & Attestation

**Goal:** Ship v0.2.0 with delegation chains and attestation.

**Week 5: Delegation chain builder**
- Implement `DelegationChainBuilder`
- Implement user→agent delegation
- Implement agent→sub-agent delegation with scope narrowing
- Implement delegation signing (each step gets its own JWT proof)
- Write comprehensive tests for scope narrowing enforcement

**Week 6: Delegation chain validator**
- Implement `DelegationChainValidator`
- Implement chain signature verification
- Implement depth limit enforcement
- Implement time constraint validation
- Implement `ScopeAggregator` for multi-step workflows
- Write edge case tests (expired chains, scope escalation attempts, circular delegation)

**Week 7: Attestation framework**
- Implement `AttestationBuilder` — create EAT (Entity Attestation Token)
- Implement `AttestationVerifierImpl` — verify attestation JWTs
- Implement `RemoteAttestationClient` — call remote attestation endpoints
- Implement `TrustLevel` evaluation logic
- Write tests with mock attestation servers

**Week 8: Facade and integration**
- Implement `AgentSecurityService` facade (all public API methods)
- Write end-to-end tests covering full flows
- Implement `AgentRegistrationClient` (dynamic client registration)
- **Publish v0.2.0 to Maven Central**
- Write blog post: "Implementing OIDC-A 1.0: Delegation Chains for AI Agents"

### Month 3 (Weeks 9–12): Spring Boot Starter & Developer Experience

**Goal:** Ship v0.3.0 with Spring Boot auto-configuration and sample apps.

**Week 9: Spring Boot auto-configuration**
- Implement `AgentShieldAutoConfiguration`
- Implement `AgentShieldProperties` with validation
- Implement bean definitions for all services
- Implement condition annotations (ConditionalOnProperty, etc.)
- Write auto-configuration tests

**Week 10: Spring Security integration**
- Implement `AgentAuthenticationFilter` (servlet filter)
- Implement `AgentAuthenticationToken` (Spring Security token)
- Implement `AgentSecurityConfigurer` (WebSecurityConfigurerAdapter equivalent)
- Implement `@RequireCapability` annotation + aspect
- Implement `@RequireAttestation` annotation + aspect
- Implement `@AgentContext` parameter resolver

**Week 11: Actuator & metrics**
- Implement `AgentShieldHealthIndicator`
- Implement Micrometer metrics (token_issued, token_validated, delegation_created, etc.)
- Implement `AgentSecurityContextHolder` (ThreadLocal + virtual thread support)
- Write integration tests with full Spring Boot app

**Week 12: Samples and documentation**
- Build `sample-spring-ai` — Spring AI chatbot with AgentShield auth
- Build `sample-langchain4j` — LangChain4j agent with delegation
- Write comprehensive getting-started.md
- Write delegation-chains.md deep dive
- Write migration-from-api-keys.md guide
- **Publish v0.3.0 to Maven Central**
- Submit CFP to Devoxx/SpringOne: "Spring Security for AI Agents"

### Month 4 (Weeks 13–16): Hardening, Keycloak Integration & Community

**Goal:** Ship v1.0.0-RC1 with production-ready stability.

**Week 13–14: Integration with real Authorization Servers**
- Test with Keycloak (custom OIDC-A claim mappers)
- Test with Auth0 (custom rules for agent claims)
- Test with Microsoft Entra ID (app registrations for agents)
- Implement Keycloak extension: agent-specific realm configuration
- Write integration tests using Testcontainers + Keycloak

**Week 15–16: Production hardening**
- Implement key rotation scheduler
- Implement token revocation (JTI blacklist with TTL)
- Implement rate limiting on token issuance
- Implement comprehensive error messages and debug logging
- Security audit: review all crypto operations
- Performance testing: target <5ms for token validation
- **Publish v1.0.0-RC1 to Maven Central**
- Launch ProductHunt / Hacker News

### Months 5–6: Phase 2 & 3 (MCP Security + Guardrails)

See Section 14 for details on these modules. By this point, with identity solid and adopted, you extend into:
- **Month 5:** `agent-shield-mcp` — MCP tool-call authorization, request validation
- **Month 6:** `agent-shield-guard` — Prompt injection detection, PII scanning

---

## 13. Testing Strategy

### Test Pyramid

```
                    ┌──────────┐
                    │  E2E     │  ~10 tests
                    │  Tests   │  Full Spring Boot app + Keycloak container
                    ├──────────┤
                    │          │
                  ┌─┤  Integ.  ├─┐  ~50 tests
                  │ │  Tests   │ │  Multiple components wired together
                  │ ├──────────┤ │
                  │ │          │ │
                ┌─┤─┤   Unit   ├─┤─┐  ~200+ tests
                │ │ │  Tests   │ │ │  Individual classes in isolation
                │ │ └──────────┘ │ │
                └─┘──────────────┘─┘
```

### Key Test Scenarios

**Token Operations:**
- Create token with all OIDC-A claims → verify each claim present
- Create token with minimal claims → verify optional claims absent
- Validate token with valid signature → success
- Validate token with tampered signature → TokenValidationException
- Validate expired token → TokenValidationException
- Validate token with wrong audience → TokenValidationException
- Validate token with untrusted issuer → TokenValidationException

**Delegation:**
- User delegates to agent with valid scopes → success
- Agent delegates to sub-agent with narrower scopes → success
- Agent attempts scope escalation → DelegationChainException
- Delegation chain exceeds max depth → DelegationChainException
- Expired delegation chain → DelegationChainException
- Circular delegation detection → DelegationChainException

**Attestation:**
- Valid attestation with VERIFIED trust level → success
- Expired attestation → AttestationException
- Attestation from untrusted provider → AttestationException
- Policy requires attestation but none provided → AttestationException

**Spring Integration:**
- Request with valid agent token → 200 + SecurityContext populated
- Request without token → 401
- Request with expired token → 401
- Request with token missing required capability → 403
- Request with insufficient delegation depth → 403

---

## 14. Future Modules: MCP Security & Guardrails

### Phase 2: agent-shield-mcp (Month 5)

This module adds security to the Model Context Protocol. It depends on `agent-shield-core` and `agent-shield-identity`.

**Key Components:**
- `McpSecurityFilter` — intercepts MCP tool-call requests, validates agent tokens
- `ToolCallAuthorizer` — policy engine: "Can this agent call this tool with these parameters?"
- `McpRequestValidator` — input validation pipeline (sanitize tool inputs, check for injection)
- `McpServerAttestationVerifier` — verify the MCP server is who it claims to be
- `McpAuditLogger` — structured audit logs for every tool call (who, what, when, result)

**Integration Point with Identity:**
```java
// The MCP module uses AgentSecurityContext from identity module
McpSecurityFilter filter = McpSecurityFilter.builder()
    .agentSecurityService(agentSecurityService)  // From identity module
    .toolCallPolicy(policy)                       // MCP-specific policy
    .build();

// When an MCP tool call comes in:
// 1. Extract agent token from MCP request headers
// 2. Call agentSecurityService.authenticateAgent(token) → SecurityContext
// 3. Check if SecurityContext.capabilities includes the requested tool
// 4. Validate tool input parameters against policy
// 5. Log audit event
// 6. Forward or reject
```

### Phase 3: agent-shield-guard (Month 6)

This module adds content safety guardrails. It depends on `agent-shield-core` only (not identity — can be used standalone).

**Key Components:**
- `PromptInjectionDetector` — detect prompt injection via ONNX Runtime models + regex patterns
- `PiiScanner` — detect and redact PII (emails, SSNs, credit cards, phone numbers) using NER + regex
- `ToxicityFilter` — score content toxicity using lightweight ONNX classifier
- `OutputValidator` — validate LLM outputs against policy (format, content, safety)
- `GuardPipeline` — configurable pipeline that chains guards together

**Integration with Identity (when used together):**
```java
// Guards can be applied per-agent based on their identity
GuardPipeline pipeline = GuardPipeline.builder()
    .addGuard(new PromptInjectionDetector())
    .addGuard(new PiiScanner(PiiScannerConfig.strict()))
    .addGuard(new ToxicityFilter(threshold(0.7)))
    .policyProvider(ctx -> {
        // Apply different guard policies based on agent trust level
        if (ctx.attestation().trustLevel() == TrustLevel.HARDWARE_ATTESTED) {
            return GuardPolicy.relaxed();  // Trusted agent, fewer restrictions
        }
        return GuardPolicy.strict();       // Unverified agent, full scanning
    })
    .build();
```

---

## 15. Extension Points & Interface Contracts for Future Modules

### Critical Design Principle: Design for Extension Now, Build Later

The `agent-shield-core` module MUST define interfaces that future modules will implement. This ensures clean module boundaries.

```java
// === In agent-shield-core, defined NOW ===

/**
 * SPI for tool-call authorization — implemented by agent-shield-mcp in Phase 2.
 * This interface is in CORE so that the identity module can reference it
 * without depending on the MCP module.
 */
public interface ToolCallAuthorizationProvider {
    ToolCallDecision authorize(AgentSecurityContext context, ToolCallRequest request);
}

/**
 * SPI for content scanning — implemented by agent-shield-guard in Phase 3.
 */
public interface ContentGuardProvider {
    GuardResult scan(String content, GuardConfig config);
    GuardResult scan(String content, AgentSecurityContext context);
}

/**
 * Composite security evaluator that combines identity, MCP, and guard checks.
 * This is the "unified SDK" integration point.
 */
public interface AgentSecurityEvaluator {
    SecurityDecision evaluate(AgentSecurityRequest request);
}

/**
 * Default implementation that starts with identity-only checks
 * and can be enhanced as modules are added.
 */
public class DefaultAgentSecurityEvaluator implements AgentSecurityEvaluator {
    
    private final AgentSecurityService identityService;
    private final Optional<ToolCallAuthorizationProvider> mcpProvider;  // Empty in Phase 1
    private final Optional<ContentGuardProvider> guardProvider;          // Empty in Phase 1
    
    @Override
    public SecurityDecision evaluate(AgentSecurityRequest request) {
        // Phase 1: Identity check only
        AgentSecurityContext ctx = identityService.authenticateAgent(request.token());
        
        // Phase 2: MCP check (if module present)
        mcpProvider.ifPresent(mcp -> {
            if (request.isToolCall()) {
                mcp.authorize(ctx, request.toolCallRequest());
            }
        });
        
        // Phase 3: Guard check (if module present)
        guardProvider.ifPresent(guard -> {
            if (request.hasContent()) {
                guard.scan(request.content(), ctx);
            }
        });
        
        return SecurityDecision.allow(ctx);
    }
}
```

### Module Dependency Graph

```
agent-shield-core (domain model, SPIs)
    ↑                ↑              ↑
    │                │              │
agent-shield-    agent-shield-  agent-shield-
identity         mcp             guard
    ↑                ↑              ↑
    │                │              │
    └────────────────┴──────────────┘
                     │
          agent-shield-spring-boot-starter
```

Rules:
- `core` has ZERO external dependencies (only slf4j-api)
- `identity` depends on `core` + Nimbus
- `mcp` depends on `core` + `identity` + MCP Java SDK
- `guard` depends on `core` + ONNX Runtime (identity is OPTIONAL)
- `spring-boot-starter` depends on ALL modules + Spring Boot

---

## 16. Developer Experience & Integration Examples

### 16.1 Quickstart (5 minutes)

```xml
<!-- pom.xml -->
<dependency>
    <groupId>com.agentshield</groupId>
    <artifactId>agent-shield-spring-boot-starter</artifactId>
    <version>1.0.0</version>
</dependency>
```

```yaml
# application.yml
agentshield:
  identity:
    issuer: "https://auth.mycompany.com"
    audience: "my-api"
```

```java
@RestController
public class MyAgentApi {
    
    @GetMapping("/data")
    @RequireCapability("data:read")
    public ResponseEntity<?> getData(@AgentContext AgentSecurityContext ctx) {
        return ResponseEntity.ok(dataService.getFor(ctx.delegationChain().originalDelegator()));
    }
}
```

That's it. Three files. The agent must present a valid OIDC-A token with the `data:read` capability.

### 16.2 Spring AI Integration Example

```java
@Service
public class SecureAgentService {

    private final AgentSecurityService agentSecurity;
    private final ChatClient chatClient;
    
    public String processUserRequest(String userSubject, String prompt) {
        // 1. Create agent identity
        AgentIdentity agent = AgentIdentity.builder()
            .agentType(AgentType.ASSISTANT)
            .agentModel("claude-3")
            .agentProvider("anthropic.com")
            .agentInstanceId(UUID.randomUUID().toString())
            .capabilities(Set.of(new Capability("email:read", "", Set.of())))
            .build();
        
        // 2. Create delegation from user
        DelegationChain chain = agentSecurity.delegateToAgent(
            userSubject, agent, Set.of("email:read"),
            DelegationConstraints.builder().timeBound("30_minutes").build()
        );
        
        // 3. Issue token for API calls
        String token = agentSecurity.issueAgentToken(agent, 
            TokenConfig.builder().delegationChain(chain).build());
        
        // 4. Use token when agent calls APIs
        // The token is passed to external services the agent calls,
        // proving the agent is authorized to act on behalf of the user
        return chatClient.prompt(prompt)
            .toolContext("auth_token", token)
            .call()
            .content();
    }
}
```

---

## 17. Open Source Strategy & Community Building

### Naming: "AgentShield"

- Clear, memorable, describes what it does
- `com.agentshield` group ID
- `agentshield.dev` domain (check availability)
- GitHub: `agentshield/agent-shield`

### Community Building Playbook

**Month 1:**
- Publish to Maven Central Snapshots
- Write launch blog post on dev.to, Medium, Hashnode
- Post on Hacker News, Reddit r/java, r/programming
- Tweet thread on "Why 88% of AI Agent Deployments Have Security Issues"
- Create Discord/Slack community

**Month 2:**
- Contribute documentation PRs to Spring AI and LangChain4j (linking AgentShield)
- Submit GitHub issue to OIDC-A repo: "Java reference implementation"
- Write "OIDC-A 1.0 Explained for Java Developers" tutorial
- Engage with OpenID Foundation Working Group

**Month 3:**
- Submit CFPs: Devoxx, SpringOne, QCon, JavaOne
- Create YouTube demo videos
- Launch Twitter/LinkedIn "build in public" series
- Reach out to Java Champions for feedback

**Month 4–6:**
- Launch enterprise pilot program (free, 5–10 companies)
- Publish benchmarks: "Agent Token Validation in <5ms"
- Create comparison guide: "AgentShield vs Shared API Keys"
- Engage with potential acquirers' developer relations teams

### GitHub Star Targets

- Month 1: 100 stars (initial launch buzz)
- Month 2: 500 stars (blog posts, community engagement)
- Month 3: 1,000 stars (SpringOne talk, viral content)
- Month 6: 2,000+ stars (enterprise adoption, word of mouth)

---

## 18. Claude Code Implementation Guide

### How to Use This Document with Claude Code

This section is specifically for AI-assisted development. When working with Claude Code:

**Starting a new session:**
```
Read the file AGENT_IDENTITY_SDK_SPEC.md and understand the complete architecture.
We are building AgentShield — a Java SDK for AI agent identity and authorization.
Today's task is: [specific task from the build plan]
```

**Key rules for Claude Code:**

1. **Always check the module structure** before creating files. Every Java class belongs in a specific module and package as defined in Section 5.

2. **Domain model classes are records** (Java 21+). They are immutable. Use builder pattern for construction.

3. **SPIs (Service Provider Interfaces)** in `agent-shield-core` are Java interfaces. They have ZERO dependencies on any implementation library. This is critical for module boundaries.

4. **Nimbus JOSE+JWT** is the ONLY JWT library we use. Never import `io.jsonwebtoken` (JJWT) or any other JWT library.

5. **Tests first.** Write the test before the implementation when possible. Every public method must have tests.

6. **No Spring in core or identity modules.** Spring dependencies only exist in `agent-shield-spring-boot-starter`. The core SDK must work without Spring.

7. **Follow OIDC-A claim names exactly.** The claim names in our tokens MUST match the OIDC-A 1.0 specification: `agent_type`, `agent_model`, `agent_version`, `agent_provider`, `agent_instance_id`, `agent_context_id`, `delegator_sub`, `delegation_chain`, `delegation_purpose`, `agent_attestation`, `agent_capabilities`.

8. **Design for extension.** When implementing anything in core or identity, ask: "Will the MCP module or guard module need to interact with this?" If yes, define an interface in core.

9. **Apache 2.0 license header** on every file.

10. **Javadoc on every public class and method.** Include `@since 1.0.0`.

### Task Decomposition for Claude Code Sessions

When working with Claude Code, break work into focused sessions:

**Session 1:** "Set up the Maven multi-module project structure as defined in Section 5. Create all POMs, configure parent BOM with dependency management for all dependencies listed in Section 11. Include CI config."

**Session 2:** "Implement all domain model records in agent-shield-core as defined in Section 6.1. Include builders, validation, and comprehensive unit tests."

**Session 3:** "Implement all SPIs in agent-shield-core as defined in Section 6.2. These are interfaces only — no implementations yet."

**Session 4:** "Implement NimbusTokenProvider in agent-shield-identity. This is the Nimbus JOSE+JWT backed implementation of the TokenProvider SPI."

**Session 5:** "Implement AgentTokenBuilder as defined in Section 7.1. It must produce JWTs that exactly match the OIDC-A 1.0 token structure."

**...and so on through the build plan.**

### Critical Implementation Notes

**JWT Token Structure (must match exactly):**
```json
{
  "iss": "https://auth.enterprise.com",
  "sub": "agent_assistant_prod_001",
  "aud": "enterprise_resources",
  "exp": 1714435200,
  "iat": 1714348800,
  "jti": "unique-token-id",
  
  "agent_type": "assistant",
  "agent_model": "gpt-4",
  "agent_version": "2025-03-15",
  "agent_provider": "openai.com",
  "agent_instance_id": "prod_001",
  "agent_context_id": "conversation_123",
  
  "delegator_sub": "employee_12345",
  "delegation_chain": [
    {
      "delegator": "employee_12345",
      "delegate": "agent_assistant_prod_001",
      "scopes": ["email:read", "calendar:manage"],
      "constraints": {
        "time_bound": "business_hours",
        "data_classification": ["public", "internal"]
      },
      "delegated_at": 1714348800,
      "evidence": "eyJhbGciOiJFUzI1NiJ9..."
    }
  ],
  "delegation_purpose": "Handle routine office tasks",
  
  "agent_capabilities": ["email:read", "email:draft", "calendar:manage"],
  
  "agent_attestation": {
    "format": "eat+jwt",
    "token": "eyJhbGciOiJFUzI1NiJ9...",
    "trust_level": "verified",
    "last_verified": 1714348000
  }
}
```

**Signing Algorithm Preference Order:**
1. ES256 (ECDSA with P-256 curve) — default, best performance
2. ES384 (ECDSA with P-384 curve) — higher security
3. RS256 (RSA with SHA-256) — compatibility with older systems
4. EdDSA (Ed25519) — modern, fast, but less widely supported

**Error Handling Pattern:**
```java
// All AgentShield exceptions extend AgentShieldException
public class AgentShieldException extends RuntimeException {
    private final String errorCode;  // e.g. "AGENTSHIELD-001"
    private final Map<String, Object> details;
}

// Specific exceptions for specific failures
public class TokenValidationException extends AgentShieldException { ... }
public class DelegationChainException extends AgentShieldException { ... }
public class AttestationException extends AgentShieldException { ... }
public class InsufficientCapabilityException extends AgentShieldException { ... }
```

---

## Appendix A: OIDC-A 1.0 Claim Reference

| Claim | Type | Required | Description |
|-------|------|----------|-------------|
| `agent_type` | String | REQUIRED | Classification: assistant, autonomous, tool, orchestrator |
| `agent_model` | String | REQUIRED | LLM model identifier (e.g., "gpt-4", "claude-3") |
| `agent_version` | String | RECOMMENDED | Model version string |
| `agent_provider` | String | REQUIRED | Organization hosting the agent (e.g., "openai.com") |
| `agent_instance_id` | String | REQUIRED | Unique running instance identifier |
| `agent_context_id` | String | OPTIONAL | Conversation or task context ID |
| `delegator_sub` | String | CONDITIONAL | Original delegator's subject (required if delegated) |
| `delegation_chain` | Array | CONDITIONAL | Ordered delegation steps |
| `delegation_purpose` | String | RECOMMENDED | Human-readable delegation purpose |
| `agent_attestation` | Object | OPTIONAL | Attestation evidence object |
| `agent_capabilities` | Array | RECOMMENDED | List of capability identifiers |

## Appendix B: IETF Draft Reference

| Draft | Status | Key Contribution |
|-------|--------|------------------|
| `draft-yao-agent-auth-considerations-01` | Informational, Oct 2025 | Agent-to-agent auth workflows, MCP integration |
| `draft-oauth-ai-agents-on-behalf-of-user-02` | Active | On-Behalf-Of authorization with actor tokens |
| `draft-rosenberg-oauth-aauth-01` (AAuth) | Active, Oct 2025 | Agentic Authorization for voice/text agents, PII-based auth |
| `draft-jia-oauth-scope-aggregation-00` | Active, Feb 2026 | Multi-step workflow scope pre-computation |
| `draft-song-oauth-ai-agent-authorization-00` | Active | Target-based authorization for physical/virtual agents |

## Appendix C: Competitive Landscape

| Product | Language | Focus | Open Source | Java Support | Our Advantage |
|---------|----------|-------|-------------|--------------|---------------|
| Auth0 Actions | Multi | General identity | No | SDK only | We're agent-specific, OIDC-A native |
| WorkOS | Multi | Enterprise SSO | No | SDK only | We're embeddable SDK, not SaaS |
| Astrix Security | N/A | NHI platform | No | No | We're open source, developer-first |
| SGNL | N/A | Identity security | No | No | We're embeddable, not a platform |
| Stytch | Multi | Auth API | No | SDK only | We implement OIDC-A standards |
| **AgentShield** | **Java** | **Agent identity** | **Yes** | **Native** | **First OIDC-A Java impl** |

---

*This document is the single source of truth for the AgentShield project. Update it as the implementation evolves.*
