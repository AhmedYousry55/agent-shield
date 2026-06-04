# AgentShield — AI Agent Identity & Delegated Authority SDK for Java

## What This Is

AgentShield is the **first open-source Java implementation of OIDC-A 1.0** (OpenID Connect for Agents). It provides authentication, authorization, delegation chains, and attestation for AI agents. Think "Spring Security for AI Agents."

**Full spec:** Read `JAVA_AGENT_IDENTITY_SDK_SPEC.md` for complete architecture, low-level design, API contracts, sequence diagrams, and week-by-week build plan.

---

## Module Structure

```
agent-shield/
├── agent-shield-core/                  # Domain model + SPIs (ZERO external deps)
├── agent-shield-identity/              # OIDC-A tokens, delegation, attestation (Nimbus JOSE+JWT)
├── agent-shield-spring-boot-starter/   # Auto-config, annotations, Spring Security filter
├── agent-shield-mcp/                   # MCP security (Phase 2 — future)
├── agent-shield-guard/                 # LLM guardrails (Phase 3 — future)
└── agent-shield-samples/               # Example apps (Spring AI, LangChain4j)
```

**Dependency rules:**

- `core` → no external deps (only slf4j-api)
- `identity` → depends on `core` + Nimbus JOSE+JWT
- `mcp` → depends on `core` + `identity`
- `guard` → depends on `core` (identity is optional)
- `spring-boot-starter` → depends on all modules + Spring Boot

---

## Package Structure

- `com.agentshield.core.model` — Domain records (AgentIdentity, DelegationChain, Attestation, Capability, etc.)
- `com.agentshield.core.spi` — Service Provider Interfaces (TokenProvider, KeyProvider, AuditSink, etc.)
- `com.agentshield.core.exception` — Exception hierarchy (all extend AgentShieldException)
- `com.agentshield.identity.token` — AgentTokenBuilder, AgentTokenParser, AgentTokenValidator
- `com.agentshield.identity.delegation` — DelegationChainBuilder, DelegationChainValidator
- `com.agentshield.identity.attestation` — AttestationBuilder, AttestationVerifierImpl
- `com.agentshield.identity.authorization` — CapabilityChecker, ConstraintEvaluator
- `com.agentshield.identity.exchange` — TokenExchangeService (RFC 8693)
- `com.agentshield.identity.key` — AgentKeyManager, JwkSetProvider, KeyRotationScheduler
- `com.agentshield.identity.provider` — NimbusTokenProvider, OkHttpAuthServerClient
- `com.agentshield.spring.autoconfigure` — AgentShieldAutoConfiguration, Properties
- `com.agentshield.spring.security` — AgentAuthenticationFilter, @RequireCapability
- `com.agentshield.spring.annotation` — @RequireCapability, @RequireAttestation, @RequireDelegation

---

## Coding Rules

1. **Java 21+** — Use records for domain models, virtual threads where applicable, pattern matching.
2. **Domain models are immutable records** with builder pattern.
3. **SPIs in core are plain Java interfaces** — no framework deps, no implementation deps.
4. **Nimbus JOSE+JWT is the ONLY JWT library.** Never import JJWT or any other JWT library.
5. **No Spring in core or identity modules.** Spring exists only in `spring-boot-starter`.
6. **Tests first.** Every public method needs tests. Target 80%+ coverage.
7. **Javadoc on every public class and method.** Include `@since 1.0.0`.
8. **Apache 2.0 license header** on every Java file.

## OIDC-A Claim Names (Must Match Exactly)

```
agent_type, agent_model, agent_version, agent_provider,
agent_instance_id, agent_context_id, delegator_sub,
delegation_chain, delegation_purpose, agent_attestation,
agent_capabilities
```

## JWT Signing Algorithm Preference

1. ES256 (default) → 2. ES384 → 3. RS256 → 4. EdDSA

## Key Dependencies

| Library                  | Group ID                     | Purpose                          |
| ------------------------ | ---------------------------- | -------------------------------- |
| nimbus-jose-jwt 10.x     | com.nimbusds                 | JWT/JWS/JWE/JWK operations       |
| oauth2-oidc-sdk          | com.nimbusds                 | OAuth 2.0/OIDC protocol messages |
| slf4j-api 2.x            | org.slf4j                    | Logging                          |
| gson 2.x                 | com.google.code.gson         | JSON (lightweight)               |
| spring-boot-starter 3.3+ | org.springframework.boot     | Auto-config (starter only)       |
| spring-security-core 6.x | org.springframework.security | Security filter (starter only)   |

## Error Pattern

All exceptions extend `AgentShieldException(String message, String errorCode, Map<String, Object> details)`. Specific subclasses: `TokenValidationException`, `DelegationChainException`, `AttestationException`, `InsufficientCapabilityException`, `AgentRegistrationException`.

## Standards We Implement

- **OIDC-A 1.0** — arXiv 2509.25974, github.com/subramanya1997/oidc-a
- **OAuth 2.1** — draft-ietf-oauth-v2-1
- **draft-yao-agent-auth-considerations-01** — Agent-to-agent auth workflows
- **draft-oauth-ai-agents-on-behalf-of-user-02** — On-Behalf-Of authorization
- **draft-rosenberg-oauth-aauth-01** — Agentic Authorization extension
- **draft-jia-oauth-scope-aggregation-00** — Multi-step scope aggregation
- **RFC 8693** — Token Exchange
- **RFC 7523** — JWT Client Authentication

## Design for Future Modules

When building anything in `core` or `identity`, define extension interfaces in `core.spi` that `mcp` and `guard` modules will implement later:

- `ToolCallAuthorizationProvider` — for MCP module
- `ContentGuardProvider` — for guard module
- `AgentSecurityEvaluator` — composite evaluator combining all modules

**Always ask:** "Will the MCP or guard module need to interact with this?" If yes, create an interface in core.

---

**Before starting any new module or major feature, read the full spec:** `JAVA_AGENT_IDENTITY_SDK_SPEC.md`
