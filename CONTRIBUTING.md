# Contributing to AgentShield

Thank you for your interest in contributing to AgentShield! This document provides guidelines for contributing.

## Prerequisites

- Java 21+
- Maven 3.9+
- Git

## Building

```bash
git clone https://github.com/AhmedYousry55/agent-shield.git
cd agent-shield
mvn verify
```

## Development Workflow

1. Fork the repository and create a feature branch from `main`.
2. Write tests first — every public method needs tests. Target 80%+ coverage.
3. Follow existing code conventions (see below).
4. Run `mvn verify` to ensure all tests pass and coverage thresholds are met.
5. Submit a pull request against `main`.

## Coding Standards

- **Java 21+** — Use records for domain models, pattern matching where applicable.
- **Domain models are immutable records** with builder pattern.
- **Nimbus JOSE+JWT is the only JWT library.** Never import JJWT or alternatives.
- **No Spring in core or identity modules.** Spring exists only in `spring-boot-starter`.
- **Javadoc on every public class and method.** Include `@since` tag.
- **Apache 2.0 license header** on every Java file.

## Module Dependency Rules

- `core` → no external deps (only slf4j-api, gson)
- `identity` → depends on `core` + Nimbus JOSE+JWT
- `spring-boot-starter` → depends on `core` + `identity` + Spring Boot
- `mcp` → depends on `core` + `identity`
- `guard` → depends on `core`

## Reporting Issues

Use the [GitHub issue tracker](https://github.com/AhmedYousry55/agent-shield/issues) with the provided templates.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.
