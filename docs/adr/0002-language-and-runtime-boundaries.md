# ADR-0002: Language and runtime boundaries

- Status: Accepted
- Date: 2026-07-13

## Context

RedCore + Blade benefits from Rust's systems guarantees, the TypeScript product
ecosystem, and Python's security-tool ecosystem. Without explicit ownership,
the project could duplicate policy and lifecycle logic across runtimes.

## Decision

Rust owns Blade's trusted execution plane: CLI, daemon, identity, local policy,
runtime adapters, networking, evidence envelopes, TTL enforcement,
reconciliation, and cleanup. Safety decisions are not delegated to scripts.

Bun is the JavaScript/TypeScript runtime, package manager, test runner, and
workspace manager. TypeScript owns language-neutral contract consumers and,
after the standalone Blade milestones, the RedCore control plane and UI.

Python is allowed at isolated ecosystem boundaries: tool adapters, sandboxed
parsers, image/build automation, data conversion, and focused test utilities.
Python processes receive typed inputs, constrained capabilities, timeouts, and
process-tree cleanup. They do not become an alternate Blade daemon, policy
engine, or lifecycle authority.

Cross-language communication uses versioned contracts rather than shared
in-process implementation details.

## Consequences

- Security-critical ownership remains clear and auditable.
- The project can use Python security libraries without weakening the Blade
  trust boundary.
- Bun provides one consistent TypeScript workspace and lockfile.
- Contract compatibility tests are required as Rust and Python consumers are
  added.
