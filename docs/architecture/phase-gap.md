# Phase 0 and Phase 1 gap report

Date: 2026-07-13

## Repository state at review

The repository contained only Git metadata. There were no contracts, source
files, tests, build configuration, or architecture records to preserve.

## Phase 0

| Deliverable | State after this milestone |
| --- | --- |
| `Bladefile v1` and lock contract | Implemented |
| `LabSpec v1` | Implemented |
| Tool adapter contract | Missing |
| Evidence event contract | Implemented for completed runs |
| Signed operation request | Implemented for `up`, `status`, `reset`, and `destroy` |
| Scope policy contract | Missing |
| Lab state machine | Implemented |
| Blade node state machine | Implemented |
| Validation tests | Implemented for this slice |
| Architecture decision records | Six accepted records |
| Rust contract types | Implemented for `Bladefile v1` and `LabSpec v1` |
| Read-only Blade CLI | Source implemented; executable verification pending |

Phase 0 is therefore **in progress**, not complete. Tool adapter and
scope-policy contracts still need to be completed before Blade is allowed to
execute a sensitive tool action.

The next safe standalone behavior is to build and verify the read-only Rust
`blade` CLI, then add a durable local state journal and a dry-run Podman planner
before enabling any container or network side effects.

## Phase 1

The Phase 1 foundation has started. Source now exists for a portable `blade`
CLI that reports its version, diagnoses runtime prerequisites, and validates
Bladefile and LabSpec documents. The daemon, node identity, SQLite/WAL journal,
Podman runtime, isolated networking, evidence spool, TTL watchdog, reset,
destroy, and orphan reconciliation are still absent.

The Rust workspace metadata parses with Rust 1.97. This Windows environment
could not yet fetch the pinned crates or link the executable: registry access
is unavailable and the MSVC C++ Build Tools are not installed. Consequently,
the latest Rust build/tests and the newly extended cross-language fixture tests
remain pending; no executable or runtime capability is claimed yet.

## Why this slice comes first

`LabSpec v1` is the desired-lab boundary shared by the standalone Blade CLI,
daemon, policy engine, runtime adapters, and later RedCore workflows.
`Bladefile v1` and its lock are the corresponding reproducible-build boundary.
Establishing their safe defaults and reference rules first prevents execution
code from inventing incompatible or permissive representations.

No execution behavior is implied by schema or signature acceptance. The future
Blade daemon must bind keys to actors, re-evaluate local policy and node
capabilities, persist idempotency state, and only then perform side effects.
