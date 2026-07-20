# ADR-0001: Contracts are versioned language-neutral boundaries

- Status: Accepted
- Date: 2026-07-13

## Context

Blade must work independently while RedCore, Rust services, TypeScript services,
and durable workflows exchange the same security-sensitive objects. If one
implementation owns the wire shape implicitly, drift can create unsafe defaults,
broken retries, or policy decisions over different data than the runtime uses.

## Decision

JSON Schema is the canonical wire-format definition for versioned contracts.
Each contract carries a constant `schemaVersion`. Schemas reject unknown fields
and unsafe omissions. Language types mirror, but do not replace, the schema.

Validation has two layers:

1. structural validation against the canonical schema;
2. semantic validation for cross-field rules and reference integrity.

Schema versions are immutable after release. Compatible additions require a new
schema version or a deliberately documented compatibility policy. Execution
components must reject unknown major versions.

The initial contract permits no internet egress. External targets will require
a separate, explicit scope-policy reference and policy decision in a later
version.

## Consequences

- Rust and TypeScript can share wire contracts without sharing implementation.
- Tests can exercise malformed and unsafe payloads before runtime code exists.
- Type definitions must be checked for drift as additional language consumers
  are introduced.
- Schema evolution requires explicit compatibility work rather than mutation in
  place.
