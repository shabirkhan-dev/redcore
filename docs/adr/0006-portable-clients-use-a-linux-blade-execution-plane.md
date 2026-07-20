# ADR-0006: Portable clients use a Linux Blade execution plane

- Status: Accepted
- Date: 2026-07-13

## Context

Blade must be usable from Linux, Windows, macOS, browsers, mobile devices, and
cloud environments. Rootless Podman, Linux namespaces, cgroups v2, and the
network controls required for isolated security labs are Linux execution
facilities. Pretending every client platform is itself an equivalent execution
host would weaken isolation and produce incompatible runtime behavior.

Blade must also remain useful without RedCore. RedCore is a later operator and
orchestration product, not a prerequisite for creating a standalone Blade lab.

## Decision

- The `blade` CLI is portable and may perform local, side-effect-free work such
  as contract validation and remote control on supported desktop platforms.
- The trusted `bladed` execution service will run on Linux: native Linux, WSL2,
  a managed Linux VM, or a cloud Linux node.
- Browser and mobile clients will use an authenticated Blade API. They will not
  control Podman or host networking directly.
- Runtime mutations will remain behind local authorization and policy checks,
  a durable journal, idempotent operations, TTL enforcement, evidence records,
  and startup reconciliation.
- Blade will expose the same versioned contracts to its standalone CLI and to
  RedCore. Connecting RedCore must not change Blade's safety rules or make
  RedCore required for local operation.
- The first Rust CLI remains read-only. This decision does not authorize
  container, network, package, or host mutations.

## Consequences

Users receive one control experience across devices while lab execution stays
inside a consistent Linux security boundary. Windows and macOS require a local
Linux environment for lab execution, but may still validate definitions and
control a remote Blade node directly. The next runtime slice must establish
durable state and reconciliation before adding a Podman adapter.
