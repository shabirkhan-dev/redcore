# RedCore + Blade — Project Plan

Date: 2026-07-13
Status: living document. This is the single source of truth for what we are
building, why, what exists today, and what we do next.

---

## 1. What we are building (the vision)

RedCore + Blade is an **evidence-first cybersecurity operations platform** for
systems the operator owns or is explicitly authorized to test.

Two products, one contract language:

- **Blade** — the trusted execution plane. It builds reproducible environments,
  stands up **disposable, isolated labs** on rootless Podman, enforces policy,
  captures signed evidence, and cleans everything up. Blade is a **standalone
  product**: it works from a CLI with no RedCore required.
- **RedCore** — the operator and orchestration layer built **around** Blade.
  You connect one or more Blade nodes to RedCore and drive them like an
  operator: pick a lab, launch it, watch it, collect evidence, tear it down —
  from a browser or mobile client, against local or cloud Blade nodes.

The experience we are aiming for:

> Connect a Blade node → pick a lab preset (web pentest, mobile pentest,
> red-team, cross-communication) → it is running in about a minute → operate it
> from anywhere → every meaningful action produces signed, append-only
> evidence → destroy it and nothing leaks.

### 1.1 "Run anywhere" — what it actually means

Podman, Linux namespaces, cgroups v2, and isolated networking are **Linux**
facilities. We do **not** run Podman in a browser or on a phone. Instead
(ADR-0006):

- **Execution** always happens on a Linux Blade node: native Linux, WSL2, a
  managed Linux VM, or a cloud Linux host.
- **Clients** (Windows, macOS, Linux desktop, browser, mobile) are **control
  surfaces**. They validate definitions locally and talk to a Blade node over an
  authenticated API.

So "anywhere" = the operator can *control* Blade from anywhere; the *lab* runs
inside a consistent Linux security boundary. This keeps isolation guarantees
identical on every device.

### 1.2 Lab types we want to ship

Each lab type is a **preset**: one or more Bladefiles (environment + tool packs)
plus a LabSpec template with sane default-deny networking.

| Lab preset | Purpose |
| --- | --- |
| `web-pentest` | Operator node + vulnerable web target on an isolated net |
| `mobile-pentest` | Operator tooling + Android/emulator or app target |
| `red-team-basic` | Multi-host engagement: operator, targets, services |
| `cross-comm` | Multiple labs/nodes that can talk over controlled links |
| `merge` | Compose several presets into one larger scenario |

Presets are the mechanism that turns the generic LabSpec into "a lab in a
minute."

---

## 2. Where we are today (honest current state)

**Maturity: end of Phase 0 / start of Phase 1.** Contracts and a read-only
Rust CLI exist. No container, network, build, or evidence *execution* exists
yet.

### 2.1 Implemented

**Contracts — `packages/contracts` (`@redcore/contracts`, TypeScript + AJV)**

- `Bladefile v1` — deterministic Arch snapshot + package intent → OCI recipe.
- `Bladefile.lock v1` — signed, digest-pinned package closure, canonical
  ordering, bound to its Bladefile.
- `LabSpec v1` — nodes (≤64), isolated networks (≤32), default-deny network
  policy, engagement/authorization binding, TTL, idempotency.
- `EvidenceEvent v1` — canonical hashing (RFC 8785 JCS), Ed25519 verification,
  provenance, capture completeness, immutable validation output.
- `SignedOperationRequest v1` — bound, short-lived, idempotent lifecycle
  requests (`lab.up`, `lab.status`, `lab.reset`, `lab.destroy`) with replay
  classification and fail-closed policy claims.
- Lab lifecycle and Blade node lifecycle **state machines** with transition
  guards.
- Full structural + semantic validation with a test suite (Bun test).

**Blade CLI — `crates/blade-cli` + `crates/blade-core` (Rust)**

- Portable, **read-only** `blade` CLI:
  - `version`
  - `doctor` — time-limited host probes (Podman present, rootless, cgroups v2,
    execution-platform, WSL on Windows). Installs/configures nothing.
  - `build validate <Bladefile>` — validates without downloading or building.
  - `lab validate <LabSpec>` — validates without creating containers/networks.
- `--output text|json`; defined exit codes (`0` ok, `1` contract/prereq fail,
  `2` usage, `3` input/read error, `4` engine error).
- Rust contract types for `Bladefile v1` and `LabSpec v1` with cross-language
  fixture parity against the TypeScript contracts.

**Docs**

- Six accepted ADRs (contracts-as-boundaries, language boundaries,
  evidence model, intent-vs-authorization, lock semantics, portable-clients /
  Linux execution plane).
- Phase 0/1 gap report.
- Example `Bladefile.json` (operator recipe) and `web-pentest.lab.json`.

### 2.2 Not implemented yet

- **Execution of anything**: no lock resolution, artifact downloads, image
  builds, container provisioning, networking, or evidence capture.
- **`bladed` daemon**: no node identity, no durable SQLite/WAL journal, no
  idempotency persistence, no TTL watchdog, no reconciliation/cleanup.
- **Podman runtime adapter** and isolated network setup.
- **Missing Phase 0 contracts**: `Tool adapter` contract and `Scope policy`
  contract (both required before Blade may run a sensitive tool).
- **RedCore**: no API, no web app, no mobile client, no node enrollment.
- **Lab catalog / presets** beyond the single `web-pentest` example.
- Empty workspace slots: `apps/*` and `services/*` are declared in
  `package.json` but do not exist.
- **Build verification on this machine** is pending: MSVC C++ Build Tools and
  crate registry access are not yet available on the current Windows host, so
  the Rust executable has not been linked/tested here.

### 2.3 Done vs. what we should have done (relative to the vision)

| Vision element | Today | Verdict |
| --- | --- | --- |
| Blade controls Podman | `rootless-container` in LabSpec; `doctor` probes Podman | Direction correct, **no runtime** |
| Labs in a minute | Disposable lab model, TTL, idempotent ops, one example | Shape correct, **no builder/UX/catalog** |
| Lab presets (web/mobile/red-team/cross-comm/merge) | Generic roles + one `web-pentest` example | **Under-built** — need a preset system |
| Run anywhere | ADR-0006 defines Linux plane + portable clients; CLI is cross-platform | **Well-aligned**, clients not built |
| RedCore as operator hub | Deferred until Blade local MVP | Aligned with plan, **not started** |
| Evidence-first | `EvidenceEvent v1` designed + tested | Strong design, **capture not built** |

**What is genuinely good:** the safety model (fail-closed contracts, digest
pinning, signed intent ≠ authorization, evidence-first, standalone-Blade-first)
is correct and rare. Building the contract language before execution is the
right call and will pay off.

**What we should tighten:** we have optimized for *safe boundaries* and now need
a **thin vertical slice that actually runs one lab**, plus a **preset system**,
or "a minute" and "any lab type" stay aspirational.

---

## 3. Architecture

### 3.1 Layers

```
Clients (control surfaces)
  desktop CLI · web app · mobile app
        │  authenticated Blade API (same versioned contracts)
        ▼
RedCore (later): operator UI, engagement mgmt, multi-node orchestration
        │  SignedOperationRequest v1
        ▼
bladed (Rust daemon, Linux): identity · policy · journal · TTL · reconcile
        │
        ├── Build engine: Bladefile → lock resolve → OCI image / tool-pack
        ├── Runtime adapter: rootless Podman (containers) [+ libvirt VM later]
        ├── Network: isolated nets, default-deny policy
        └── Evidence: capture → EvidenceEvent v1 → signed, append-only store
```

Key rule (ADR-0006): connecting RedCore must **not** change Blade's safety
rules and must **not** be required for local operation.

### 3.2 Language boundaries (ADR-0002)

- **Rust** owns the trusted plane: CLI, daemon, policy, runtimes, networking,
  evidence, TTL, reconciliation, cleanup. Safety is never delegated to scripts.
- **Bun + TypeScript** owns contracts and, later, the RedCore API + web app.
- **Python** is allowed only at isolated boundaries: tool adapters, sandboxed
  parsers, image/build automation — with typed inputs, constrained
  capabilities, timeouts, and process-tree cleanup. It never becomes a second
  policy/lifecycle authority.

### 3.3 Contracts are the spine

Every layer speaks the same versioned JSON contracts. New capabilities start as
a versioned contract, then get a validator, then get an implementation. Unknown
versions fail closed (ADR-0001).

---

## 4. Roadmap

Phases are ordered so that **each step is safe on its own** and never invents a
permissive representation ahead of its contract.

### Phase 0 — Contracts & read-only CLI (almost done)

- [x] Bladefile / lock / LabSpec / EvidenceEvent / SignedOperationRequest v1
- [x] Lab + Blade node state machines
- [x] Read-only `blade` CLI (`version`, `doctor`, `build/lab validate`)
- [x] Rust contract types + cross-language fixtures
- [ ] **Tool adapter contract v1** (typed tool invocation + result envelope)
- [ ] **Scope policy contract v1** (what a lab/tool may touch; referenced today
      but undefined)
- [ ] Verify the Rust build/tests on a real host (install MSVC build tools +
      crate registry access; produce `Cargo.lock`)

**Exit criteria:** all five execution-adjacent contracts exist and validate;
`blade` builds and passes tests on Linux and Windows; `doctor` output trusted.

### Phase 1 — Blade local execution MVP (the critical slice)

Goal: **one real lab, up and down, with evidence, from the CLI.**

1. **`bladed` daemon skeleton** — local socket, node identity keypair, request
   authentication (`SignedOperationRequest`), policy re-evaluation.
2. **Durable state** — SQLite/WAL journal for idempotency, lab state, and
   reconciliation records.
3. **Dry-run Podman planner** — turn a LabSpec into a concrete plan (images,
   networks, policy rules) and print it, still no side effects.
4. **Build engine** — resolve `Bladefile.lock`, fetch pinned Arch packages,
   build an OCI image / tool-pack, produce a build attestation.
5. **Podman runtime adapter** — create/inspect/destroy rootless containers per
   node; enforce resource limits.
6. **Isolated networking** — per-lab network, default-deny, explicit allow
   rules from `networkPolicy`.
7. **Evidence spool** — capture run artifacts → `EvidenceEvent v1` → signed,
   append-only local store.
8. **Lifecycle ops** — `lab.up`, `lab.status`, `lab.reset`, `lab.destroy` end
   to end.
9. **TTL watchdog + startup reconciliation** — expire labs, clean orphans.

**Exit criteria (this unblocks RedCore):** standalone Blade can **create,
inspect, reset, destroy, and reconcile** an isolated local lab, emitting valid
evidence, with nothing left behind after destroy.

### Phase 2 — Lab presets & "a minute to a lab"

- **Preset format**: a directory bundling Bladefile(s) + a LabSpec template +
  default scope/network policy + parameters (target image, ports, TTL).
- **`blade lab init <preset>`** and **`blade lab up <preset>`** with sensible
  defaults so a lab launches in one command.
- Ship first presets: `web-pentest` (already have the LabSpec), then
  `mobile-pentest`, `red-team-basic`.
- **Preset catalog** metadata (name, description, roles, required resources) so
  clients can list and render them.

**Exit criteria:** `blade lab up web-pentest` produces a running, isolated lab
in about a minute on a prepared Linux host.

### Phase 3 — RedCore control plane (built around Blade)

- **`services/redcore-api`** (Bun + TS): node enrollment, engagement &
  authorization management, preset catalog, operation signing, evidence
  aggregation. Talks to Blade only via the versioned contracts.
- **Node enrollment & remote control**: register a Blade node (local, VM, or
  cloud) and drive it over the authenticated API.
- **`apps/redcore-web`**: operator dashboard — pick preset, launch, live
  status, evidence timeline, teardown.
- **Multi-node orchestration**: run/track labs across several Blade nodes;
  foundation for `cross-comm` and `merge`.

**Exit criteria:** an operator connects a Blade node in RedCore and runs the
full lab lifecycle from the web UI, with evidence visible.

### Phase 4 — Portability & advanced labs

- **Cloud Blade**: provision a managed Linux Blade node from RedCore.
- **Mobile client**: thin app that controls RedCore/Blade (no local Podman).
- **`cross-comm` labs**: controlled links between labs/nodes.
- **`merge` labs**: compose presets into larger scenarios.
- **`libvirt-vm` runtime**: heavier operator/target workloads where containers
  are insufficient.
- **`mobile-pentest`** target support (emulator/device integration).

**Exit criteria:** operate labs from browser and mobile against local and cloud
Blade nodes, including at least one cross-communication scenario.

---

## 5. What to add, by area (backlog)

**Contracts**
- Tool adapter v1, Scope policy v1.
- Build attestation contract (bind OCI manifest digest to a Bladefile.lock).
- Tool-pack activation manifest (capabilities, SBOM).
- Preset/catalog descriptor contract.
- Remote node enrollment + API auth contract (for RedCore ↔ Blade).

**Blade (Rust)**
- `bladed` daemon, identity, journal, policy engine.
- Build engine + lock resolver.
- Podman adapter, network manager, evidence spool, TTL, reconciliation.
- Additional CLI verbs: `build resolve`, `build image`, `lab plan`, `lab up`,
  `lab status`, `lab reset`, `lab destroy`, `node enroll`.

**RedCore (TS)**
- `services/redcore-api`, `apps/redcore-web`, later mobile client.
- Engagement/authorization workflows, evidence viewer, catalog UI.

**Presets**
- `web-pentest`, `mobile-pentest`, `red-team-basic`, `cross-comm`, `merge`.

**Repo hygiene**
- Create or remove the empty `apps/*` and `services/*` workspace slots so the
  tree matches reality.
- Add a top-level product README section that leads with the operator story,
  not the schemas.

---

## 6. Risks & principles

- **Don't out-run the contracts.** Every side effect ships behind a versioned
  contract + validator first. Unknown versions fail closed.
- **Standalone Blade stays first-class.** RedCore is optional orchestration; it
  never becomes a prerequisite or a way to bypass Blade policy.
- **Isolation is non-negotiable.** Default-deny networking, no internet egress
  in v1 labs, rootless containers, TTL + reconciliation to prevent leaks.
- **Evidence is the product.** If an action isn't captured as signed,
  append-only evidence, it didn't happen.
- **Ship a vertical slice early.** The biggest risk is depth-first contract work
  with no running lab. Phase 1 exists to kill that risk.
- **Authorization is real.** Labs bind to an engagement + authorization with
  expiry; signed requests prove intent, the daemon re-checks authorization.

---

## 7. Immediate next steps (do these now)

1. **Unblock the Rust build** on a real host: install MSVC C++ Build Tools,
   get crate registry access, run `cargo generate-lockfile`, then
   `bun run check && bun run test && bun run build`. Confirm `blade doctor`
   output on Windows and Linux.
2. **Define the two missing Phase 0 contracts**: Tool adapter v1 and Scope
   policy v1 (schema + TS validator + Rust type + fixtures).
3. **Land the `bladed` skeleton + SQLite/WAL journal** and a **dry-run Podman
   planner** (`blade lab plan`) — still zero side effects.
4. **Then** implement the Podman adapter + networking to make
   `blade lab up examples/labs/web-pentest.lab.json` real end to end, followed
   by evidence capture and `destroy`/reconcile.
5. **Introduce the preset format** and wire `web-pentest` as the first catalog
   entry.

The single most valuable milestone is Phase 1's exit criterion: **one isolated
lab, up and down, with evidence, from standalone Blade.** Everything RedCore and
"anywhere" depends on that slice existing first.
