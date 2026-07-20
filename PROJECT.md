# RedCore — Project overview

Technical reference for the RedCore + Blade monorepo. For setup, start with [README.md](README.md). For product direction, see [plan.md](plan.md).

## What this repository is

**RedCore + Blade** on a **Bun + Turborepo** starter-kit foundation:

- **Blade** (active): contract-first Rust CLI and `@redcore/contracts` TypeScript validators.
- **RedCore** (planned): operator web, API, and mobile built in `apps/*` once Blade local MVP ships.
- **Starter scaffold**: shared UI, Nest API spine, docs app, Docker, CI/CD, hooks — reused as the platform shell.

## Repository layout

```text
redcore/
├── crates/
│   ├── blade-cli/          # Read-only `blade` CLI
│   └── blade-core/         # Contract types, validation, doctor
├── packages/
│   ├── contracts/          # @redcore/contracts (schemas + validators)
│   ├── ui/                 # @school-os/ui (shared web UI)
│   ├── logger/             # @school-os/logger
│   └── typescript-config/  # @school-os/typescript-config
├── apps/
│   ├── web/                # Next.js (future RedCore operator UI)
│   ├── mobile/             # Expo (future mobile client)
│   ├── nest-api/           # NestJS (future redcore-api)
│   ├── docs/               # Fumadocs site
│   ├── ai-api/             # Optional FastAPI assist
│   └── rust/               # Optional Rust demo app
├── docs/
│   ├── adr/                # Architecture decision records
│   └── architecture/       # Phase gap and architecture notes
├── examples/               # Bladefile and LabSpec fixtures
├── scripts/                # Bash, Python utilities and tests
├── docker/                 # Compose fragments
├── plan.md                 # Living roadmap (single source of truth)
├── Cargo.toml              # Blade Rust workspace
└── package.json            # Bun workspaces + root scripts
```

Product docs for the Starter apps live in `apps/docs/content/docs/`. Blade/RedCore ADRs live in root `docs/adr/`.

## Blade workspace commands

| Command | Purpose |
| --- | --- |
| `bun run blade -- <args>` | Run Blade CLI |
| `bun run test:contracts` | Bun tests for `@redcore/contracts` |
| `bun run test:blade` | `cargo test --workspace` |
| `bun run check:contracts` | `tsc --noEmit` on contracts |
| `bun run check:blade` | `cargo check --workspace` |
| `bun run build:blade` | `cargo build --workspace` |

## Monorepo commands (Starter kit)

| Command | Purpose |
| --- | --- |
| `bun run dev` | Turbo dev servers |
| `bun run build` | Build workspace |
| `bun run lint` / `lint:fix` | Biome + script linters |
| `bun run format` | Format all languages |
| `bun run typecheck` | TypeScript check |
| `bun run test` / `test:coverage` | Tests + coverage |
| `bun run test:e2e:web` | Playwright e2e |
| `bun run architecture:check` | Import boundaries + naming |
| `bun run preflight` | Lint + typecheck + test |

## Conventions

- **Formatter**: Biome (tabs, line width 100) for TS/JS.
- **Commits**: Conventional Commits, lowercase, enforced by Lefthook.
- **Rust**: `crates/` workspace at repo root; not under `apps/rust`.
- **Contracts**: versioned JSON schemas in `packages/contracts/schemas/`; unknown versions fail closed.
- **Package scopes**: `@redcore/*` for domain; `@school-os/*` retained from starter kit for shared UI/tooling.

## Key files for agents

- [plan.md](plan.md) — phases, exit criteria, backlog
- [docs/adr/](docs/adr/) — language boundaries, evidence model, execution plane
- [docs/architecture/phase-gap.md](docs/architecture/phase-gap.md) — what is and is not built
- [AGENTS.md](AGENTS.md) — agent workflow and commands
- [DESIGN.md](DESIGN.md) — UI standards for future operator surfaces
