# ADR-0005: Bladefile locks identify resolution inputs, not build output

- Status: Accepted
- Date: 2026-07-13

## Context

Blade must rebuild an environment from the same package bytes instead of
silently following Arch Linux's rolling repositories. A human-authored recipe,
a dependency-resolution record, and a built OCI artifact are related but have
different identities. Combining them would make retries ambiguous and would
let build-host details or timestamps change a lock without changing its
package inputs.

The contract also crosses Rust and TypeScript. Array order, unknown fields,
mutable fetch locations, and signature metadata therefore need one canonical
meaning before the builder or daemon exists.

## Decision

`Bladefile v1` is canonical JSON and describes one artifact. Version 1 supports
an Arch Linux `x86_64` OCI environment image or tool pack. It selects an exact
calendar-date repository snapshot, an ordered set of official repository
names, and an ordered set of direct package requests.

Version 1 has no shell hooks, host paths, environment-variable interpolation,
embedded secrets, custom repositories, or network policy switches. Adding any
of those capabilities requires a new contract version and a separate security
review.

For `tool-pack`, this contract covers only reproducible package inputs. It is
not a release manifest and cannot make a pack executable by itself. Activation
will also require the separate signed pack manifest, SBOM, capability, license,
compatibility, adapter/parser, and smoke-test records required by the tool-pack
contract milestone.

`Bladefile.lock v1` binds the canonical Bladefile digest and repeats its
artifact, target, snapshot, and repository intent. It records:

- the pinned Arch keyring and its detached signature;
- each snapshot repository database and its SHA-256 digest;
- the complete resolved package closure in package-name order;
- each exact package version, architecture, repository, archive digest,
  detached signature digest, signer fingerprint, and exact encoded byte sizes.

Artifact locations in the lock are fetch hints, not identity. They must be
canonical URLs on `https://archive.archlinux.org` without credentials, percent
encoding, query strings, fragments, or floating `latest`, `current`, or
`rolling` path components. Other mirrors and offline caches require a later
explicit trust policy. SHA-256 digests are the byte identity, and any missing
byte, unexpected byte count, or digest mismatch fails closed.

Object keys use RFC 8785 JSON canonicalization. Because canonical JSON preserves
array order, set-like arrays must already be unique and in strictly increasing
ASCII order. Validators reject and never silently reorder signed input.

The lock digest covers the entire lock except `integrity.lockDigest` and the
signature bytes at `integrity.signature.value`. Signature algorithm, builder
key ID, signer role, canonicalization, and signature domain remain covered. A
builder signs the digest with Ed25519 over:

```text
UTF8("REDCORE_BLADE_BLADEFILE_LOCK_V1") || 0x00 || raw_sha256_digest
```

Schema and semantic validation do not establish trust by themselves. Lock
validation always requires and validates the source Bladefile and verifies the
full binding. Fetch or build code must use the stricter lock-acceptance API,
which also requires a public key already resolved from the trusted builder key
ID, rejects a resolved key-ID mismatch, and verifies the builder signature.

Version 1 treats the official archive HTTPS connection, the pinned repository
database digest, and the trusted builder signature as the repository-database
trust boundary. Package bytes additionally require their upstream OpenPGP
signature. A later contract may require separately signed repository metadata
without changing this v1 rule.

The lock digest identifies resolved build inputs. It is not the final
environment digest. A later signed build-attestation contract will bind the
Bladefile digest and lock digest to the produced OCI manifest digest and the
builder implementation. `LabSpec` and evidence continue to use the produced
artifact digest as runtime identity.

The fixed digest vectors in the TypeScript tests are compatibility vectors for
the upcoming Rust implementation. Released v1 schemas are immutable.

## Required Rust acceptance order

Before a resolver, builder, or daemon uses a Bladefile lock, it must:

1. read bounded bytes and reject oversized input, malformed UTF-8, duplicate
   JSON properties, and excessive nesting before object validation;
2. validate the source Bladefile, lock schema, semantic rules, canonical
   ordering, Bladefile binding, and canonical digests;
3. resolve `integrity.signature.keyId` through trusted local configuration and
   call the signature-checking lock-acceptance path;
4. only after acceptance, fetch from the allowed origin with TLS verification;
   redirects are disabled or every redirect and resolved address is rechecked,
   and loopback, link-local, and private destinations fail closed;
5. enforce both the locked `sizeBytes` and stricter per-artifact streaming
   limits, then verify SHA-256 and OpenPGP before parsing or extraction;
6. parse repository and package metadata with bounded resource use, require the
   claimed snapshot/repository/architecture and exact package
   name/version/architecture to match authenticated bytes, and require each
   package to be present in the pinned repository database;
7. deterministically recompute the exact required dependency closure from the
   authenticated metadata, rejecting missing and unexpected packages; and
8. enforce decompressed and installed-size quotas, build a new image, and only
   atomically promote it after all verification succeeds.

The TypeScript validator can prove the lock's shape, ordering, binding, digest,
and builder signature. It cannot prove that a claimed package list is the full
dependency closure without the authenticated repository and package bytes;
that check is therefore a mandatory Rust build gate, not an optional follow-up.

## Consequences

- Re-resolving a rolling repository cannot silently alter an existing lock.
- Equivalent package sets have one canonical order and digest.
- The lock remains independent of resolution time, host paths, and random IDs.
- A lock can be validated before downloads, but no artifact may be trusted or
  executed until signatures and bytes are verified by the Rust safety plane.
- Additional platforms, image formats, repositories, or executable build steps
  require an explicit later contract version.
