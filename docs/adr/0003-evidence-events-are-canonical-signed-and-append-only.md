# ADR-0003: Evidence events are canonical, signed, and append-only

- Status: Accepted
- Date: 2026-07-13

## Context

Blade must preserve evidence while offline and later prove that execution
metadata, provenance, trust, classification, and evidence references were not
silently altered. Ordinary JSON serialization is not stable enough to hash or
sign because property order and insignificant formatting may differ between
Rust, Bun, and other consumers.

## Decision

`EvidenceEvent v1` represents one completed run. It is not a generic event bus.
It contains no inline evidence bytes; it signs digest-addressed references to
inputs, stdout, stderr, produced files, packet captures, and runtime metadata.

The event digest is SHA-256 over the [RFC 8785 JSON Canonicalization
Scheme](https://www.rfc-editor.org/info/rfc8785/) representation of the event
with only `integrity.eventDigest` and `integrity.signature.value` omitted.
Signature algorithm, key ID, canonicalization identifier, and signature domain
remain covered by the digest.

The signature algorithm is Ed25519 as specified by [RFC
8032](https://www.rfc-editor.org/info/rfc8032/). The signed bytes are:

```text
UTF8("REDCORE_BLADE_EVIDENCE_EVENT_V1") || 0x00 || raw_sha256_digest
```

Journal ordering uses a persistent stream ID, an unsigned 64-bit sequence
encoded as a decimal string, and the prior event digest. Wall clocks are not
used for journal ordering. Guest timestamps are explicitly untrusted or
unavailable.

Every capture channel distinguishes captured, truncated, failed, and
not-produced states. Trust and sensitivity apply to each referenced object. A
redacted object is a new derived object and never replaces raw evidence.

Successful validation returns a detached, deeply frozen value so caller
mutation cannot change an event between verification and persistence.

## Trust boundary

Schema validation, digest verification, and cryptographic signature verification
are necessary but do not authorize a signer. The future node-identity and
journal-ingestion layer must resolve the key, check certificate validity and
revocation, confirm that the key belongs to the claimed Blade node, enforce
trust-level claims, and detect replay or journal forks.

Raw JSON transports must reject duplicate property names before creating the
in-memory object. The object validator cannot recover duplicate keys already
discarded by a permissive JSON parser.

## Consequences

- Equivalent property order and whitespace yield the same event digest.
- Metadata or provenance mutation invalidates the digest and signature.
- Partial evidence cannot masquerade as a successful complete capture.
- Rust must reproduce the checked-in digest vector before signing is enabled.
- Chunk upload manifests, storage retries, retention, and legal holds remain
  separate later contracts.
