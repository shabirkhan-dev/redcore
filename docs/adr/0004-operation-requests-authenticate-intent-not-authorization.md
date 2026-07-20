# ADR-0004: Operation requests authenticate intent, not authorization

- Status: Accepted
- Date: 2026-07-13

## Context

Blade must accept standalone lifecycle requests without duplicating resources
when clients retry, without executing stale commands, and without letting a
request intended for one node be replayed to another. A valid actor signature
proves who signed bytes; it does not prove the operation is authorized.

## Decision

`SignedOperationRequest v1` supports only `lab.up`, `lab.status`, `lab.reset`,
and `lab.destroy`.

- `lab.up` embeds the complete `LabSpec v1` and its canonical digest.
- `lab.reset` is rebuild-only, rejects active sessions, and carries an expected
  generation for optimistic concurrency.
- `lab.destroy` has no force or skip-cleanup switch and converges from every
  nonterminal state toward verified cleanup.
- Automatic TTL and orphan cleanup are internal Blade safety actions, not
  fabricated external requests.

Each request binds the exact Blade-node audience, lab, actor, engagement,
authorization, scope policy, operation, request ID, and idempotency key.
Requests use canonical UTC timestamps and a maximum five-minute acceptance
window. Expiry is a latest-start deadline, not permission to let an operation
run without its separate resource TTL.

The freshness window is half-open: bounded clock skew may tolerate a slightly
early arrival before `notBefore`, but it never extends `expiresAt`. A request is
expired when `now >= expiresAt`. Invalid local time or skew outside the bounded
policy yields `clock-untrusted` and fails closed.

The intent digest excludes transport freshness, request ID, policy claim, and
signature. It lets a safely refreshed request represent the same logical
operation. The request digest covers the full request except its own digest and
signature bytes. Requests use RFC 8785 canonical JSON and a domain-separated
Ed25519 signature, following ADR-0003.

`policyDecisionClaim` is deliberately named as a claim. Blade must recompute
local policy and compare the actual decision with the signed claim. An actor
cannot authorize itself by writing `allowed` into a signed request. Approval
claims and AI actors fail closed until their contracts and trust resolvers
exist.

## Acceptance order

The daemon must:

1. reject oversized input, duplicate JSON properties, and malformed encoding;
2. validate schema, semantic bindings, canonical digests, and signature;
3. resolve the signing key to the actor and check expiry and revocation;
4. query persisted request and idempotency records before freshness checks;
5. avoid re-execution for an exact or same-intent retry even if the transport
   request has since expired; returning sensitive prior output still requires
   current response authorization, otherwise return only a non-sensitive signed
   receipt;
6. require every new request to be fresh and addressed to this Blade node;
7. re-evaluate local policy and actual node capabilities;
8. for an existing lab, compare its persisted engagement, authorization, and
   scope binding with the request;
9. persist the request ID, idempotency key, intent digest, and request digest in
   SQLite/WAL before starting side effects;
10. execute through idempotent reconciliation and emit a signed result/evidence
   event.

The same request ID with different canonical bytes is a request conflict. The
same node-scoped idempotency key with a different intent is an idempotency
conflict.

Duplicate-property rejection belongs to the bounded raw-byte decoder because an
ordinary object validator cannot recover keys already discarded by a permissive
JSON parser.

## Cleanup exception

A fresh, authenticated `lab.destroy` may be accepted after the engagement
authorization has expired because it can only reduce exposure and must still
pass current local cleanup policy. This exception never permits `lab.up`,
`lab.reset`, tool execution, or scope expansion.

## Consequences

- Network retries cannot duplicate labs or repeat completed resets.
- Cross-node replay is rejected by the receiving daemon's audience check.
- Actor signatures authenticate requests without replacing Blade's local
  authorization decision.
- Snapshot reset, stop/pause, approvals, AI actors, remote emergency priority,
  tool execution, and cloud actions require later contracts.
