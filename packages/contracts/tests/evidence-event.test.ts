import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "bun:test";

import {
	computeEvidenceEventDigestV1,
	createEvidenceEventSignaturePayloadV1,
	type EvidenceEventV1,
	validateEvidenceEventV1,
	verifyEvidenceEventSignatureV1,
} from "../src/index.js";
import { createValidEvidenceEvent } from "./fixtures.js";

describe("EvidenceEvent v1", () => {
	it("accepts a complete, digest-pinned, hash-chained run envelope", () => {
		const event = createValidEvidenceEvent();
		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(true);
		expect(event.integrity.eventDigest).toBe(
			"sha256:de3f63b818db9d031017bba68db39937a1ee7d236551947545c43556b6ed4dd1",
		);
	});

	it("detects any payload mutation after the event digest is created", () => {
		const event = createValidEvidenceEvent();
		event.execution.exitStatus = { kind: "exited", code: 1 };

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "eventDigest")).toBe(true);
	});

	it("produces the same digest regardless of JSON property insertion order", () => {
		const event = createValidEvidenceEvent();
		const reversed = Object.fromEntries(
			Object.entries(event).reverse(),
		) as unknown as EvidenceEventV1;

		expect(computeEvidenceEventDigestV1(reversed)).toBe(event.integrity.eventDigest);
	});

	it("verifies a domain-separated Ed25519 signature and rejects later tampering", () => {
		const event = createValidEvidenceEvent();
		const { privateKey, publicKey } = generateKeyPairSync("ed25519");
		const signature = sign(null, createEvidenceEventSignaturePayloadV1(event), privateKey);
		event.integrity.signature.value = signature.toString("base64url");

		expect(verifyEvidenceEventSignatureV1(event, publicKey)).toBe(true);

		event.context.labNodeName = "different-workload";
		expect(verifyEvidenceEventSignatureV1(event, publicKey)).toBe(false);
	});

	it("requires canonical UTC timestamps with fixed millisecond precision", () => {
		const event = createValidEvidenceEvent();
		event.execution.hostStartedAt = "2029-12-31T17:00:00-08:00";
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "canonicalTimestamp")).toBe(true);
	});

	it("preserves contradictory guest time without treating it as authoritative", () => {
		const event = createValidEvidenceEvent();
		event.execution.guestStartedAt = "2099-01-01T00:00:00.000Z";
		event.execution.guestCompletedAt = "1999-01-01T00:00:00.000Z";
		reseal(event);

		expect(validateEvidenceEventV1(event).valid).toBe(true);
	});

	it("rejects execution that starts after its authorized operation expires", () => {
		const event = createValidEvidenceEvent();
		event.run.operationExpiresAt = "2030-01-01T00:59:59.000Z";
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "authorizationWindow")).toBe(true);
	});

	it("requires an ordered host timeline", () => {
		const event = createValidEvidenceEvent();
		event.execution.hostRecordedAt = "2030-01-01T01:04:59.000Z";
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "hostTimeOrder")).toBe(true);
	});

	it("enforces uint64 journal sequences and previous-digest chaining", () => {
		const genesis = createValidEvidenceEvent();
		genesis.journal.sequence = "0";
		genesis.journal.previousEventDigest = null;
		reseal(genesis);
		expect(validateEvidenceEventV1(genesis).valid).toBe(true);

		const missingLink = createValidEvidenceEvent();
		missingLink.journal.previousEventDigest = null;
		reseal(missingLink);
		expect(hasIssue(validateEvidenceEventV1(missingLink), "journalChain")).toBe(true);

		const overflow = createValidEvidenceEvent();
		overflow.journal.sequence = "18446744073709551616";
		reseal(overflow);
		expect(hasIssue(validateEvidenceEventV1(overflow), "uint64")).toBe(true);
	});

	it("represents disk-full truncation as partial evidence instead of success", () => {
		const event = createValidEvidenceEvent();
		const packetCapture = event.evidence.packetCaptures;
		if (packetCapture.status !== "captured") {
			throw new Error("fixture packet capture must be captured");
		}
		event.evidence.completeness = "partial";
		event.evidence.packetCaptures = {
			status: "truncated",
			objects: packetCapture.objects,
			reasonCode: "disk-full",
		};
		reseal(event);

		expect(validateEvidenceEventV1(event).valid).toBe(true);
	});

	it("rejects complete envelopes with truncated channels", () => {
		const event = createValidEvidenceEvent();
		const packetCapture = event.evidence.packetCaptures;
		if (packetCapture.status !== "captured") {
			throw new Error("fixture packet capture must be captured");
		}
		event.evidence.packetCaptures = {
			status: "truncated",
			objects: packetCapture.objects,
			reasonCode: "quota-exceeded",
		};
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "captureCompleteness")).toBe(true);
	});

	it("preserves an explicit required-capture failure as partial evidence", () => {
		const event = createValidEvidenceEvent();
		event.evidence.completeness = "partial";
		event.evidence.stdout = {
			status: "failed",
			objects: [],
			reasonCode: "capture-process-failed",
		};
		reseal(event);

		expect(validateEvidenceEventV1(event).valid).toBe(true);
	});

	it("does not allow a required channel to be silently omitted", () => {
		const event = createValidEvidenceEvent();
		event.evidence.stdout = {
			status: "not-produced",
			objects: [],
			reasonCode: "capture-not-started",
		};
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "requiredCapture")).toBe(true);
	});

	it("rejects duplicate object IDs while allowing duplicate content digests", () => {
		const event = createValidEvidenceEvent();
		const stdout = event.evidence.stdout;
		const stderr = event.evidence.stderr;
		if (stdout.status !== "captured" || stderr.status !== "captured") {
			throw new Error("fixture output channels must be captured");
		}
		stderr.objects[0]!.digest = stdout.objects[0]!.digest;
		reseal(event);
		expect(validateEvidenceEventV1(event).valid).toBe(true);

		stderr.objects[0]!.objectId = stdout.objects[0]!.objectId;
		reseal(event);
		expect(hasIssue(validateEvidenceEventV1(event), "uniqueObjectId")).toBe(true);
	});

	it("requires redacted objects to link to different immutable source bytes", () => {
		const event = createValidEvidenceEvent();
		const stdout = event.evidence.stdout;
		if (stdout.status !== "captured") {
			throw new Error("fixture stdout must be captured");
		}
		stdout.objects[0]!.representation = "redacted";
		stdout.objects[0]!.derivedFromDigest = stdout.objects[0]!.digest;
		reseal(event);

		expect(hasIssue(validateEvidenceEventV1(event), "derivedEvidence")).toBe(true);
	});

	it("prevents an event classification from under-classifying referenced evidence", () => {
		const event = createValidEvidenceEvent();
		event.evidence.sensitivity = "internal";
		reseal(event);

		const result = validateEvidenceEventV1(event);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "sensitivityFloor")).toBe(true);
	});

	it("does not allow AI-derived analysis to present itself as raw evidence", () => {
		const event = createValidEvidenceEvent();
		const stdout = event.evidence.stdout;
		if (stdout.status !== "captured") {
			throw new Error("fixture stdout must be captured");
		}
		stdout.objects[0]!.trustLevel = "ai-derived";
		reseal(event);

		expect(hasIssue(validateEvidenceEventV1(event), "aiEvidenceBoundary")).toBe(true);
	});

	it("requires Blade run packet captures to be host-observed", () => {
		const event = createValidEvidenceEvent();
		const packetCapture = event.evidence.packetCaptures;
		if (packetCapture.status !== "captured") {
			throw new Error("fixture packet capture must be captured");
		}
		packetCapture.objects[0]!.trustLevel = "guest-reported";
		reseal(event);

		expect(hasIssue(validateEvidenceEventV1(event), "packetCaptureTrust")).toBe(true);
	});

	it("returns a detached frozen value to close mutation-after-validation races", () => {
		const event = createValidEvidenceEvent();
		const result = validateEvidenceEventV1(event);
		if (!result.valid) {
			throw new Error("fixture must validate");
		}

		const validatedSize = result.value.evidence.stdout.objects[0]!.sizeBytes;
		const stdout = event.evidence.stdout;
		if (stdout.status !== "captured") {
			throw new Error("fixture stdout must be captured");
		}
		stdout.objects[0]!.sizeBytes = 999;

		expect(result.value.evidence.stdout.objects[0]!.sizeBytes).toBe(validatedSize);
		expect(Object.isFrozen(result.value)).toBe(true);
		expect(Object.isFrozen(result.value.evidence.stdout.objects[0])).toBe(true);
	});

	it("rejects unpinned components and unknown properties", () => {
		const unpinned = createValidEvidenceEvent() as unknown as Record<string, unknown>;
		const execution = unpinned.execution as Record<string, unknown>;
		const tool = execution.tool as Record<string, unknown>;
		const image = tool.image as Record<string, unknown>;
		image.digest = "latest";
		expect(validateEvidenceEventV1(unpinned).valid).toBe(false);

		const unknown = createValidEvidenceEvent() as unknown as Record<string, unknown>;
		unknown.skipIntegrity = true;
		const result = validateEvidenceEventV1(unknown);
		expect(result.valid).toBe(false);
		expect(hasIssue(result, "additionalProperties")).toBe(true);
	});
});

function reseal(event: EvidenceEventV1): void {
	event.integrity.eventDigest = computeEvidenceEventDigestV1(event);
}

function hasIssue(result: ReturnType<typeof validateEvidenceEventV1>, keyword: string): boolean {
	return !result.valid && result.issues.some((issue) => issue.keyword === keyword);
}
