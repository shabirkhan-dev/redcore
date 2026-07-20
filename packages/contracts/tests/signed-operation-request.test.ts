import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "bun:test";

import {
	classifyOperationReplayV1,
	computeLabSpecDigestV1,
	computeOperationIntentDigestV1,
	computeOperationRequestDigestV1,
	createOperationRequestSignaturePayloadV1,
	evaluateOperationRequestFreshnessV1,
	type PersistedOperationIdentityV1,
	type SignedOperationRequestV1,
	validateSignedOperationRequestV1,
	verifyOperationRequestSignatureV1,
} from "../src/index.js";
import { createValidOperationRequest } from "./fixtures.js";

const expectedBladeNodeId = "8887b39b-3a01-4709-a42e-831e2bc2d339";

describe("SignedOperationRequest v1", () => {
	it("accepts a fresh, bound, digest-pinned lab.up request", () => {
		const request = createValidOperationRequest();
		const result = validateSignedOperationRequestV1(request, {
			expectedBladeNodeId,
			supportedRuntimes: new Set(["rootless-container", "libvirt-vm"]),
		});

		expect(result.valid).toBe(true);
		expect(request.operation.kind).toBe("lab.up");
		expect(request.operation.kind === "lab.up" && request.operation.labSpecDigest).toBe(
			"sha256:76248b65ff40542e34052ee7ed2801225719e51ded2258b807c95bd2dba26d31",
		);
		expect(request.policyDecisionClaim.evaluatedIntentDigest).toBe(
			"sha256:37f1f1f502768a96dc50e86c4e0501d0862e41dd8a6b8b75f6654625d06435a0",
		);
		expect(request.integrity.requestDigest).toBe(
			"sha256:cf897932bb213016571ded06edfcdb140bb72616bd4b0854340afdfcaabdacc1",
		);
	});

	it("rejects a request replayed to a different Blade node", () => {
		const result = validateSignedOperationRequestV1(createValidOperationRequest(), {
			expectedBladeNodeId: "75eccca6-58d1-45fa-a641-57f5db1a83d2",
		});

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "requestAudience")).toBe(true);
	});

	it("cross-checks duplicated LabSpec identity and authorization fields", () => {
		const request = createValidOperationRequest();
		request.actor.actorId = "bd7e773a-bb53-44ad-bf01-2f24dad80401";
		reseal(request);

		const result = validateSignedOperationRequestV1(request);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "requestBinding")).toBe(true);
	});

	it("rejects a mismatched embedded LabSpec digest", () => {
		const request = createValidOperationRequest();
		if (request.operation.kind !== "lab.up") {
			throw new Error("fixture must contain lab.up");
		}
		request.operation.labSpecDigest = `sha256:${"f".repeat(64)}`;
		reseal(request);

		expect(hasIssue(validateSignedOperationRequestV1(request), "labSpecDigest")).toBe(true);
	});

	it("binds the claimed policy decision to the exact operation intent", () => {
		const request = createValidOperationRequest();
		request.target.bladeNodeId = "75eccca6-58d1-45fa-a641-57f5db1a83d2";
		resealRequestOnly(request);

		const result = validateSignedOperationRequestV1(request);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "policyIntentDigest")).toBe(true);
	});

	it("detects request mutations made after signing", () => {
		const request = createValidOperationRequest();
		request.expiresAt = "2030-01-01T00:03:00.000Z";

		const result = validateSignedOperationRequestV1(request);

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "requestDigest")).toBe(true);
	});

	it("verifies a domain-separated actor signature and rejects tampering", () => {
		const request = createValidOperationRequest();
		const { privateKey, publicKey } = generateKeyPairSync("ed25519");
		request.integrity.signature.value = sign(
			null,
			createOperationRequestSignaturePayloadV1(request),
			privateKey,
		).toString("base64url");

		expect(verifyOperationRequestSignatureV1(request, publicKey)).toBe(true);
		expect(verifyOperationRequestSignatureV1(request, "not-a-public-key")).toBe(false);

		request.target.labId = "f1200dd9-cdaf-4410-aa06-fc3b9d7c0a31";
		expect(verifyOperationRequestSignatureV1(request, publicKey)).toBe(false);
	});

	it("classifies an expired exact retry without permitting re-execution", () => {
		const request = createValidOperationRequest();
		expect(evaluateOperationRequestFreshnessV1(request, new Date("2030-01-01T00:02:00.000Z"))).toBe(
			"active",
		);
		expect(evaluateOperationRequestFreshnessV1(request, new Date("2029-12-31T23:59:29.000Z"))).toBe(
			"not-yet-valid",
		);
		expect(evaluateOperationRequestFreshnessV1(request, new Date("2030-01-01T00:04:00.000Z"))).toBe(
			"expired",
		);
		expect(evaluateOperationRequestFreshnessV1(request, new Date(Number.NaN))).toBe(
			"clock-untrusted",
		);
		expect(
			evaluateOperationRequestFreshnessV1(request, new Date("2030-01-01T00:02:00.000Z"), 30_001),
		).toBe("clock-untrusted");
		expect(
			evaluateOperationRequestFreshnessV1(
				request,
				new Date("2030-01-01T00:02:00.000Z"),
				Number.NaN,
			),
		).toBe("clock-untrusted");
		expect(
			evaluateOperationRequestFreshnessV1(request, new Date("2030-01-01T00:02:00.000Z"), -1),
		).toBe("clock-untrusted");

		const existing = persistedIdentity(request);
		expect(classifyOperationReplayV1([existing], request).kind).toBe("exact-retry");

		request.expiresAt = "2030-01-01T00:03:00.000Z";
		expect(classifyOperationReplayV1([existing], request).kind).toBe("request-id-conflict");
	});

	it("rejects noncanonical time and request lifetimes over five minutes", () => {
		const noncanonical = createValidOperationRequest();
		noncanonical.issuedAt = "2029-12-31T16:00:00-08:00";
		resealRequestOnly(noncanonical);
		expect(hasIssue(validateSignedOperationRequestV1(noncanonical), "canonicalTimestamp")).toBe(
			true,
		);

		const tooLong = createValidOperationRequest();
		tooLong.expiresAt = "2030-01-01T00:06:00.000Z";
		tooLong.policyDecisionClaim.validUntil = "2030-01-01T00:07:00.000Z";
		reseal(tooLong);
		expect(hasIssue(validateSignedOperationRequestV1(tooLong), "requestLifetime")).toBe(true);
	});

	it("does not allow lab.up request validity to outlive the lab TTL", () => {
		const request = createValidOperationRequest();
		if (request.operation.kind !== "lab.up") {
			throw new Error("fixture must contain lab.up");
		}
		request.operation.labSpec.expiresAt = "2030-01-01T00:03:00Z";
		request.operation.labSpecDigest = computeLabSpecDigestV1(request.operation.labSpec);
		reseal(request);

		expect(hasIssue(validateSignedOperationRequestV1(request), "labExpiry")).toBe(true);
	});

	it("permits convergent destroy after authorization expiry but not new operations", () => {
		const statusRequest = createValidOperationRequest();
		statusRequest.operation = { kind: "lab.status" };
		statusRequest.authorization.validUntil = "2029-12-31T23:59:59.000Z";
		reseal(statusRequest);
		expect(hasIssue(validateSignedOperationRequestV1(statusRequest), "authorizationValidity")).toBe(
			true,
		);

		const destroyRequest = createValidOperationRequest();
		destroyRequest.operation = { kind: "lab.destroy" };
		destroyRequest.authorization.validUntil = "2029-12-31T23:59:59.000Z";
		reseal(destroyRequest);
		expect(validateSignedOperationRequestV1(destroyRequest).valid).toBe(true);
	});

	it("rejects reset generations outside Rust u64", () => {
		const request = createValidOperationRequest();
		request.operation = {
			kind: "lab.reset",
			strategy: "rebuild",
			activeSessionPolicy: "reject",
			expectedGeneration: "18446744073709551616",
		};
		reseal(request);

		expect(hasIssue(validateSignedOperationRequestV1(request), "uint64")).toBe(true);
	});

	it("fails closed when lab.up requests an unsupported runtime", () => {
		const result = validateSignedOperationRequestV1(createValidOperationRequest(), {
			supportedRuntimes: new Set(["rootless-container"]),
		});

		expect(result.valid).toBe(false);
		expect(hasIssue(result, "nodeCapability")).toBe(true);
	});

	it("classifies exact retries, refreshed intents, and conflicting keys", () => {
		const original = createValidOperationRequest();
		const existing = persistedIdentity(original);
		expect(classifyOperationReplayV1([existing], original).kind).toBe("exact-retry");

		const refreshed = structuredClone(original);
		refreshed.requestId = "17daf7d4-a3c8-4aef-b17d-7553c4d625b8";
		resealRequestOnly(refreshed);
		expect(classifyOperationReplayV1([existing], refreshed).kind).toBe("intent-retry");

		const reusedRequestId = structuredClone(original);
		reusedRequestId.expiresAt = "2030-01-01T00:03:00.000Z";
		resealRequestOnly(reusedRequestId);
		expect(classifyOperationReplayV1([existing], reusedRequestId).kind).toBe("request-id-conflict");

		const conflictingIntent = structuredClone(original);
		conflictingIntent.requestId = "ddc852b8-3f42-4b8f-b434-c3902bd863f3";
		conflictingIntent.operation = { kind: "lab.status" };
		reseal(conflictingIntent);
		expect(classifyOperationReplayV1([existing], conflictingIntent).kind).toBe(
			"idempotency-conflict",
		);

		const otherNode = structuredClone(conflictingIntent);
		otherNode.target.bladeNodeId = "75eccca6-58d1-45fa-a641-57f5db1a83d2";
		reseal(otherNode);
		expect(classifyOperationReplayV1([existing], otherNode).kind).toBe("new");
	});

	it("fails closed for approvals, AI actors, and unsafe destroy switches", () => {
		const approval = createValidOperationRequest() as unknown as Record<string, unknown>;
		const decision = approval.policyDecisionClaim as Record<string, unknown>;
		decision.outcome = "allowed-with-approval";
		decision.approvalId = "d395da5a-2a4e-4ed3-98c4-01f56f723a6f";
		expect(validateSignedOperationRequestV1(approval).valid).toBe(false);

		const ai = createValidOperationRequest() as unknown as Record<string, unknown>;
		(ai.actor as Record<string, unknown>).actorType = "ai";
		expect(validateSignedOperationRequestV1(ai).valid).toBe(false);

		const destroy = createValidOperationRequest() as unknown as Record<string, unknown>;
		destroy.operation = { kind: "lab.destroy", skipCleanup: true };
		expect(validateSignedOperationRequestV1(destroy).valid).toBe(false);
	});

	it("returns a detached deeply frozen request", () => {
		const request = createValidOperationRequest();
		const result = validateSignedOperationRequestV1(request);
		if (!result.valid) {
			throw new Error("fixture must validate");
		}

		request.target.labId = "f1200dd9-cdaf-4410-aa06-fc3b9d7c0a31";
		expect(result.value.target.labId).not.toBe(request.target.labId);
		expect(Object.isFrozen(result.value)).toBe(true);
		expect(Object.isFrozen(result.value.operation)).toBe(true);
	});
});

function reseal(request: SignedOperationRequestV1): void {
	request.policyDecisionClaim.evaluatedIntentDigest = computeOperationIntentDigestV1(request);
	resealRequestOnly(request);
}

function resealRequestOnly(request: SignedOperationRequestV1): void {
	request.integrity.requestDigest = computeOperationRequestDigestV1(request);
}

function persistedIdentity(request: SignedOperationRequestV1): PersistedOperationIdentityV1 {
	return {
		bladeNodeId: request.target.bladeNodeId,
		requestId: request.requestId,
		idempotencyKey: request.idempotencyKey,
		intentDigest: computeOperationIntentDigestV1(request),
		requestDigest: request.integrity.requestDigest,
	};
}

function hasIssue(
	result: ReturnType<typeof validateSignedOperationRequestV1>,
	keyword: string,
): boolean {
	return !result.valid && result.issues.some((issue) => issue.keyword === keyword);
}
