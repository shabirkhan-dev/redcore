import { type KeyLike } from "node:crypto";

import {
	canonicalTimestampPattern,
	computeCanonicalSha256,
	createDomainSeparatedSignaturePayload,
	type DeepReadonly,
	deepFreezeClone,
	findInvalidUnicodePaths,
	type Sha256Digest,
	verifyDomainSeparatedEd25519,
} from "./integrity.js";
import { computeLabSpecDigestV1, type LabSpecV1, validateLabSpecV1 } from "./lab-spec.js";
import {
	compileContractSchema,
	type ContractValidationIssue,
	type ContractValidationResult,
	formatSchemaErrors,
	validationIssue,
} from "./validation.js";

export const SIGNED_OPERATION_REQUEST_V1 = "redcore.blade/signed-operation-request/v1" as const;
export const OPERATION_REQUEST_SIGNATURE_DOMAIN =
	"REDCORE_BLADE_SIGNED_OPERATION_REQUEST_V1" as const;
export const MAX_OPERATION_REQUEST_LIFETIME_MS = 5 * 60 * 1000;
export const DEFAULT_OPERATION_CLOCK_SKEW_MS = 30 * 1000;
export const MAX_OPERATION_CLOCK_SKEW_MS = 30 * 1000;

export type LabOperationV1 =
	| {
			kind: "lab.up";
			labSpecDigest: Sha256Digest;
			labSpec: LabSpecV1;
	  }
	| {
			kind: "lab.status";
	  }
	| {
			kind: "lab.reset";
			strategy: "rebuild";
			activeSessionPolicy: "reject";
			expectedGeneration: string;
	  }
	| {
			kind: "lab.destroy";
	  };

export interface SignedOperationRequestV1 {
	schemaVersion: typeof SIGNED_OPERATION_REQUEST_V1;
	requestId: string;
	idempotencyKey: string;
	issuedAt: string;
	notBefore: string;
	expiresAt: string;
	target: {
		bladeNodeId: string;
		labId: string;
	};
	actor: {
		actorId: string;
		actorType: "human" | "service";
	};
	authorization: {
		engagementId: string;
		authorizationId: string;
		version: number;
		digest: Sha256Digest;
		validUntil: string;
	};
	scopePolicy: {
		scopePolicyId: string;
		version: number;
		digest: Sha256Digest;
		validUntil: string;
	};
	policyDecisionClaim: {
		decisionId: string;
		outcome: "allowed";
		policyVersion: string;
		policyDigest: Sha256Digest;
		evaluatedAt: string;
		validUntil: string;
		evaluatedIntentDigest: Sha256Digest;
		approvalId: null;
	};
	operation: LabOperationV1;
	integrity: {
		canonicalization: "RFC8785-JCS";
		digestAlgorithm: "sha256";
		signatureDomain: typeof OPERATION_REQUEST_SIGNATURE_DOMAIN;
		requestDigest: Sha256Digest;
		signature: {
			algorithm: "ed25519";
			signerRole: "actor";
			keyId: string;
			value: string;
		};
	};
}

export interface OperationRequestValidationOptions {
	supportedRuntimes?: ReadonlySet<LabSpecV1["nodes"][number]["runtime"]>;
	expectedBladeNodeId?: string;
}

export type OperationRequestFreshness = "active" | "not-yet-valid" | "expired" | "clock-untrusted";

export interface PersistedOperationIdentityV1 {
	bladeNodeId: string;
	requestId: string;
	idempotencyKey: string;
	intentDigest: Sha256Digest;
	requestDigest: Sha256Digest;
}

export type OperationReplayClassificationV1 =
	| { kind: "new" }
	| { kind: "exact-retry"; existing: PersistedOperationIdentityV1 }
	| { kind: "intent-retry"; existing: PersistedOperationIdentityV1 }
	| { kind: "request-id-conflict"; existing: PersistedOperationIdentityV1 }
	| { kind: "idempotency-conflict"; existing: PersistedOperationIdentityV1 };

const validateStructure = compileContractSchema<SignedOperationRequestV1>(
	"signed-operation-request.v1.schema.json",
	import.meta.url,
	["lab-spec.v1.schema.json"],
);
const UINT64_MAX = 18_446_744_073_709_551_615n;

export function validateSignedOperationRequestV1(
	value: unknown,
	options: OperationRequestValidationOptions = {},
): ContractValidationResult<DeepReadonly<SignedOperationRequestV1>> {
	if (!validateStructure(value)) {
		return {
			valid: false,
			issues: formatSchemaErrors(validateStructure.errors),
		};
	}

	const issues = validateOperationSemantics(value, options);
	if (issues.length > 0) {
		return { valid: false, issues };
	}

	return { valid: true, value: deepFreezeClone(value) };
}

export function computeOperationIntentDigestV1(
	request: DeepReadonly<SignedOperationRequestV1>,
): Sha256Digest {
	return computeCanonicalSha256({
		schemaVersion: request.schemaVersion,
		idempotencyKey: request.idempotencyKey,
		target: request.target,
		actor: request.actor,
		authorization: request.authorization,
		scopePolicy: request.scopePolicy,
		operation: request.operation,
	});
}

export function computeOperationRequestDigestV1(
	request: DeepReadonly<SignedOperationRequestV1>,
): Sha256Digest {
	const { requestDigest: _requestDigest, signature, ...integrityMetadata } = request.integrity;
	const { value: _signatureValue, ...signatureMetadata } = signature;

	return computeCanonicalSha256({
		...request,
		integrity: {
			...integrityMetadata,
			signature: signatureMetadata,
		},
	});
}

export function createOperationRequestSignaturePayloadV1(
	request: DeepReadonly<SignedOperationRequestV1>,
): Uint8Array {
	return createDomainSeparatedSignaturePayload(
		OPERATION_REQUEST_SIGNATURE_DOMAIN,
		request.integrity.requestDigest,
	);
}

export function verifyOperationRequestSignatureV1(
	request: DeepReadonly<SignedOperationRequestV1>,
	publicKey: KeyLike,
): boolean {
	if (
		request.integrity.canonicalization !== "RFC8785-JCS" ||
		request.integrity.digestAlgorithm !== "sha256" ||
		request.integrity.signatureDomain !== OPERATION_REQUEST_SIGNATURE_DOMAIN ||
		request.integrity.signature.algorithm !== "ed25519" ||
		request.integrity.signature.signerRole !== "actor" ||
		computeOperationRequestDigestV1(request) !== request.integrity.requestDigest
	) {
		return false;
	}

	return verifyDomainSeparatedEd25519(
		OPERATION_REQUEST_SIGNATURE_DOMAIN,
		request.integrity.requestDigest,
		request.integrity.signature.value,
		publicKey,
	);
}

export function evaluateOperationRequestFreshnessV1(
	request: DeepReadonly<SignedOperationRequestV1>,
	now: Date,
	allowedClockSkewMs = DEFAULT_OPERATION_CLOCK_SKEW_MS,
): OperationRequestFreshness {
	const nowMs = now.getTime();
	if (
		!Number.isFinite(nowMs) ||
		!Number.isFinite(allowedClockSkewMs) ||
		allowedClockSkewMs < 0 ||
		allowedClockSkewMs > MAX_OPERATION_CLOCK_SKEW_MS
	) {
		return "clock-untrusted";
	}
	if (nowMs + allowedClockSkewMs < Date.parse(request.notBefore)) {
		return "not-yet-valid";
	}
	if (nowMs >= Date.parse(request.expiresAt)) {
		return "expired";
	}
	return "active";
}

export function classifyOperationReplayV1(
	existingRecords: readonly PersistedOperationIdentityV1[],
	request: DeepReadonly<SignedOperationRequestV1>,
): OperationReplayClassificationV1 {
	const incoming: PersistedOperationIdentityV1 = {
		bladeNodeId: request.target.bladeNodeId,
		requestId: request.requestId,
		idempotencyKey: request.idempotencyKey,
		intentDigest: computeOperationIntentDigestV1(request),
		requestDigest: computeOperationRequestDigestV1(request),
	};
	const nodeRecords = existingRecords.filter(
		(record) => record.bladeNodeId === incoming.bladeNodeId,
	);
	const requestMatch = nodeRecords.find((record) => record.requestId === incoming.requestId);
	if (requestMatch) {
		return requestMatch.idempotencyKey === incoming.idempotencyKey &&
			requestMatch.intentDigest === incoming.intentDigest &&
			requestMatch.requestDigest === incoming.requestDigest
			? { kind: "exact-retry", existing: requestMatch }
			: { kind: "request-id-conflict", existing: requestMatch };
	}

	const idempotencyMatch = nodeRecords.find(
		(record) => record.idempotencyKey === incoming.idempotencyKey,
	);
	if (idempotencyMatch) {
		return idempotencyMatch.intentDigest === incoming.intentDigest
			? { kind: "intent-retry", existing: idempotencyMatch }
			: { kind: "idempotency-conflict", existing: idempotencyMatch };
	}

	return { kind: "new" };
}

function validateOperationSemantics(
	request: SignedOperationRequestV1,
	options: OperationRequestValidationOptions,
): ContractValidationIssue[] {
	const issues: ContractValidationIssue[] = [];
	findInvalidUnicodePaths(request).forEach((path) => {
		issues.push(validationIssue(path, "contains invalid Unicode", "iJsonUnicode"));
	});
	validateRequestTimes(request, issues);
	if (options.expectedBladeNodeId && request.target.bladeNodeId !== options.expectedBladeNodeId) {
		issues.push(
			validationIssue(
				"/target/bladeNodeId",
				"does not match the receiving Blade node",
				"requestAudience",
			),
		);
	}
	validateOperation(request, options, issues);

	const expectedIntentDigest = computeOperationIntentDigestV1(request);
	if (request.policyDecisionClaim.evaluatedIntentDigest !== expectedIntentDigest) {
		issues.push(
			validationIssue(
				"/policyDecisionClaim/evaluatedIntentDigest",
				"does not match the canonical operation intent",
				"policyIntentDigest",
			),
		);
	}

	const expectedRequestDigest = computeOperationRequestDigestV1(request);
	if (request.integrity.requestDigest !== expectedRequestDigest) {
		issues.push(
			validationIssue(
				"/integrity/requestDigest",
				"does not match the canonical signed request",
				"requestDigest",
			),
		);
	}

	return issues;
}

function validateRequestTimes(
	request: SignedOperationRequestV1,
	issues: ContractValidationIssue[],
): void {
	const timestamps: Array<[string, string]> = [
		["/issuedAt", request.issuedAt],
		["/notBefore", request.notBefore],
		["/expiresAt", request.expiresAt],
		["/authorization/validUntil", request.authorization.validUntil],
		["/scopePolicy/validUntil", request.scopePolicy.validUntil],
		["/policyDecisionClaim/evaluatedAt", request.policyDecisionClaim.evaluatedAt],
		["/policyDecisionClaim/validUntil", request.policyDecisionClaim.validUntil],
	];
	for (const [path, timestamp] of timestamps) {
		if (!canonicalTimestampPattern.test(timestamp)) {
			issues.push(
				validationIssue(
					path,
					"must use canonical UTC with exactly millisecond precision",
					"canonicalTimestamp",
				),
			);
		}
	}

	const issuedAt = Date.parse(request.issuedAt);
	const notBefore = Date.parse(request.notBefore);
	const expiresAt = Date.parse(request.expiresAt);
	const policyEvaluatedAt = Date.parse(request.policyDecisionClaim.evaluatedAt);

	if (!(policyEvaluatedAt <= issuedAt && issuedAt <= notBefore && notBefore <= expiresAt)) {
		issues.push(
			validationIssue(
				"/",
				"timestamps must satisfy policyEvaluatedAt <= issuedAt <= notBefore <= expiresAt",
				"requestTimeOrder",
			),
		);
	}
	if (expiresAt - issuedAt > MAX_OPERATION_REQUEST_LIFETIME_MS) {
		issues.push(
			validationIssue(
				"/expiresAt",
				"request lifetime must not exceed five minutes",
				"requestLifetime",
			),
		);
	}
	if (
		expiresAt > Date.parse(request.scopePolicy.validUntil) ||
		expiresAt > Date.parse(request.policyDecisionClaim.validUntil)
	) {
		issues.push(
			validationIssue(
				"/expiresAt",
				"request cannot outlive its scope or policy decision",
				"policyValidity",
			),
		);
	}
	if (
		request.operation.kind !== "lab.destroy" &&
		expiresAt > Date.parse(request.authorization.validUntil)
	) {
		issues.push(
			validationIssue(
				"/expiresAt",
				"request cannot outlive its engagement authorization",
				"authorizationValidity",
			),
		);
	}
}

function validateOperation(
	request: SignedOperationRequestV1,
	options: OperationRequestValidationOptions,
	issues: ContractValidationIssue[],
): void {
	if (request.operation.kind === "lab.up") {
		const { labSpec } = request.operation;
		if (request.operation.labSpecDigest !== computeLabSpecDigestV1(labSpec)) {
			issues.push(
				validationIssue(
					"/operation/labSpecDigest",
					"does not match the embedded LabSpec",
					"labSpecDigest",
				),
			);
		}
		if (Date.parse(request.expiresAt) > Date.parse(labSpec.expiresAt)) {
			issues.push(
				validationIssue(
					"/expiresAt",
					"lab.up request cannot remain valid after the lab itself expires",
					"labExpiry",
				),
			);
		}

		const matches: Array<[boolean, string, string]> = [
			[labSpec.labId === request.target.labId, "/operation/labSpec/labId", "target lab ID"],
			[
				labSpec.engagement.engagementId === request.authorization.engagementId,
				"/operation/labSpec/engagement/engagementId",
				"engagement ID",
			],
			[
				labSpec.engagement.authorizationId === request.authorization.authorizationId,
				"/operation/labSpec/engagement/authorizationId",
				"authorization ID",
			],
			[
				labSpec.requestedBy.actorId === request.actor.actorId,
				"/operation/labSpec/requestedBy/actorId",
				"actor ID",
			],
			[
				labSpec.idempotencyKey === request.idempotencyKey,
				"/operation/labSpec/idempotencyKey",
				"idempotency key",
			],
			[
				Date.parse(labSpec.engagement.authorizationExpiresAt) ===
					Date.parse(request.authorization.validUntil),
				"/operation/labSpec/engagement/authorizationExpiresAt",
				"authorization expiry",
			],
		];
		for (const [isMatch, path, field] of matches) {
			if (!isMatch) {
				issues.push(
					validationIssue(path, `must match the signed request ${field}`, "requestBinding"),
				);
			}
		}

		const labSpecResult = validateLabSpecV1(labSpec, { now: new Date(request.issuedAt) });
		if (!labSpecResult.valid) {
			labSpecResult.issues.forEach((issue) => {
				issues.push(
					validationIssue(
						`/operation/labSpec${issue.path === "/" ? "" : issue.path}`,
						issue.message,
						`labSpec.${issue.keyword}`,
					),
				);
			});
		}

		if (options.supportedRuntimes) {
			labSpec.nodes.forEach((node, index) => {
				if (!options.supportedRuntimes!.has(node.runtime)) {
					issues.push(
						validationIssue(
							`/operation/labSpec/nodes/${index}/runtime`,
							`runtime '${node.runtime}' is not supported by this Blade node`,
							"nodeCapability",
						),
					);
				}
			});
		}
	}

	if (
		request.operation.kind === "lab.reset" &&
		BigInt(request.operation.expectedGeneration) > UINT64_MAX
	) {
		issues.push(
			validationIssue(
				"/operation/expectedGeneration",
				"must fit an unsigned 64-bit integer",
				"uint64",
			),
		);
	}
}
