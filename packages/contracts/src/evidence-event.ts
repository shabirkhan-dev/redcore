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
import {
	compileContractSchema,
	type ContractValidationIssue,
	type ContractValidationResult,
	formatSchemaErrors,
	validationIssue,
} from "./validation.js";

export const EVIDENCE_EVENT_V1 = "redcore.blade/evidence-event/v1" as const;
export const EVIDENCE_SIGNATURE_DOMAIN = "REDCORE_BLADE_EVIDENCE_EVENT_V1" as const;

export type EvidenceTrustLevel =
	| "host-observed"
	| "guest-reported"
	| "operator-generated"
	| "imported"
	| "ai-derived";
export type EvidenceSensitivity = "public" | "internal" | "confidential" | "restricted" | "secret";
export type EvidenceKind =
	| "tool-input"
	| "stdout"
	| "stderr"
	| "produced-file"
	| "packet-capture"
	| "runtime-metadata";

export interface VersionedComponent {
	name: string;
	version: string;
	digest: Sha256Digest;
}

export type ExecutionExitStatus =
	| { kind: "exited"; code: number }
	| { kind: "signaled"; signal: number }
	| { kind: "timed-out" }
	| { kind: "cancelled" }
	| { kind: "failed-to-start"; reasonCode: string };

export interface EvidenceReference<K extends EvidenceKind = EvidenceKind> {
	objectId: string;
	kind: K;
	storageUri: string;
	mediaType: string;
	sizeBytes: number;
	digest: Sha256Digest;
	trustLevel: EvidenceTrustLevel;
	sensitivity: EvidenceSensitivity;
	representation: "raw" | "redacted";
	derivedFromDigest: Sha256Digest | null;
	capturedAt: string;
}

export type CaptureSet<K extends EvidenceKind> =
	| {
			status: "captured";
			objects: EvidenceReference<K>[];
			reasonCode: null;
	  }
	| {
			status: "truncated";
			objects: EvidenceReference<K>[];
			reasonCode: string;
	  }
	| {
			status: "failed" | "not-produced";
			objects: [];
			reasonCode: string;
	  };

export interface EvidenceEventV1 {
	schemaVersion: typeof EVIDENCE_EVENT_V1;
	eventId: string;
	eventType: "run.completed";
	run: {
		runId: string;
		requestId: string;
		idempotencyKey: string;
		operationExpiresAt: string;
	};
	context: {
		engagementId: string;
		authorizationId: string;
		labId: string;
		bladeNodeId: string;
		labNodeName: string;
		actor: {
			actorId: string;
			actorType: "human" | "service" | "ai";
		};
		scopePolicy: {
			scopePolicyId: string;
			version: number;
			digest: Sha256Digest;
		};
		policyDecision: {
			decisionId: string;
			outcome: "allowed" | "allowed-with-approval";
			policyVersion: string;
			policyDigest: Sha256Digest;
			evaluatedAt: string;
			approvalId: string | null;
		};
	};
	execution: {
		hostStartedAt: string;
		hostCompletedAt: string;
		hostRecordedAt: string;
		guestTimeStatus: "reported-untrusted" | "unavailable";
		guestStartedAt: string | null;
		guestCompletedAt: string | null;
		guestTimeReasonCode: string | null;
		tool: {
			name: string;
			version: string;
			adapter: VersionedComponent | null;
			image: VersionedComponent;
			toolPacks: VersionedComponent[];
		};
		exitStatus: ExecutionExitStatus;
	};
	journal: {
		streamId: string;
		bootId: string;
		sequence: string;
		previousEventDigest: Sha256Digest | null;
	};
	evidence: {
		completeness: "complete" | "partial";
		sensitivity: EvidenceSensitivity;
		inputs: CaptureSet<"tool-input">;
		stdout: CaptureSet<"stdout">;
		stderr: CaptureSet<"stderr">;
		producedFiles: CaptureSet<"produced-file">;
		packetCaptures: CaptureSet<"packet-capture">;
		runtimeMetadata: CaptureSet<"runtime-metadata">;
	};
	integrity: {
		canonicalization: "RFC8785-JCS";
		digestAlgorithm: "sha256";
		signatureDomain: typeof EVIDENCE_SIGNATURE_DOMAIN;
		eventDigest: Sha256Digest;
		signature: {
			algorithm: "ed25519";
			keyId: string;
			value: string;
		};
	};
}

const validateStructure = compileContractSchema<EvidenceEventV1>(
	"evidence-event.v1.schema.json",
	import.meta.url,
);
const UINT64_MAX = 18_446_744_073_709_551_615n;
const sensitivityRank: Record<EvidenceSensitivity, number> = {
	public: 0,
	internal: 1,
	confidential: 2,
	restricted: 3,
	secret: 4,
};

export function validateEvidenceEventV1(
	value: unknown,
): ContractValidationResult<DeepReadonly<EvidenceEventV1>> {
	if (!validateStructure(value)) {
		return {
			valid: false,
			issues: formatSchemaErrors(validateStructure.errors),
		};
	}

	const semanticIssues = validateEvidenceSemantics(value);
	if (semanticIssues.length > 0) {
		return { valid: false, issues: semanticIssues };
	}

	return {
		valid: true,
		value: deepFreezeClone(value),
	};
}

export function computeEvidenceEventDigestV1(event: DeepReadonly<EvidenceEventV1>): Sha256Digest {
	return computeCanonicalSha256(unsignedEvent(event));
}

export function verifyEvidenceEventSignatureV1(
	event: DeepReadonly<EvidenceEventV1>,
	publicKey: KeyLike,
): boolean {
	if (
		event.integrity.canonicalization !== "RFC8785-JCS" ||
		event.integrity.digestAlgorithm !== "sha256" ||
		event.integrity.signatureDomain !== EVIDENCE_SIGNATURE_DOMAIN ||
		event.integrity.signature.algorithm !== "ed25519" ||
		computeEvidenceEventDigestV1(event) !== event.integrity.eventDigest
	) {
		return false;
	}

	return verifyDomainSeparatedEd25519(
		EVIDENCE_SIGNATURE_DOMAIN,
		event.integrity.eventDigest,
		event.integrity.signature.value,
		publicKey,
	);
}

export function createEvidenceEventSignaturePayloadV1(
	event: DeepReadonly<EvidenceEventV1>,
): Uint8Array {
	return createDomainSeparatedSignaturePayload(
		EVIDENCE_SIGNATURE_DOMAIN,
		event.integrity.eventDigest,
	);
}

function unsignedEvent(event: DeepReadonly<EvidenceEventV1>): unknown {
	const { eventDigest: _eventDigest, signature, ...integrityMetadata } = event.integrity;
	const { value: _signatureValue, ...signatureMetadata } = signature;

	return {
		...event,
		integrity: {
			...integrityMetadata,
			signature: signatureMetadata,
		},
	};
}

function validateEvidenceSemantics(event: EvidenceEventV1): ContractValidationIssue[] {
	const issues: ContractValidationIssue[] = [];
	findInvalidUnicodePaths(event).forEach((path) => {
		issues.push(validationIssue(path, "contains invalid Unicode", "iJsonUnicode"));
	});
	validateTimestamps(event, issues);
	validateJournal(event, issues);
	validateCaptures(event, issues);

	const expectedDigest = computeEvidenceEventDigestV1(event);
	if (event.integrity.eventDigest !== expectedDigest) {
		issues.push(
			validationIssue(
				"/integrity/eventDigest",
				"does not match the canonical event payload",
				"eventDigest",
			),
		);
	}

	return issues;
}

function validateTimestamps(event: EvidenceEventV1, issues: ContractValidationIssue[]): void {
	const timestampFields: Array<[string, string | null]> = [
		["/run/operationExpiresAt", event.run.operationExpiresAt],
		["/context/policyDecision/evaluatedAt", event.context.policyDecision.evaluatedAt],
		["/execution/hostStartedAt", event.execution.hostStartedAt],
		["/execution/hostCompletedAt", event.execution.hostCompletedAt],
		["/execution/hostRecordedAt", event.execution.hostRecordedAt],
		["/execution/guestStartedAt", event.execution.guestStartedAt],
		["/execution/guestCompletedAt", event.execution.guestCompletedAt],
	];

	for (const [path, timestamp] of timestampFields) {
		if (timestamp !== null && !canonicalTimestampPattern.test(timestamp)) {
			issues.push(
				validationIssue(
					path,
					"must use canonical UTC with exactly millisecond precision",
					"canonicalTimestamp",
				),
			);
		}
	}

	const policyTime = Date.parse(event.context.policyDecision.evaluatedAt);
	const startedAt = Date.parse(event.execution.hostStartedAt);
	const completedAt = Date.parse(event.execution.hostCompletedAt);
	const recordedAt = Date.parse(event.execution.hostRecordedAt);
	const operationExpiresAt = Date.parse(event.run.operationExpiresAt);

	if (policyTime > startedAt) {
		issues.push(
			validationIssue(
				"/context/policyDecision/evaluatedAt",
				"policy decision must precede execution",
				"authorizationOrder",
			),
		);
	}
	if (startedAt > operationExpiresAt) {
		issues.push(
			validationIssue(
				"/execution/hostStartedAt",
				"execution must start before the operation expires",
				"authorizationWindow",
			),
		);
	}
	if (startedAt > completedAt || completedAt > recordedAt) {
		issues.push(
			validationIssue(
				"/execution",
				"host timestamps must satisfy startedAt <= completedAt <= recordedAt",
				"hostTimeOrder",
			),
		);
	}
}

function validateJournal(event: EvidenceEventV1, issues: ContractValidationIssue[]): void {
	const sequence = BigInt(event.journal.sequence);
	if (sequence > UINT64_MAX) {
		issues.push(
			validationIssue("/journal/sequence", "must fit an unsigned 64-bit integer", "uint64"),
		);
	}

	if (sequence === 0n && event.journal.previousEventDigest !== null) {
		issues.push(
			validationIssue(
				"/journal/previousEventDigest",
				"must be null for the first event in a journal stream",
				"journalGenesis",
			),
		);
	}
	if (sequence > 0n && event.journal.previousEventDigest === null) {
		issues.push(
			validationIssue(
				"/journal/previousEventDigest",
				"is required after the first event in a journal stream",
				"journalChain",
			),
		);
	}
}

function validateCaptures(event: EvidenceEventV1, issues: ContractValidationIssue[]): void {
	const captures: Array<{
		path: string;
		expectedKind: EvidenceKind;
		capture: CaptureSet<EvidenceKind>;
		isRequired: boolean;
		requiresSingleObject: boolean;
	}> = [
		{
			path: "/evidence/inputs",
			expectedKind: "tool-input",
			capture: event.evidence.inputs,
			isRequired: true,
			requiresSingleObject: false,
		},
		{
			path: "/evidence/stdout",
			expectedKind: "stdout",
			capture: event.evidence.stdout,
			isRequired: true,
			requiresSingleObject: true,
		},
		{
			path: "/evidence/stderr",
			expectedKind: "stderr",
			capture: event.evidence.stderr,
			isRequired: true,
			requiresSingleObject: true,
		},
		{
			path: "/evidence/producedFiles",
			expectedKind: "produced-file",
			capture: event.evidence.producedFiles,
			isRequired: false,
			requiresSingleObject: false,
		},
		{
			path: "/evidence/packetCaptures",
			expectedKind: "packet-capture",
			capture: event.evidence.packetCaptures,
			isRequired: false,
			requiresSingleObject: false,
		},
		{
			path: "/evidence/runtimeMetadata",
			expectedKind: "runtime-metadata",
			capture: event.evidence.runtimeMetadata,
			isRequired: true,
			requiresSingleObject: true,
		},
	];
	const objectIds = new Set<string>();
	let highestSensitivity = 0;
	let hasPartialCapture = false;

	for (const { path, expectedKind, capture, isRequired, requiresSingleObject } of captures) {
		if (isRequired && capture.status === "not-produced") {
			issues.push(
				validationIssue(
					`${path}/status`,
					"required evidence channels cannot be silently omitted",
					"requiredCapture",
				),
			);
		}
		if (requiresSingleObject && capture.objects.length > 1) {
			issues.push(
				validationIssue(
					`${path}/objects`,
					"must contain exactly one evidence object when captured",
					"captureCardinality",
				),
			);
		}
		if (capture.status === "truncated" || capture.status === "failed") {
			hasPartialCapture = true;
		}

		for (const [index, reference] of capture.objects.entries()) {
			const objectPath = `${path}/objects/${index}`;
			if (reference.kind !== expectedKind) {
				issues.push(
					validationIssue(
						`${objectPath}/kind`,
						`must be '${expectedKind}' for this evidence channel`,
						"evidenceKind",
					),
				);
			}
			if (objectIds.has(reference.objectId)) {
				issues.push(
					validationIssue(
						`${objectPath}/objectId`,
						"evidence object IDs must be unique within an event",
						"uniqueObjectId",
					),
				);
			}
			objectIds.add(reference.objectId);

			if (reference.representation === "raw" && reference.derivedFromDigest !== null) {
				issues.push(
					validationIssue(
						`${objectPath}/derivedFromDigest`,
						"raw evidence cannot claim a source digest",
						"rawEvidence",
					),
				);
			}
			if (reference.representation === "redacted") {
				if (reference.derivedFromDigest === null) {
					issues.push(
						validationIssue(
							`${objectPath}/derivedFromDigest`,
							"redacted evidence must reference its immutable source digest",
							"derivedEvidence",
						),
					);
				} else if (reference.derivedFromDigest === reference.digest) {
					issues.push(
						validationIssue(
							`${objectPath}/derivedFromDigest`,
							"redacted evidence must have different bytes from its source",
							"derivedEvidence",
						),
					);
				}
			}
			if (reference.trustLevel === "ai-derived" && reference.representation === "raw") {
				issues.push(
					validationIssue(
						`${objectPath}/representation`,
						"AI-derived content cannot be classified as raw evidence",
						"aiEvidenceBoundary",
					),
				);
			}
			if (reference.kind === "packet-capture" && reference.trustLevel !== "host-observed") {
				issues.push(
					validationIssue(
						`${objectPath}/trustLevel`,
						"Blade run packet captures must be host-observed",
						"packetCaptureTrust",
					),
				);
			}
			if (reference.kind !== "tool-input") {
				const capturedAt = Date.parse(reference.capturedAt);
				if (
					capturedAt < Date.parse(event.execution.hostStartedAt) ||
					capturedAt > Date.parse(event.execution.hostRecordedAt)
				) {
					issues.push(
						validationIssue(
							`${objectPath}/capturedAt`,
							"must fall within the host execution and recording window",
							"captureTime",
						),
					);
				}
			}
			if (!canonicalTimestampPattern.test(reference.capturedAt)) {
				issues.push(
					validationIssue(
						`${objectPath}/capturedAt`,
						"must use canonical UTC with exactly millisecond precision",
						"canonicalTimestamp",
					),
				);
			}

			highestSensitivity = Math.max(highestSensitivity, sensitivityRank[reference.sensitivity]);
		}
	}

	if (event.evidence.completeness === "complete" && hasPartialCapture) {
		issues.push(
			validationIssue(
				"/evidence/completeness",
				"cannot be complete when a channel is truncated or failed",
				"captureCompleteness",
			),
		);
	}
	if (event.evidence.completeness === "partial" && !hasPartialCapture) {
		issues.push(
			validationIssue(
				"/evidence/completeness",
				"must identify a truncated or failed channel when marked partial",
				"captureCompleteness",
			),
		);
	}
	if (sensitivityRank[event.evidence.sensitivity] < highestSensitivity) {
		issues.push(
			validationIssue(
				"/evidence/sensitivity",
				"event sensitivity cannot be lower than a referenced evidence object",
				"sensitivityFloor",
			),
		);
	}

	const packNames = new Set<string>();
	event.execution.tool.toolPacks.forEach((pack, index) => {
		if (packNames.has(pack.name)) {
			issues.push(
				validationIssue(
					`/execution/tool/toolPacks/${index}/name`,
					"tool-pack names must be unique within an execution",
					"uniqueToolPack",
				),
			);
		}
		packNames.add(pack.name);
	});
}
