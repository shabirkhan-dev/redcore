import {
	type BladefileLockV1,
	BLADEFILE_LOCK_SIGNATURE_DOMAIN,
	BLADEFILE_LOCK_V1,
	type BladefileV1,
	BLADEFILE_V1,
	computeBladefileDigestV1,
	computeBladefileLockDigestV1,
	computeEvidenceEventDigestV1,
	type EvidenceEventV1,
	type EvidenceKind,
	type EvidenceReference,
	EVIDENCE_EVENT_V1,
	EVIDENCE_SIGNATURE_DOMAIN,
	computeLabSpecDigestV1,
	computeOperationIntentDigestV1,
	computeOperationRequestDigestV1,
	type LabSpecV1,
	LAB_SPEC_V1,
	OPERATION_REQUEST_SIGNATURE_DOMAIN,
	type SignedOperationRequestV1,
	SIGNED_OPERATION_REQUEST_V1,
} from "../src/index.js";

const evidenceObjectIds = {
	input: "02aa6bb7-5dd8-49c6-a805-24dc9198be7c",
	stdout: "fd23d605-d8ed-4fe7-a3a7-8aa86cfedd11",
	stderr: "89617569-b665-4c16-a8f6-fd2d0cf6228b",
	packetCapture: "3766b01a-2bde-4935-ad1a-4da1af7db0d8",
	runtimeMetadata: "e7f7fe5f-2f27-40bb-a059-a30baa59ea87",
} as const;

export function createValidBladefile(): BladefileV1 {
	return {
		schemaVersion: BLADEFILE_V1,
		artifact: {
			kind: "environment-image",
			name: "blade-operator",
			version: "1.0.0",
		},
		target: {
			os: "linux",
			architecture: "x86_64",
			format: "oci-image",
		},
		source: {
			distribution: "archlinux",
			snapshot: "2030-01-01",
			repositories: ["core", "extra"],
		},
		packages: ["base", "ca-certificates", "curl", "openssh"],
	};
}

export function createValidBladefileLock(bladefile = createValidBladefile()): BladefileLockV1 {
	const lock: BladefileLockV1 = {
		schemaVersion: BLADEFILE_LOCK_V1,
		bladefile: {
			schemaVersion: BLADEFILE_V1,
			digest: computeBladefileDigestV1(bladefile),
		},
		artifact: structuredClone(bladefile.artifact),
		target: structuredClone(bladefile.target),
		source: {
			distribution: "archlinux",
			snapshot: bladefile.source.snapshot,
			keyring: signedArtifact(
				"https://archive.archlinux.org/packages/a/archlinux-keyring/archlinux-keyring-20300101-1-any.pkg.tar.zst",
				"a",
				"b",
			),
			repositories: [
				{
					name: "core",
					database: {
						reference:
							"https://archive.archlinux.org/repos/2030/01/01/core/os/x86_64/core.db.tar.gz",
						digest: sha256("c"),
						sizeBytes: 1048576,
					},
				},
				{
					name: "extra",
					database: {
						reference:
							"https://archive.archlinux.org/repos/2030/01/01/extra/os/x86_64/extra.db.tar.gz",
						digest: sha256("d"),
						sizeBytes: 2097152,
					},
				},
			],
		},
		packages: [
			lockedPackage("base", "3-2", "core", "e", "f"),
			lockedPackage("ca-certificates", "20281109-1", "core", "0", "1"),
			lockedPackage("curl", "8.12.1-1", "core", "2", "3"),
			lockedPackage("glibc", "2.41+r32+g0a7c7a3e283e-1", "core", "4", "5"),
			lockedPackage("openssh", "9.9p2-1", "extra", "6", "7"),
		],
		integrity: {
			canonicalization: "RFC8785-JCS",
			digestAlgorithm: "sha256",
			signatureDomain: BLADEFILE_LOCK_SIGNATURE_DOMAIN,
			lockDigest: sha256("0"),
			signature: {
				algorithm: "ed25519",
				signerRole: "builder",
				keyId: "blade-builder/release/key/1",
				value: "A".repeat(86),
			},
		},
	};

	lock.integrity.lockDigest = computeBladefileLockDigestV1(lock);
	return lock;
}

export function createValidLabSpec(): LabSpecV1 {
	return {
		schemaVersion: LAB_SPEC_V1,
		labId: "25a9ea56-a121-4d43-9a0d-b3c49af5c8ac",
		engagement: {
			engagementId: "e035158a-201c-49f2-bbc6-b0f2d6609ceb",
			authorizationId: "ac8d5ed4-f9c8-4af9-8c30-050e21f97473",
			authorizationExpiresAt: "2030-01-02T00:00:00Z",
		},
		requestedBy: {
			actorId: "51a51824-9dc0-4141-b185-58d35f481f6c",
		},
		idempotencyKey: "lab-create-25a9ea56-a121-4d43-9a0d-b3c49af5c8ac",
		expiresAt: "2030-01-01T04:00:00Z",
		nodes: [
			{
				name: "operator",
				role: "operator",
				runtime: "libvirt-vm",
				image: {
					reference: "registry.example.test/redcore/operator:1.0.0",
					digest: `sha256:${"a".repeat(64)}`,
				},
				toolPacks: [
					{
						reference: "registry.example.test/redcore/blade-pack-network:1.0.0",
						digest: `sha256:${"b".repeat(64)}`,
					},
				],
				networks: ["lab-net"],
				resources: {
					cpuCount: 2,
					memoryMiB: 2048,
					workspaceMiB: 4096,
				},
			},
			{
				name: "target",
				role: "target",
				runtime: "rootless-container",
				image: {
					reference: "registry.example.test/redcore/target:1.0.0",
					digest: `sha256:${"c".repeat(64)}`,
				},
				toolPacks: [],
				networks: ["lab-net"],
				resources: {
					cpuCount: 1,
					memoryMiB: 512,
					workspaceMiB: 256,
				},
			},
		],
		networks: [
			{
				name: "lab-net",
				ipv4Cidr: "10.44.0.0/24",
				internetAccess: "denied",
				hostPacketCapture: true,
			},
		],
		networkPolicy: {
			defaultDeny: true,
			rules: [
				{
					fromNode: "operator",
					toNode: "target",
					protocol: "tcp",
					ports: [{ from: 80, to: 80 }],
				},
			],
		},
	};
}

export function createValidEvidenceEvent(): EvidenceEventV1 {
	const event: EvidenceEventV1 = {
		schemaVersion: EVIDENCE_EVENT_V1,
		eventId: "49bbb5b1-6551-4276-b46b-f563de1d9580",
		eventType: "run.completed",
		run: {
			runId: "fe4663d1-9bf1-4fc4-95f4-1dc44dc1aba7",
			requestId: "30eddf2e-2658-48ed-89e1-76626c3b7da2",
			idempotencyKey: "run-fe4663d1-9bf1-4fc4-95f4-1dc44dc1aba7",
			operationExpiresAt: "2030-01-01T04:00:00.000Z",
		},
		context: {
			engagementId: "e035158a-201c-49f2-bbc6-b0f2d6609ceb",
			authorizationId: "ac8d5ed4-f9c8-4af9-8c30-050e21f97473",
			labId: "25a9ea56-a121-4d43-9a0d-b3c49af5c8ac",
			bladeNodeId: "8887b39b-3a01-4709-a42e-831e2bc2d339",
			labNodeName: "operator",
			actor: {
				actorId: "51a51824-9dc0-4141-b185-58d35f481f6c",
				actorType: "human",
			},
			scopePolicy: {
				scopePolicyId: "2166bf76-d93a-4fdc-8092-f0bedda2fd95",
				version: 1,
				digest: sha256("1"),
			},
			policyDecision: {
				decisionId: "5b9de2ea-bf15-4168-baf3-0b4794277fa5",
				outcome: "allowed",
				policyVersion: "1.0.0",
				policyDigest: sha256("2"),
				evaluatedAt: "2030-01-01T00:59:58.000Z",
				approvalId: null,
			},
		},
		execution: {
			hostStartedAt: "2030-01-01T01:00:00.000Z",
			hostCompletedAt: "2030-01-01T01:05:00.000Z",
			hostRecordedAt: "2030-01-01T01:05:01.000Z",
			guestTimeStatus: "reported-untrusted",
			guestStartedAt: "2030-01-01T01:00:01.000Z",
			guestCompletedAt: "2030-01-01T01:04:59.000Z",
			guestTimeReasonCode: null,
			tool: {
				name: "nmap",
				version: "7.98",
				adapter: {
					name: "nmap-service-discovery",
					version: "1.0.0",
					digest: sha256("3"),
				},
				image: {
					name: "blade-operator",
					version: "1.0.0",
					digest: sha256("4"),
				},
				toolPacks: [
					{
						name: "blade-pack-network",
						version: "1.0.0",
						digest: sha256("5"),
					},
				],
			},
			exitStatus: {
				kind: "exited",
				code: 0,
			},
		},
		journal: {
			streamId: "a5d26085-cb7a-4604-a7a6-2043fc3ec94b",
			bootId: "a4ae20e2-01a5-4ef8-a181-4f2aff585b41",
			sequence: "1",
			previousEventDigest: sha256("6"),
		},
		evidence: {
			completeness: "complete",
			sensitivity: "restricted",
			inputs: {
				status: "captured",
				objects: [
					createEvidenceReference("tool-input", evidenceObjectIds.input, "7", {
						mediaType: "application/json",
						sensitivity: "confidential",
						capturedAt: "2030-01-01T00:59:59.000Z",
					}),
				],
				reasonCode: null,
			},
			stdout: {
				status: "captured",
				objects: [createEvidenceReference("stdout", evidenceObjectIds.stdout, "8")],
				reasonCode: null,
			},
			stderr: {
				status: "captured",
				objects: [
					createEvidenceReference("stderr", evidenceObjectIds.stderr, "9", {
						sizeBytes: 0,
					}),
				],
				reasonCode: null,
			},
			producedFiles: {
				status: "not-produced",
				objects: [],
				reasonCode: "none-produced",
			},
			packetCaptures: {
				status: "captured",
				objects: [
					createEvidenceReference("packet-capture", evidenceObjectIds.packetCapture, "a", {
						mediaType: "application/vnd.tcpdump.pcap",
						sizeBytes: 8192,
						trustLevel: "host-observed",
						sensitivity: "restricted",
					}),
				],
				reasonCode: null,
			},
			runtimeMetadata: {
				status: "captured",
				objects: [
					createEvidenceReference("runtime-metadata", evidenceObjectIds.runtimeMetadata, "b", {
						mediaType: "application/json",
						trustLevel: "host-observed",
					}),
				],
				reasonCode: null,
			},
		},
		integrity: {
			canonicalization: "RFC8785-JCS",
			digestAlgorithm: "sha256",
			signatureDomain: EVIDENCE_SIGNATURE_DOMAIN,
			eventDigest: sha256("0"),
			signature: {
				algorithm: "ed25519",
				keyId: "blade-node/8887b39b-3a01-4709-a42e-831e2bc2d339/key/1",
				value: "A".repeat(86),
			},
		},
	};

	event.integrity.eventDigest = computeEvidenceEventDigestV1(event);
	return event;
}

export function createValidOperationRequest(): SignedOperationRequestV1 {
	const labSpec = createValidLabSpec();
	const request: SignedOperationRequestV1 = {
		schemaVersion: SIGNED_OPERATION_REQUEST_V1,
		requestId: "30eddf2e-2658-48ed-89e1-76626c3b7da2",
		idempotencyKey: labSpec.idempotencyKey,
		issuedAt: "2030-01-01T00:00:00.000Z",
		notBefore: "2030-01-01T00:00:00.000Z",
		expiresAt: "2030-01-01T00:04:00.000Z",
		target: {
			bladeNodeId: "8887b39b-3a01-4709-a42e-831e2bc2d339",
			labId: labSpec.labId,
		},
		actor: {
			actorId: labSpec.requestedBy.actorId,
			actorType: "human",
		},
		authorization: {
			engagementId: labSpec.engagement.engagementId,
			authorizationId: labSpec.engagement.authorizationId,
			version: 1,
			digest: sha256("c"),
			validUntil: "2030-01-02T00:00:00.000Z",
		},
		scopePolicy: {
			scopePolicyId: "2166bf76-d93a-4fdc-8092-f0bedda2fd95",
			version: 1,
			digest: sha256("d"),
			validUntil: "2030-01-01T00:10:00.000Z",
		},
		policyDecisionClaim: {
			decisionId: "5b9de2ea-bf15-4168-baf3-0b4794277fa5",
			outcome: "allowed",
			policyVersion: "1.0.0",
			policyDigest: sha256("e"),
			evaluatedAt: "2029-12-31T23:59:59.000Z",
			validUntil: "2030-01-01T00:05:00.000Z",
			evaluatedIntentDigest: sha256("0"),
			approvalId: null,
		},
		operation: {
			kind: "lab.up",
			labSpecDigest: computeLabSpecDigestV1(labSpec),
			labSpec,
		},
		integrity: {
			canonicalization: "RFC8785-JCS",
			digestAlgorithm: "sha256",
			signatureDomain: OPERATION_REQUEST_SIGNATURE_DOMAIN,
			requestDigest: sha256("0"),
			signature: {
				algorithm: "ed25519",
				signerRole: "actor",
				keyId: "actor/51a51824-9dc0-4141-b185-58d35f481f6c/key/1",
				value: "A".repeat(86),
			},
		},
	};

	request.policyDecisionClaim.evaluatedIntentDigest = computeOperationIntentDigestV1(request);
	request.integrity.requestDigest = computeOperationRequestDigestV1(request);
	return request;
}

function createEvidenceReference<K extends EvidenceKind>(
	kind: K,
	objectId: string,
	digestCharacter: string,
	overrides: Partial<EvidenceReference<K>> = {},
): EvidenceReference<K> {
	return {
		objectId,
		kind,
		storageUri: `blade-spool://evidence/${objectId}`,
		mediaType: "text/plain",
		sizeBytes: 256,
		digest: sha256(digestCharacter),
		trustLevel: "guest-reported",
		sensitivity: "internal",
		representation: "raw",
		derivedFromDigest: null,
		capturedAt: "2030-01-01T01:05:00.000Z",
		...overrides,
	};
}

function signedArtifact(
	reference: string,
	digestCharacter: string,
	signatureDigestCharacter: string,
) {
	return {
		reference,
		digest: sha256(digestCharacter),
		sizeBytes: 8388608,
		signature: {
			algorithm: "openpgp",
			reference: `${reference}.sig`,
			digest: sha256(signatureDigestCharacter),
			sizeBytes: 512,
			signerFingerprint: "F".repeat(40),
		},
	} as const;
}

function lockedPackage(
	name: string,
	version: string,
	repository: "core" | "extra" | "multilib",
	digestCharacter: string,
	signatureDigestCharacter: string,
) {
	const reference = `https://archive.archlinux.org/packages/${name[0]}/${name}/${name}-${version}-x86_64.pkg.tar.zst`;
	return {
		name,
		version,
		architecture: "x86_64" as const,
		repository,
		archive: signedArtifact(reference, digestCharacter, signatureDigestCharacter),
	};
}

function sha256(character: string): `sha256:${string}` {
	return `sha256:${character.repeat(64)}`;
}
