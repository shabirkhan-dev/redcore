import { type KeyLike } from "node:crypto";

import {
	BLADEFILE_V1,
	type BladeArtifactV1,
	type BladefileV1,
	type BladeRepositoryNameV1,
	type BladeTargetV1,
	computeBladefileDigestV1,
	validateBladefileV1,
} from "./bladefile.js";
import {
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

export const BLADEFILE_LOCK_V1 = "redcore.blade/bladefile-lock/v1" as const;
export const BLADEFILE_LOCK_SIGNATURE_DOMAIN = "REDCORE_BLADE_BLADEFILE_LOCK_V1" as const;

export interface LockedArtifactReferenceV1 {
	reference: string;
	digest: Sha256Digest;
	sizeBytes: number;
}

export interface LockedDetachedSignatureV1 extends LockedArtifactReferenceV1 {
	algorithm: "openpgp";
	signerFingerprint: string;
}

export interface LockedSignedArtifactReferenceV1 extends LockedArtifactReferenceV1 {
	signature: LockedDetachedSignatureV1;
}

export interface LockedBladeRepositoryV1 {
	name: BladeRepositoryNameV1;
	database: LockedArtifactReferenceV1;
}

export interface LockedBladePackageV1 {
	name: string;
	version: string;
	architecture: "x86_64" | "any";
	repository: BladeRepositoryNameV1;
	archive: LockedSignedArtifactReferenceV1;
}

export interface BladefileLockV1 {
	schemaVersion: typeof BLADEFILE_LOCK_V1;
	bladefile: {
		schemaVersion: typeof BLADEFILE_V1;
		digest: Sha256Digest;
	};
	artifact: BladeArtifactV1;
	target: BladeTargetV1;
	source: {
		distribution: "archlinux";
		snapshot: string;
		keyring: LockedSignedArtifactReferenceV1;
		repositories: LockedBladeRepositoryV1[];
	};
	packages: LockedBladePackageV1[];
	integrity: {
		canonicalization: "RFC8785-JCS";
		digestAlgorithm: "sha256";
		signatureDomain: typeof BLADEFILE_LOCK_SIGNATURE_DOMAIN;
		lockDigest: Sha256Digest;
		signature: {
			algorithm: "ed25519";
			signerRole: "builder";
			keyId: string;
			value: string;
		};
	};
}

export interface BladefileLockValidationOptions {
	bladefile: unknown;
}

export interface BladefileLockAcceptanceOptions extends BladefileLockValidationOptions {
	trustedBuilderKey: {
		keyId: string;
		publicKey: KeyLike;
	};
}

const validateStructure = compileContractSchema<BladefileLockV1>(
	"bladefile-lock.v1.schema.json",
	import.meta.url,
	["bladefile.v1.schema.json"],
);

/**
 * Validates shape, canonical integrity, and Bladefile binding only. This does
 * not authenticate the builder; fetch and build paths must use
 * acceptBladefileLockV1.
 */
export function validateBladefileLockV1(
	value: unknown,
	options: BladefileLockValidationOptions,
): ContractValidationResult<DeepReadonly<BladefileLockV1>> {
	if (!options || !("bladefile" in options)) {
		return {
			valid: false,
			issues: [
				validationIssue(
					"/bladefile",
					"a source Bladefile is required for lock binding",
					"bladefileRequired",
				),
			],
		};
	}

	const bladefileResult = validateBladefileV1(options.bladefile);
	if (!bladefileResult.valid) {
		return {
			valid: false,
			issues: bladefileResult.issues.map((issue) =>
				validationIssue(
					`/bladefile${issue.path === "/" ? "" : issue.path}`,
					issue.message,
					`bladefile.${issue.keyword}`,
				),
			),
		};
	}

	if (!validateStructure(value)) {
		return {
			valid: false,
			issues: formatSchemaErrors(validateStructure.errors),
		};
	}

	const issues = validateLockSemantics(value, bladefileResult.value);
	if (issues.length > 0) {
		return { valid: false, issues };
	}

	return { valid: true, value: deepFreezeClone(value) };
}

/**
 * Performs the trust gate required before any lock-directed fetch or build.
 */
export function acceptBladefileLockV1(
	value: unknown,
	options: BladefileLockAcceptanceOptions,
): ContractValidationResult<DeepReadonly<BladefileLockV1>> {
	const validation = validateBladefileLockV1(value, options);
	if (!validation.valid) {
		return validation;
	}
	if (validation.value.integrity.signature.keyId !== options.trustedBuilderKey.keyId) {
		return {
			valid: false,
			issues: [
				validationIssue(
					"/integrity/signature/keyId",
					"does not match the resolved trusted builder key",
					"builderKeyId",
				),
			],
		};
	}
	if (!verifyBladefileLockSignatureV1(validation.value, options.trustedBuilderKey.publicKey)) {
		return {
			valid: false,
			issues: [
				validationIssue(
					"/integrity/signature",
					"is not valid for the trusted builder key",
					"builderSignature",
				),
			],
		};
	}

	return validation;
}

export function computeBladefileLockDigestV1(lock: DeepReadonly<BladefileLockV1>): Sha256Digest {
	const { lockDigest: _lockDigest, signature, ...integrityMetadata } = lock.integrity;
	const { value: _signatureValue, ...signatureMetadata } = signature;

	return computeCanonicalSha256({
		...lock,
		integrity: {
			...integrityMetadata,
			signature: signatureMetadata,
		},
	});
}

export function createBladefileLockSignaturePayloadV1(
	lock: DeepReadonly<BladefileLockV1>,
): Uint8Array {
	return createDomainSeparatedSignaturePayload(
		BLADEFILE_LOCK_SIGNATURE_DOMAIN,
		lock.integrity.lockDigest,
	);
}

export function verifyBladefileLockSignatureV1(
	lock: DeepReadonly<BladefileLockV1>,
	publicKey: KeyLike,
): boolean {
	if (
		lock.integrity.canonicalization !== "RFC8785-JCS" ||
		lock.integrity.digestAlgorithm !== "sha256" ||
		lock.integrity.signatureDomain !== BLADEFILE_LOCK_SIGNATURE_DOMAIN ||
		lock.integrity.signature.algorithm !== "ed25519" ||
		lock.integrity.signature.signerRole !== "builder" ||
		computeBladefileLockDigestV1(lock) !== lock.integrity.lockDigest
	) {
		return false;
	}

	return verifyDomainSeparatedEd25519(
		BLADEFILE_LOCK_SIGNATURE_DOMAIN,
		lock.integrity.lockDigest,
		lock.integrity.signature.value,
		publicKey,
	);
}

function validateLockSemantics(
	lock: BladefileLockV1,
	bladefile: DeepReadonly<BladefileV1>,
): ContractValidationIssue[] {
	const issues: ContractValidationIssue[] = [];

	findInvalidUnicodePaths(lock).forEach((path) => {
		issues.push(validationIssue(path, "contains invalid Unicode", "iJsonUnicode"));
	});

	if (!isValidCalendarDate(lock.source.snapshot)) {
		issues.push(
			validationIssue("/source/snapshot", "must be a real calendar date", "calendarDate"),
		);
	}

	validateNamedOrder(lock.source.repositories, "/source/repositories", issues);
	validateNamedOrder(lock.packages, "/packages", issues);
	validateLockedReferences(lock, issues);
	validatePackageBindings(lock, issues);

	if (lock.integrity.lockDigest !== computeBladefileLockDigestV1(lock)) {
		issues.push(
			validationIssue(
				"/integrity/lockDigest",
				"does not match the canonical lock contents",
				"lockDigest",
			),
		);
	}

	validateBladefileBinding(lock, bladefile, issues);

	return issues;
}

function validateNamedOrder(
	values: readonly { name: string }[],
	path: string,
	issues: ContractValidationIssue[],
): void {
	for (let index = 1; index < values.length; index += 1) {
		const previous = values[index - 1]!.name;
		const current = values[index]!.name;
		if (previous === current) {
			issues.push(validationIssue(`${path}/${index}/name`, "names must be unique", "uniqueName"));
			return;
		}
		if (previous > current) {
			issues.push(
				validationIssue(path, "must be in strictly increasing name order", "canonicalOrder"),
			);
			return;
		}
	}
}

function validateLockedReferences(lock: BladefileLockV1, issues: ContractValidationIssue[]): void {
	const references: Array<[string, string]> = [
		["/source/keyring/reference", lock.source.keyring.reference],
		["/source/keyring/signature/reference", lock.source.keyring.signature.reference],
	];

	lock.source.repositories.forEach((repository, index) => {
		references.push([
			`/source/repositories/${index}/database/reference`,
			repository.database.reference,
		]);
	});
	lock.packages.forEach((pkg, index) => {
		references.push(
			[`/packages/${index}/archive/reference`, pkg.archive.reference],
			[`/packages/${index}/archive/signature/reference`, pkg.archive.signature.reference],
		);
	});

	references.forEach(([path, reference]) => {
		if (!isAllowedArchArchiveReference(reference)) {
			issues.push(
				validationIssue(
					path,
					"must be a canonical artifact URL on the allowed Arch archive origin without credentials, encoding, a query, or a fragment",
					"artifactReferencePolicy",
				),
			);
		}
	});
}

function validatePackageBindings(lock: BladefileLockV1, issues: ContractValidationIssue[]): void {
	const repositoryNames = new Set(lock.source.repositories.map((repository) => repository.name));

	lock.packages.forEach((pkg, index) => {
		if (!repositoryNames.has(pkg.repository)) {
			issues.push(
				validationIssue(
					`/packages/${index}/repository`,
					`references unresolved repository '${pkg.repository}'`,
					"reference",
				),
			);
		}
		if (pkg.architecture !== "any" && pkg.architecture !== lock.target.architecture) {
			issues.push(
				validationIssue(
					`/packages/${index}/architecture`,
					"is incompatible with the lock target architecture",
					"targetArchitecture",
				),
			);
		}
	});
}

function validateBladefileBinding(
	lock: BladefileLockV1,
	bladefile: DeepReadonly<BladefileV1>,
	issues: ContractValidationIssue[],
): void {
	if (lock.bladefile.digest !== computeBladefileDigestV1(bladefile)) {
		issues.push(
			validationIssue(
				"/bladefile/digest",
				"does not match the supplied Bladefile",
				"bladefileDigest",
			),
		);
	}

	const bindings: Array<[boolean, string, string]> = [
		[sameCanonicalValue(lock.artifact, bladefile.artifact), "/artifact", "artifact"],
		[sameCanonicalValue(lock.target, bladefile.target), "/target", "target"],
		[
			lock.source.distribution === bladefile.source.distribution,
			"/source/distribution",
			"distribution",
		],
		[lock.source.snapshot === bladefile.source.snapshot, "/source/snapshot", "snapshot"],
		[
			sameCanonicalValue(
				lock.source.repositories.map((repository) => repository.name),
				bladefile.source.repositories,
			),
			"/source/repositories",
			"repository set",
		],
	];

	bindings.forEach(([matches, path, field]) => {
		if (!matches) {
			issues.push(
				validationIssue(path, `does not match the supplied Bladefile ${field}`, "bladefileBinding"),
			);
		}
	});

	const resolvedPackages = new Set(lock.packages.map((pkg) => pkg.name));
	bladefile.packages.forEach((packageName) => {
		if (!resolvedPackages.has(packageName)) {
			issues.push(
				validationIssue(
					"/packages",
					`does not resolve requested package '${packageName}'`,
					"requestedPackage",
				),
			);
		}
	});
}

function sameCanonicalValue(left: unknown, right: unknown): boolean {
	return computeCanonicalSha256(left) === computeCanonicalSha256(right);
}

function isValidCalendarDate(value: string): boolean {
	const parsed = new Date(`${value}T00:00:00.000Z`);
	return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function isAllowedArchArchiveReference(reference: string): boolean {
	try {
		const parsed = new URL(reference);
		if (
			parsed.protocol !== "https:" ||
			parsed.origin !== "https://archive.archlinux.org" ||
			parsed.href !== reference ||
			parsed.username !== "" ||
			parsed.password !== "" ||
			parsed.port !== "" ||
			parsed.search !== "" ||
			parsed.hash !== "" ||
			parsed.pathname.includes("%") ||
			parsed.pathname === "/" ||
			parsed.pathname.endsWith("/")
		) {
			return false;
		}

		return parsed.pathname
			.split("/")
			.filter(Boolean)
			.every((segment) => {
				const decoded = decodeURIComponent(segment);
				return !/(?:^|[-_.])(latest|current|rolling)(?:$|[-_.])/i.test(decoded);
			});
	} catch {
		return false;
	}
}
