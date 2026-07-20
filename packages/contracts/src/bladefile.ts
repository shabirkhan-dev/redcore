import {
	computeCanonicalSha256,
	type DeepReadonly,
	deepFreezeClone,
	findInvalidUnicodePaths,
	type Sha256Digest,
} from "./integrity.js";
import {
	compileContractSchema,
	type ContractValidationIssue,
	type ContractValidationResult,
	formatSchemaErrors,
	validationIssue,
} from "./validation.js";

export const BLADEFILE_V1 = "redcore.blade/bladefile/v1" as const;

export type BladeArtifactKindV1 = "environment-image" | "tool-pack";
export type BladeRepositoryNameV1 = "core" | "extra" | "multilib";

export interface BladeArtifactV1 {
	kind: BladeArtifactKindV1;
	name: string;
	version: string;
}

export interface BladeTargetV1 {
	os: "linux";
	architecture: "x86_64";
	format: "oci-image";
}

export interface BladeSourceV1 {
	distribution: "archlinux";
	snapshot: string;
	repositories: BladeRepositoryNameV1[];
}

export interface BladefileV1 {
	schemaVersion: typeof BLADEFILE_V1;
	artifact: BladeArtifactV1;
	target: BladeTargetV1;
	source: BladeSourceV1;
	packages: string[];
}

const validateStructure = compileContractSchema<BladefileV1>(
	"bladefile.v1.schema.json",
	import.meta.url,
);

export function validateBladefileV1(
	value: unknown,
): ContractValidationResult<DeepReadonly<BladefileV1>> {
	if (!validateStructure(value)) {
		return {
			valid: false,
			issues: formatSchemaErrors(validateStructure.errors),
		};
	}

	const issues = validateBladefileSemantics(value);
	if (issues.length > 0) {
		return { valid: false, issues };
	}

	return { valid: true, value: deepFreezeClone(value) };
}

export function computeBladefileDigestV1(bladefile: DeepReadonly<BladefileV1>): Sha256Digest {
	return computeCanonicalSha256(bladefile);
}

function validateBladefileSemantics(bladefile: BladefileV1): ContractValidationIssue[] {
	const issues: ContractValidationIssue[] = [];

	findInvalidUnicodePaths(bladefile).forEach((path) => {
		issues.push(validationIssue(path, "contains invalid Unicode", "iJsonUnicode"));
	});

	if (!isValidCalendarDate(bladefile.source.snapshot)) {
		issues.push(
			validationIssue("/source/snapshot", "must be a real calendar date", "calendarDate"),
		);
	}

	validateCanonicalOrder(bladefile.source.repositories, "/source/repositories", issues);
	validateCanonicalOrder(bladefile.packages, "/packages", issues);

	return issues;
}

function isValidCalendarDate(value: string): boolean {
	const parsed = new Date(`${value}T00:00:00.000Z`);
	return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function validateCanonicalOrder(
	values: readonly string[],
	path: string,
	issues: ContractValidationIssue[],
): void {
	for (let index = 1; index < values.length; index += 1) {
		if (values[index - 1]! >= values[index]!) {
			issues.push(
				validationIssue(
					path,
					"must be unique and in strictly increasing ASCII order",
					"canonicalOrder",
				),
			);
			return;
		}
	}
}
