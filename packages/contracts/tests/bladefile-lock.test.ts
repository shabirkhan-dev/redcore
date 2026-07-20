import { generateKeyPairSync, sign } from "node:crypto";

import { describe, expect, it } from "bun:test";

import {
	acceptBladefileLockV1,
	type BladefileLockV1,
	computeBladefileLockDigestV1,
	createBladefileLockSignaturePayloadV1,
	validateBladefileLockV1,
	verifyBladefileLockSignatureV1,
} from "../src/index.js";
import { createValidBladefile, createValidBladefileLock } from "./fixtures.js";

describe("Bladefile.lock v1", () => {
	it("validates a digest-pinned package closure bound to its Bladefile", () => {
		const bladefile = createValidBladefile();
		const lock = createValidBladefileLock(bladefile);
		const result = validateBladefileLockV1(lock, { bladefile });

		expect(result.valid).toBe(true);
		expect(lock.integrity.lockDigest).toBe(
			"sha256:3584b972ecea744a07182f71124a28cd5aaf43a71e935627a6907c590857b4b0",
		);
	});

	it("produces the same digest regardless of JSON property insertion order", () => {
		const lock = createValidBladefileLock();
		const reversed = Object.fromEntries(
			Object.entries(lock).reverse(),
		) as unknown as BladefileLockV1;

		expect(computeBladefileLockDigestV1(reversed)).toBe(lock.integrity.lockDigest);
	});

	it("detects package mutation after the lock digest is created", () => {
		const lock = createValidBladefileLock();
		lock.packages[0]!.version = "999-1";

		expect(hasIssue(validateLock(lock), "lockDigest")).toBe(true);
	});

	it("rejects a resealed lock whose repeated intent does not match its Bladefile", () => {
		const bladefile = createValidBladefile();
		const lock = createValidBladefileLock(bladefile);
		lock.artifact.version = "2.0.0";
		reseal(lock);

		const result = validateBladefileLockV1(lock, { bladefile });

		expect(hasIssue(result, "bladefileBinding")).toBe(true);
	});

	it("requires every requested package to appear in the resolved closure", () => {
		const bladefile = createValidBladefile();
		const lock = createValidBladefileLock(bladefile);
		lock.packages = lock.packages.filter((pkg) => pkg.name !== "curl");
		reseal(lock);

		const result = validateBladefileLockV1(lock, { bladefile });

		expect(hasIssue(result, "requestedPackage")).toBe(true);
	});

	it("rejects packages resolved from an undeclared repository", () => {
		const lock = createValidBladefileLock();
		lock.packages[0]!.repository = "multilib";
		reseal(lock);

		expect(hasIssue(validateLock(lock), "reference")).toBe(true);
	});

	it("rejects package architectures outside the locked target", () => {
		const lock = createValidBladefileLock() as unknown as Record<string, unknown>;
		const packages = lock.packages as Array<Record<string, unknown>>;
		packages[0]!.architecture = "aarch64";

		expect(validateLock(lock).valid).toBe(false);
	});

	it("rejects noncanonical and duplicate resolution ordering", () => {
		const reversed = createValidBladefileLock();
		reversed.packages.reverse();
		reseal(reversed);
		expect(hasIssue(validateLock(reversed), "canonicalOrder")).toBe(true);

		const duplicate = createValidBladefileLock();
		duplicate.packages.splice(1, 0, structuredClone(duplicate.packages[0]!));
		reseal(duplicate);
		expect(hasIssue(validateLock(duplicate), "uniqueName")).toBe(true);

		const repositories = createValidBladefileLock();
		repositories.source.repositories.reverse();
		reseal(repositories);
		expect(hasIssue(validateLock(repositories), "canonicalOrder")).toBe(true);

		const duplicateRepository = createValidBladefileLock();
		duplicateRepository.source.repositories.splice(
			1,
			0,
			structuredClone(duplicateRepository.source.repositories[0]!),
		);
		reseal(duplicateRepository);
		expect(hasIssue(validateLock(duplicateRepository), "uniqueName")).toBe(true);
	});

	it("restricts every fetch location to a canonical official archive URL", () => {
		const unsafeReferences: Array<[string, (lock: BladefileLockV1, reference: string) => void]> = [
			[
				"http://archive.archlinux.org/package.pkg.tar.zst",
				(lock, reference) => {
					lock.source.keyring.reference = reference;
				},
			],
			[
				"https://127.0.0.1/internal.pkg.tar.zst",
				(lock, reference) => {
					lock.source.repositories[0]!.database.reference = reference;
				},
			],
			[
				"https://archive.archlinux.org/package.pkg.tar.zst?token=temporary",
				(lock, reference) => {
					lock.packages[0]!.archive.reference = reference;
				},
			],
			[
				"https://archive.archlinux.org/packages/latest/package.pkg.tar.zst",
				(lock, reference) => {
					lock.packages[0]!.archive.signature.reference = reference;
				},
			],
			[
				"https://archive.archlinux.org/packages/%2Flatest%2F/package.pkg.tar.zst",
				(lock, reference) => {
					lock.source.keyring.signature.reference = reference;
				},
			],
		];

		unsafeReferences.forEach(([reference, setReference]) => {
			const lock = createValidBladefileLock();
			setReference(lock, reference);
			reseal(lock);
			expect(hasIssue(validateLock(lock), "artifactReferencePolicy")).toBe(true);
		});
	});

	it("requires upstream package signatures and rejects unknown fields", () => {
		const missingSignature = createValidBladefileLock() as unknown as Record<string, unknown>;
		const packages = missingSignature.packages as Array<Record<string, unknown>>;
		delete (packages[0]!.archive as Record<string, unknown>).signature;
		expect(validateLock(missingSignature).valid).toBe(false);

		const unknown = createValidBladefileLock() as unknown as Record<string, unknown>;
		unknown.allowDigestMismatch = true;
		expect(hasIssue(validateLock(unknown), "additionalProperties")).toBe(true);
	});

	it("accepts only a lock signed by the trusted builder key", () => {
		const bladefile = createValidBladefile();
		const lock = createValidBladefileLock(bladefile);
		const { privateKey, publicKey } = generateKeyPairSync("ed25519");

		const unsignedAcceptance = acceptBladefileLockV1(lock, {
			bladefile,
			trustedBuilderKey: {
				keyId: lock.integrity.signature.keyId,
				publicKey,
			},
		});
		expect(hasIssue(unsignedAcceptance, "builderSignature")).toBe(true);

		lock.integrity.signature.value = sign(
			null,
			createBladefileLockSignaturePayloadV1(lock),
			privateKey,
		).toString("base64url");

		expect(verifyBladefileLockSignatureV1(lock, publicKey)).toBe(true);
		expect(
			acceptBladefileLockV1(lock, {
				bladefile,
				trustedBuilderKey: {
					keyId: lock.integrity.signature.keyId,
					publicKey,
				},
			}).valid,
		).toBe(true);

		const wrongKeyId = acceptBladefileLockV1(lock, {
			bladefile,
			trustedBuilderKey: {
				keyId: "blade-builder/release/key/other",
				publicKey,
			},
		});
		expect(hasIssue(wrongKeyId, "builderKeyId")).toBe(true);

		lock.packages[0]!.version = "999-1";
		expect(verifyBladefileLockSignatureV1(lock, publicKey)).toBe(false);
	});

	it("returns a detached deeply frozen lock after validation", () => {
		const lock = createValidBladefileLock();
		const result = validateLock(lock);
		if (!result.valid) {
			throw new Error("fixture must validate");
		}

		const originalVersion = result.value.packages[0]!.version;
		lock.packages[0]!.version = "different";

		expect(result.value.packages[0]!.version).toBe(originalVersion);
		expect(Object.isFrozen(result.value)).toBe(true);
		expect(Object.isFrozen(result.value.packages[0])).toBe(true);
	});

	it("fails closed without a valid source Bladefile binding", () => {
		const lock = createValidBladefileLock();
		const missing = validateBladefileLockV1(lock, undefined as unknown as { bladefile: unknown });
		expect(hasIssue(missing, "bladefileRequired")).toBe(true);

		const invalid = createValidBladefile() as unknown as Record<string, unknown>;
		(invalid.source as Record<string, unknown>).snapshot = "latest";
		expect(validateBladefileLockV1(lock, { bladefile: invalid }).valid).toBe(false);
	});

	it("bounds every locked download before bytes are streamed", () => {
		const lock = createValidBladefileLock() as unknown as Record<string, unknown>;
		const source = lock.source as Record<string, unknown>;
		const keyring = source.keyring as Record<string, unknown>;
		keyring.sizeBytes = 17179869185;

		expect(validateLock(lock).valid).toBe(false);
	});
});

function reseal(lock: BladefileLockV1): void {
	lock.integrity.lockDigest = computeBladefileLockDigestV1(lock);
}

function validateLock(value: unknown) {
	return validateBladefileLockV1(value, { bladefile: createValidBladefile() });
}

function hasIssue(result: ReturnType<typeof validateBladefileLockV1>, keyword: string): boolean {
	return !result.valid && result.issues.some((issue) => issue.keyword === keyword);
}
