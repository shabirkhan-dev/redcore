import { createHash, type KeyLike, verify as verifySignature } from "node:crypto";

export type Sha256Digest = `sha256:${string}`;

export type DeepReadonly<T> = T extends (...args: never[]) => unknown
	? T
	: T extends readonly (infer Item)[]
		? readonly DeepReadonly<Item>[]
		: T extends object
			? { readonly [Key in keyof T]: DeepReadonly<T[Key]> }
			: T;

export const canonicalTimestampPattern = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export function computeCanonicalSha256(value: unknown): Sha256Digest {
	const digest = createHash("sha256").update(canonicalizeJson(value), "utf8").digest("hex");
	return `sha256:${digest}`;
}

export function createDomainSeparatedSignaturePayload(
	domain: string,
	digest: Sha256Digest,
): Uint8Array {
	const digestBytes = Buffer.from(digest.slice("sha256:".length), "hex");
	return Buffer.concat([Buffer.from(domain, "utf8"), Buffer.from([0]), digestBytes]);
}

export function verifyDomainSeparatedEd25519(
	domain: string,
	digest: Sha256Digest,
	signature: string,
	publicKey: KeyLike,
): boolean {
	const signatureBytes = Buffer.from(signature, "base64url");
	if (signatureBytes.length !== 64 || signatureBytes.toString("base64url") !== signature) {
		return false;
	}

	try {
		return verifySignature(
			null,
			createDomainSeparatedSignaturePayload(domain, digest),
			publicKey,
			signatureBytes,
		);
	} catch {
		return false;
	}
}

export function deepFreezeClone<T>(value: T): DeepReadonly<T> {
	return deepFreeze(structuredClone(value));
}

export function findInvalidUnicodePaths(value: unknown, path = "/"): string[] {
	const invalidPaths: string[] = [];
	collectInvalidUnicodePaths(value, path, invalidPaths);
	return invalidPaths;
}

function canonicalizeJson(value: unknown): string {
	if (value === null || typeof value === "boolean" || typeof value === "string") {
		return JSON.stringify(value);
	}
	if (typeof value === "number") {
		if (!Number.isFinite(value)) {
			throw new TypeError("canonical JSON cannot contain non-finite numbers");
		}
		return JSON.stringify(value);
	}
	if (Array.isArray(value)) {
		return `[${value.map(canonicalizeJson).join(",")}]`;
	}
	if (typeof value === "object") {
		const entries = Object.entries(value).sort(([left], [right]) =>
			left < right ? -1 : left > right ? 1 : 0,
		);
		return `{${entries
			.map(([key, item]) => `${JSON.stringify(key)}:${canonicalizeJson(item)}`)
			.join(",")}}`;
	}
	throw new TypeError(`canonical JSON does not support ${typeof value}`);
}

function collectInvalidUnicodePaths(value: unknown, path: string, invalidPaths: string[]): void {
	if (typeof value === "string") {
		if (hasLoneSurrogate(value)) {
			invalidPaths.push(path);
		}
		return;
	}
	if (Array.isArray(value)) {
		value.forEach((item, index) =>
			collectInvalidUnicodePaths(item, `${path}/${index}`, invalidPaths),
		);
		return;
	}
	if (value !== null && typeof value === "object") {
		for (const [key, item] of Object.entries(value)) {
			if (hasLoneSurrogate(key)) {
				invalidPaths.push(path);
			}
			collectInvalidUnicodePaths(
				item,
				`${path === "/" ? "" : path}/${escapeJsonPointer(key)}`,
				invalidPaths,
			);
		}
	}
}

function hasLoneSurrogate(value: string): boolean {
	for (let index = 0; index < value.length; index += 1) {
		const codeUnit = value.charCodeAt(index);
		if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
			const nextCodeUnit = value.charCodeAt(index + 1);
			if (nextCodeUnit < 0xdc00 || nextCodeUnit > 0xdfff) {
				return true;
			}
			index += 1;
		} else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
			return true;
		}
	}
	return false;
}

function escapeJsonPointer(value: string): string {
	return value.replaceAll("~", "~0").replaceAll("/", "~1");
}

function deepFreeze<T>(value: T): DeepReadonly<T> {
	if (value !== null && typeof value === "object" && !Object.isFrozen(value)) {
		Object.freeze(value);
		Object.values(value).forEach((item) => deepFreeze(item));
	}
	return value as DeepReadonly<T>;
}
