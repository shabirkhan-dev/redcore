import { readFileSync } from "node:fs";

import { describe, expect, it } from "bun:test";

import { computeLabSpecDigestV1, type LabSpecV1, validateLabSpecV1 } from "../src/index.js";
import { createValidLabSpec } from "./fixtures.js";

const validationTime = new Date("2029-01-01T00:00:00Z");
const dateTimeVectors = JSON.parse(
	readFileSync(new URL("../test-vectors/lab-spec-date-times.v1.json", import.meta.url), "utf8"),
) as Array<{ expiresAt: string; authorizationExpiresAt: string }>;

describe("LabSpec v1", () => {
	it("keeps the checked-in web-pentest example and digest vector valid", () => {
		const example = JSON.parse(
			readFileSync(new URL("../../../examples/labs/web-pentest.lab.json", import.meta.url), "utf8"),
		) as LabSpecV1;

		expect(validateLabSpecV1(example, { now: validationTime }).valid).toBe(true);
		expect(computeLabSpecDigestV1(example)).toBe(
			"sha256:bef7c2af2ecf4ea136722baa43fdcd0380c5b31ac68f3e4833a82286a7aeabe6",
		);
	});

	it("accepts a pinned, isolated lab with valid references", () => {
		const result = validateLabSpecV1(createValidLabSpec(), { now: validationTime });

		expect(result.valid).toBe(true);
	});

	it("accepts the shared RFC 3339 date-time vectors end to end", () => {
		for (const vector of dateTimeVectors) {
			const spec = createValidLabSpec();
			spec.expiresAt = vector.expiresAt;
			spec.engagement.authorizationExpiresAt = vector.authorizationExpiresAt;

			expect(validateLabSpecV1(spec, { now: validationTime }).valid).toBe(true);
		}
	});

	it("rejects an image without a SHA-256 digest", () => {
		const spec = createValidLabSpec() as unknown as Record<string, unknown>;
		const nodes = spec.nodes as Array<Record<string, unknown>>;
		nodes[0]!.image = {
			reference: "registry.example.test/redcore/operator:latest",
			digest: "latest",
		};

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(
			!result.valid && result.issues.some((issue) => issue.path.includes("/image/digest")),
		).toBe(true);
	});

	it("rejects internet egress and a disabled default-deny policy", () => {
		const spec = createValidLabSpec() as unknown as Record<string, unknown>;
		const networks = spec.networks as Array<Record<string, unknown>>;
		networks[0]!.internetAccess = "allowed";
		(spec.networkPolicy as Record<string, unknown>).defaultDeny = false;

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(
			!result.valid && result.issues.some((issue) => issue.path.includes("internetAccess")),
		).toBe(true);
		expect(!result.valid && result.issues.some((issue) => issue.path.includes("defaultDeny"))).toBe(
			true,
		);
	});

	it("rejects unknown network and node references", () => {
		const spec = createValidLabSpec();
		spec.nodes[0]!.networks = ["missing-net"];
		spec.networkPolicy.rules[0]!.toNode = "missing-target";

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(
			!result.valid && result.issues.filter((issue) => issue.keyword === "reference").length,
		).toBe(2);
	});

	it("rejects a lab whose TTL exceeds its authorization window", () => {
		const spec = createValidLabSpec();
		spec.engagement.authorizationExpiresAt = "2029-12-31T23:59:59Z";

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(
			!result.valid && result.issues.some((issue) => issue.keyword === "authorizationWindow"),
		).toBe(true);
	});

	it("rejects expired labs", () => {
		const spec = createValidLabSpec();
		spec.expiresAt = "2028-01-01T00:00:00Z";

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(!result.valid && result.issues.some((issue) => issue.keyword === "futureExpiry")).toBe(
			true,
		);
	});

	it("rejects malformed IPv4 CIDRs that pass the structural shape", () => {
		const spec = createValidLabSpec();
		spec.networks[0]!.ipv4Cidr = "999.44.0.0/24";

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(!result.valid && result.issues.some((issue) => issue.keyword === "ipv4Cidr")).toBe(true);
	});

	it("rejects unknown fields so new behavior cannot be smuggled into a request", () => {
		const spec = createValidLabSpec() as unknown as Record<string, unknown>;
		spec.skipPolicy = true;

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(
			!result.valid && result.issues.some((issue) => issue.keyword === "additionalProperties"),
		).toBe(true);
	});

	it("rejects invalid Unicode before Rust receives the contract", () => {
		const spec = createValidLabSpec();
		spec.nodes[0]!.image.reference = "registry.example.test/invalid\ud800";

		const result = validateLabSpecV1(spec, { now: validationTime });

		expect(result.valid).toBe(false);
		expect(!result.valid && result.issues.some((issue) => issue.keyword === "iJsonUnicode")).toBe(
			true,
		);
	});
});
