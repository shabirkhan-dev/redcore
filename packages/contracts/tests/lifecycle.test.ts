import { describe, expect, it } from "bun:test";

import {
	assertLabTransition,
	assertNodeTransition,
	canTransitionLab,
	canTransitionNode,
	InvalidLifecycleTransitionError,
} from "../src/index.js";

describe("lab lifecycle", () => {
	it("allows normal provisioning and destruction", () => {
		expect(canTransitionLab("DECLARED", "PROVISIONING")).toBe(true);
		expect(canTransitionLab("PROVISIONING", "RUNNING")).toBe(true);
		expect(canTransitionLab("RUNNING", "DESTROYING")).toBe(true);
		expect(canTransitionLab("DESTROYING", "DESTROYED")).toBe(true);
	});

	it("requires cleanup failures to retry destruction", () => {
		expect(canTransitionLab("DESTROYING", "CLEANUP_FAILED")).toBe(true);
		expect(canTransitionLab("CLEANUP_FAILED", "DESTROYING")).toBe(true);
		expect(canTransitionLab("CLEANUP_FAILED", "DESTROYED")).toBe(false);
	});

	it("makes destroyed labs terminal", () => {
		expect(() => assertLabTransition("DESTROYED", "RUNNING")).toThrow(
			InvalidLifecycleTransitionError,
		);
	});
});

describe("Blade node lifecycle", () => {
	it("allows enrollment and normal connectivity changes", () => {
		expect(canTransitionNode("UNENROLLED", "ENROLLING")).toBe(true);
		expect(canTransitionNode("ENROLLING", "ONLINE")).toBe(true);
		expect(canTransitionNode("ONLINE", "OFFLINE")).toBe(true);
		expect(canTransitionNode("OFFLINE", "ONLINE")).toBe(true);
	});

	it("does not let a quarantined node return directly to service", () => {
		expect(canTransitionNode("QUARANTINED", "ONLINE")).toBe(false);
		expect(canTransitionNode("QUARANTINED", "REVOKED")).toBe(true);
	});

	it("makes revoked identities terminal", () => {
		expect(() => assertNodeTransition("REVOKED", "ENROLLING")).toThrow(
			InvalidLifecycleTransitionError,
		);
	});
});
