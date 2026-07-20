export const LAB_STATES = [
	"DECLARED",
	"PROVISIONING",
	"RUNNING",
	"RESETTING",
	"DEGRADED",
	"DESTROYING",
	"CLEANUP_FAILED",
	"DESTROYED",
] as const;

export type LabState = (typeof LAB_STATES)[number];

export const NODE_STATES = [
	"UNENROLLED",
	"ENROLLING",
	"ONLINE",
	"OFFLINE",
	"DRAINING",
	"DEGRADED",
	"QUARANTINED",
	"REVOKED",
] as const;

export type NodeState = (typeof NODE_STATES)[number];

const labTransitions = {
	DECLARED: ["PROVISIONING", "DESTROYING"],
	PROVISIONING: ["RUNNING", "DEGRADED", "DESTROYING"],
	RUNNING: ["RESETTING", "DEGRADED", "DESTROYING"],
	RESETTING: ["RUNNING", "DEGRADED", "DESTROYING"],
	DEGRADED: ["RESETTING", "DESTROYING"],
	DESTROYING: ["DESTROYED", "CLEANUP_FAILED"],
	CLEANUP_FAILED: ["DESTROYING"],
	DESTROYED: [],
} as const satisfies Record<LabState, readonly LabState[]>;

const nodeTransitions = {
	UNENROLLED: ["ENROLLING"],
	ENROLLING: ["UNENROLLED", "ONLINE", "QUARANTINED"],
	ONLINE: ["OFFLINE", "DRAINING", "DEGRADED", "QUARANTINED", "REVOKED"],
	OFFLINE: ["ONLINE", "DRAINING", "QUARANTINED", "REVOKED"],
	DRAINING: ["ONLINE", "OFFLINE", "DEGRADED", "QUARANTINED", "REVOKED"],
	DEGRADED: ["ONLINE", "OFFLINE", "DRAINING", "QUARANTINED", "REVOKED"],
	QUARANTINED: ["REVOKED"],
	REVOKED: [],
} as const satisfies Record<NodeState, readonly NodeState[]>;

export function canTransitionLab(from: LabState, to: LabState): boolean {
	return (labTransitions[from] as readonly LabState[]).includes(to);
}

export function canTransitionNode(from: NodeState, to: NodeState): boolean {
	return (nodeTransitions[from] as readonly NodeState[]).includes(to);
}

export function assertLabTransition(from: LabState, to: LabState): void {
	if (!canTransitionLab(from, to)) {
		throw new InvalidLifecycleTransitionError("lab", from, to);
	}
}

export function assertNodeTransition(from: NodeState, to: NodeState): void {
	if (!canTransitionNode(from, to)) {
		throw new InvalidLifecycleTransitionError("node", from, to);
	}
}

export class InvalidLifecycleTransitionError extends Error {
	constructor(entity: "lab" | "node", from: string, to: string) {
		super(`invalid ${entity} lifecycle transition: ${from} -> ${to}`);
		this.name = "InvalidLifecycleTransitionError";
	}
}
