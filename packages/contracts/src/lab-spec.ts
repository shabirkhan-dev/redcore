import {
	compileContractSchema,
	type ContractValidationIssue,
	type ContractValidationResult,
	formatSchemaErrors,
	validationIssue,
} from "./validation.js";
import { computeCanonicalSha256, findInvalidUnicodePaths, type Sha256Digest } from "./integrity.js";

export const LAB_SPEC_V1 = "redcore.blade/lab-spec/v1" as const;

export interface ArtifactReference {
	reference: string;
	digest: `sha256:${string}`;
}

export interface LabNodeResources {
	cpuCount: number;
	memoryMiB: number;
	workspaceMiB: number;
}

export interface LabNode {
	name: string;
	role: "operator" | "target" | "service";
	runtime: "rootless-container" | "libvirt-vm";
	image: ArtifactReference;
	toolPacks: ArtifactReference[];
	networks: string[];
	resources: LabNodeResources;
}

export interface LabNetwork {
	name: string;
	ipv4Cidr: string;
	internetAccess: "denied";
	hostPacketCapture: boolean;
}

export interface PortRange {
	from: number;
	to: number;
}

export type LabNetworkRule =
	| {
			fromNode: string;
			toNode: string;
			protocol: "tcp" | "udp";
			ports: PortRange[];
	  }
	| {
			fromNode: string;
			toNode: string;
			protocol: "icmp";
	  };

export interface LabSpecV1 {
	schemaVersion: typeof LAB_SPEC_V1;
	labId: string;
	engagement: {
		engagementId: string;
		authorizationId: string;
		authorizationExpiresAt: string;
	};
	requestedBy: {
		actorId: string;
	};
	idempotencyKey: string;
	expiresAt: string;
	nodes: LabNode[];
	networks: LabNetwork[];
	networkPolicy: {
		defaultDeny: true;
		rules: LabNetworkRule[];
	};
}

export interface LabSpecValidationOptions {
	now?: Date;
}

const validateStructure = compileContractSchema<LabSpecV1>(
	"lab-spec.v1.schema.json",
	import.meta.url,
);

export function validateLabSpecV1(
	value: unknown,
	options: LabSpecValidationOptions = {},
): ContractValidationResult<LabSpecV1> {
	if (!validateStructure(value)) {
		return {
			valid: false,
			issues: formatSchemaErrors(validateStructure.errors),
		};
	}

	const semanticIssues = validateSemantics(value, options.now ?? new Date());
	return semanticIssues.length === 0
		? { valid: true, value }
		: { valid: false, issues: semanticIssues };
}

export function computeLabSpecDigestV1(spec: LabSpecV1): Sha256Digest {
	return computeCanonicalSha256(spec);
}

function validateSemantics(spec: LabSpecV1, now: Date): ContractValidationIssue[] {
	const issues: ContractValidationIssue[] = [];
	findInvalidUnicodePaths(spec).forEach((path) => {
		issues.push(validationIssue(path, "contains invalid Unicode", "iJsonUnicode"));
	});
	const nodeNames = new Set<string>();
	const networkNames = new Set<string>();

	for (const [index, network] of spec.networks.entries()) {
		if (networkNames.has(network.name)) {
			issues.push(
				validationIssue(`/networks/${index}/name`, "network names must be unique", "uniqueName"),
			);
		}
		networkNames.add(network.name);

		if (!isValidIpv4Cidr(network.ipv4Cidr)) {
			issues.push(
				validationIssue(`/networks/${index}/ipv4Cidr`, "must be a valid IPv4 CIDR", "ipv4Cidr"),
			);
		}
	}

	for (const [index, node] of spec.nodes.entries()) {
		if (nodeNames.has(node.name)) {
			issues.push(
				validationIssue(`/nodes/${index}/name`, "node names must be unique", "uniqueName"),
			);
		}
		nodeNames.add(node.name);

		const attachedNetworks = new Set<string>();
		for (const [networkIndex, networkName] of node.networks.entries()) {
			if (!networkNames.has(networkName)) {
				issues.push(
					validationIssue(
						`/nodes/${index}/networks/${networkIndex}`,
						`references unknown network '${networkName}'`,
						"reference",
					),
				);
			}
			if (attachedNetworks.has(networkName)) {
				issues.push(
					validationIssue(
						`/nodes/${index}/networks/${networkIndex}`,
						"node network references must be unique",
						"uniqueReference",
					),
				);
			}
			attachedNetworks.add(networkName);
		}
	}

	for (const [index, rule] of spec.networkPolicy.rules.entries()) {
		if (!nodeNames.has(rule.fromNode)) {
			issues.push(
				validationIssue(
					`/networkPolicy/rules/${index}/fromNode`,
					`references unknown node '${rule.fromNode}'`,
					"reference",
				),
			);
		}
		if (!nodeNames.has(rule.toNode)) {
			issues.push(
				validationIssue(
					`/networkPolicy/rules/${index}/toNode`,
					`references unknown node '${rule.toNode}'`,
					"reference",
				),
			);
		}
		if (rule.fromNode === rule.toNode) {
			issues.push(
				validationIssue(
					`/networkPolicy/rules/${index}`,
					"fromNode and toNode must be different",
					"distinctEndpoints",
				),
			);
		}
		if ("ports" in rule) {
			rule.ports.forEach((range, portIndex) => {
				if (range.from > range.to) {
					issues.push(
						validationIssue(
							`/networkPolicy/rules/${index}/ports/${portIndex}`,
							"port range 'from' must not exceed 'to'",
							"portRange",
						),
					);
				}
			});
		}
	}

	const expiresAt = Date.parse(spec.expiresAt);
	const authorizationExpiresAt = Date.parse(spec.engagement.authorizationExpiresAt);
	if (expiresAt <= now.getTime()) {
		issues.push(validationIssue("/expiresAt", "lab expiry must be in the future", "futureExpiry"));
	}
	if (expiresAt > authorizationExpiresAt) {
		issues.push(
			validationIssue(
				"/expiresAt",
				"lab expiry must not exceed authorization expiry",
				"authorizationWindow",
			),
		);
	}

	return issues;
}

function isValidIpv4Cidr(value: string): boolean {
	const [address, prefixText, ...extraParts] = value.split("/");
	if (!address || !prefixText || extraParts.length > 0) {
		return false;
	}

	const prefix = Number(prefixText);
	if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
		return false;
	}

	const octets = address.split(".");
	return (
		octets.length === 4 &&
		octets.every((octet) => {
			if (!/^\d{1,3}$/.test(octet)) {
				return false;
			}
			const number = Number(octet);
			return number >= 0 && number <= 255 && String(number) === octet;
		})
	);
}
