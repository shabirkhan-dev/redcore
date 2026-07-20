import { existsSync, readFileSync } from "node:fs";

import Ajv2020Module, { type ErrorObject, type ValidateFunction } from "ajv/dist/2020.js";
import addFormatsModule from "ajv-formats";

export interface ContractValidationIssue {
	path: string;
	message: string;
	keyword: string;
}

export type ContractValidationResult<T> =
	| { valid: true; value: T }
	| { valid: false; issues: ContractValidationIssue[] };

const Ajv2020 = Ajv2020Module.default;
const addFormats = addFormatsModule.default;
const ajv = new Ajv2020({ allErrors: true, strict: true });
addFormats(ajv);

export function compileContractSchema<T>(
	schemaFileName: string,
	moduleUrl: string,
	dependencyFileNames: readonly string[] = [],
): ValidateFunction<T> {
	for (const dependencyFileName of dependencyFileNames) {
		const dependencySchema = loadSchema(dependencyFileName, moduleUrl);
		const dependencyId = getSchemaId(dependencySchema, dependencyFileName);
		if (!ajv.getSchema(dependencyId)) {
			ajv.addSchema(dependencySchema, dependencyId);
		}
	}

	const schema = loadSchema(schemaFileName, moduleUrl);
	const schemaId = getSchemaId(schema, schemaFileName);
	const existingValidator = ajv.getSchema<T>(schemaId);
	return existingValidator ?? ajv.compile<T>(schema);
}

function loadSchema(schemaFileName: string, moduleUrl: string): object {
	const schemaPath = [
		new URL(`../schemas/${schemaFileName}`, moduleUrl),
		new URL(`../../schemas/${schemaFileName}`, moduleUrl),
	].find((candidate) => existsSync(candidate));

	if (!schemaPath) {
		throw new Error(`${schemaFileName} is missing from the contract package`);
	}

	return JSON.parse(readFileSync(schemaPath, "utf8")) as object;
}

function getSchemaId(schema: object, schemaFileName: string): string {
	const schemaId = (schema as { $id?: unknown }).$id;
	if (typeof schemaId !== "string" || schemaId.length === 0) {
		throw new Error(`${schemaFileName} must declare a non-empty $id`);
	}
	return schemaId;
}

export function formatSchemaErrors(
	errors: ErrorObject[] | null | undefined,
): ContractValidationIssue[] {
	return (errors ?? []).map((error) => ({
		path: error.instancePath || "/",
		message: error.message ?? "is invalid",
		keyword: error.keyword,
	}));
}

export function validationIssue(
	path: string,
	message: string,
	keyword: string,
): ContractValidationIssue {
	return { path, message, keyword };
}
