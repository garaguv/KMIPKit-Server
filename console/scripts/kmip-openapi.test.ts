// @vitest-environment node
import { Validator } from "@seriousme/openapi-schema-validator";
import { expect, test, vi } from "vitest";

import { readContract } from "./contract.ts";
import { kmipDocument, readKmip } from "./kmip-openapi.ts";

vi.setConfig({ testTimeout: 30_000 });

const kmip = readKmip();
const document = kmipDocument(kmip, readContract());

test("it is OpenAPI 3.1, with each operation of the description at its address", async () => {
  expect((await new Validator().validate(structuredClone(document))).valid).toBe(true);
  expect(Object.keys(document.paths)).toEqual(
    kmip.operations.map(({ name }) => `/kmip/operations/${name}`),
  );
});

test("nothing of KMIP has the name of another schema, and what is named is there", () => {
  const { schemas } = document.components;
  const own = ["Attributes", "Attribute", "AttributeName", "Bytes", "Date", "Number"];
  const ofTheContract = ["Problem", "Finding", "Sentence"];
  const ofKmip = [kmip.structures, kmip.enumerations, kmip.masks].flatMap(Object.keys);
  expect(Object.keys(schemas).toSorted()).toEqual([...own, ...ofTheContract, ...ofKmip].toSorted());
  for (const [, name = ""] of JSON.stringify(document).matchAll(/#\/components\/schemas\/(\w+)/g))
    expect(schemas).toHaveProperty(name);
});
