// @vitest-environment node
import { expect, test, vi } from "vitest";

import { checkerOf, readTexts } from "./check-contract.ts";

// To read the whole document is a second, or some of a machine that does more things.
vi.setConfig({ testTimeout: 30_000 });

const { document, examples, pages } = readTexts();
const check = await checkerOf(document);

/** What is said of the contract with one thing changed in one of its files. */
async function broken(file: string, from: string | RegExp, to: string) {
  const change = (text = "") => {
    const changed = text.replace(from, () => to);
    expect(changed, "the change changes nothing").not.toBe(text);
    return changed;
  };
  if (file === "openapi.yaml") return (await checkerOf(change(document)))(examples, pages);
  return check(new Map([...examples, [file, change(examples.get(file))]]), pages);
}

test("the contract is right as it is", () => {
  expect(check(examples, pages)).toEqual([]);
});

const configuration = "v1/configuration.GET.json";
const settings = "v1/configuration/description.GET.json";
const kmip = "v1/kmip/description.GET.json";
const created = "v1/kmip/operations/_operation.POST.json";

test.each<[string, string, string | RegExp, string, string]>([
  [
    "a field with another name",
    "v1/status.GET.json",
    '"can_serve"',
    '"canServe"',
    "v1/status.GET.json: / must have required property 'can_serve'",
  ],
  [
    "a field that the schema has not",
    "v1/status.GET.json",
    '"can_serve"',
    '"extra": 1, "can_serve"',
    "must NOT have unevaluated properties",
  ],
  [
    "the hash of a password in the place of a secret",
    configuration,
    '"secret": "set"',
    '"secret": "$pbkdf2-sha256$i=600000$a$b"',
    "clients[2].users[0].password_hash: it is a secret, and it is shown",
  ],
  [
    "a setting out of its range",
    configuration,
    '"max_depth": 32',
    '"max_depth": 129',
    "limits.max_depth: it is out of its range",
  ],
  [
    "a setting that is not described",
    configuration,
    '"max_depth"',
    '"most_depth"',
    "limits: most_depth is not a setting",
  ],
  [
    "a client with two certificates",
    configuration,
    '"issuer_and_subject_of": "clients/app.pem"',
    '"issuer_and_subject_of": "clients/app.pem", "certificate_sha256": "00"',
    "it has more than one of clients[](certificate)",
  ],
  [
    "a default out of its range",
    settings,
    '"default": 5432',
    '"default": 0',
    "it is out of its range",
  ],
  [
    "a state that is none",
    "v1/objects.GET.json",
    '"PreActive"',
    '"Preactive"',
    "must be equal to one of the allowed values",
  ],
  [
    "a time that is none",
    "v1/nodes.GET.json",
    "2026-12-24T07:02:11Z",
    "yesterday",
    'must match format "date-time"',
  ],
  [
    "a setting of a kind that is none",
    settings,
    '"kind": "duration"',
    '"kind": "time"',
    "v1/configuration/description.GET.json: /settings/1",
  ],
  [
    "a setting that needs what is not there",
    settings,
    /"audit.send_to"$/m,
    '"audit.sendto"',
    "it needs audit.sendto, which is not a setting",
  ],
  [
    "a page with no such heading",
    settings,
    "#limits-how-much",
    "#limits-how-many",
    "there is no docs/configuration.md#limits-how-many",
  ],
  [
    "two settings with one name",
    settings,
    "plugin.settings(kmip).port",
    "plugin.settings(kmip).host",
    "plugin.settings(kmip).host: two settings have that id",
  ],
  [
    "a sentence that does not say it is one",
    "openapi.yaml",
    /^ {8}failed: .*$/m,
    '        failed: { type: [string, "null"] }',
    "failed: it is a sentence, and does not say so",
  ],
  [
    "a field of KMIP made of nothing",
    kmip,
    '"of": "KeyBlock"',
    '"of": "KeyBlocks"',
    "nothing says what the Structure KeyBlocks is",
  ],
  [
    "an attribute that KMIP does not write so",
    "v1/objects/_id.GET.json",
    '"value": "PKCS_1"',
    '"value": "PKCS1"',
    "PKCS1 is not of KeyFormatType",
  ],
  [
    "an object with what may be a secret in its attributes",
    "v1/objects/_id.GET.json",
    /"attributes": \[/,
    `"attributes": [{ "tag": "CryptographicParameters", "value": [
      { "tag": "InputKeyMaterial", "type": "ByteString", "value": "00" }] },`,
    "objects/_id: InputKeyMaterial may be a secret",
  ],
  [
    "an answer that lacks what it must have",
    created,
    '"UniqueIdentifier"',
    '"PrivateKeyUniqueIdentifier"',
    `${created}: / must have required property 'UniqueIdentifier'`,
  ],
  [
    "an operation that is offered and nobody describes",
    "v1/kmip.GET.json",
    '"Decrypt"',
    '"Archive"',
    "Archive: it is offered, and nothing describes it",
  ],
  [
    "an answer that its description cannot read",
    "kmip/Get.json",
    '"KeyMaterial"',
    '"KeyMaterials"',
    `{"additionalProperty":"KeyMaterials"}`,
  ],
  [
    "an answer in the place of another",
    "kmip/Sign.json",
    '"SignatureData"',
    '"MACData"',
    `kmip/Sign.json: / must NOT have additional properties {"additionalProperty":"MACData"}`,
  ],
  [
    "an answer with a name that the standard has not",
    "kmip/GetAttributes.json",
    '"PKCS_1"',
    '"PKCS1"',
    "kmip/GetAttributes.json: /Attributes/KeyFormatType",
  ],
  [
    "one value where there may be several",
    "kmip/GetAttributes.json",
    /\[\s*"invoices 2026"\s*\]/,
    '"invoices 2026"',
    "kmip/GetAttributes.json: /Attributes/Name must be array",
  ],
  [
    "a refusal that is not of KMIP",
    "kmip/refused_not_allowed.json",
    '"kmip_refused"',
    '"not_allowed"',
    "kmip/refused_not_allowed.json: its code is not_allowed",
  ],
  [
    "a refusal that does not say why",
    "kmip/refused_not_found.json",
    /,\s*"reason": "ObjectNotFound"/,
    "",
    "kmip/refused_not_found.json: it does not say why",
  ],
  [
    "a refusal with the status of another reason",
    "problems/kmip_refused.json",
    '"PermissionDenied"',
    '"InvalidField"',
    "problems/kmip_refused.json: its status is 403, and that of InvalidField is 422",
  ],
  [
    "a code with no example",
    "openapi.yaml",
    /^ {4}\| 409 \| `busy` .*$/m,
    "    | 409 | `busy` | Busy |\n    | 409 | `occupied` | Somebody has it |",
    "occupied: there is no problems/occupied.json",
  ],
  [
    "a problem with a status that is not that of the table",
    "problems/busy.json",
    '"status": 409',
    '"status": 423',
    "problems/busy.json: its status is 423, and that of the table is 409",
  ],
  [
    "a code that the table lacks",
    "openapi.yaml",
    /^ {12}- busy$/m,
    "            - occupied",
    "the table of the codes and the list of Problem differ",
  ],
  [
    "a schema that is not there",
    "openapi.yaml",
    'schemas/Nodes" }',
    'schemas/Node5" }',
    "there is no schema Node5",
  ],
  [
    "a schema that nothing uses",
    "openapi.yaml",
    /^ {4}Nodes:$/m,
    "    Spare: { type: string }\n    Nodes:",
    "nothing uses the schema Spare",
  ],
  [
    "a call that does not say if it leaves a line in the audit trail",
    "openapi.yaml",
    "x-audit: true",
    "x-audits: true",
    "it has no x-audit",
  ],
  [
    "a document that is not OpenAPI",
    "openapi.yaml",
    /^paths:$/m,
    "pathes:",
    "it is not OpenAPI 3.1",
  ],
  [
    "a problem in the file of another",
    "problems/not_allowed.json",
    '"not_allowed"',
    '"changes_off"',
    "problems/not_allowed.json: its code is changes_off",
  ],
  ["what is not JSON", configuration, "{", "", "v1/configuration.GET.json: SyntaxError"],
])("it finds %s", async (_, file, from, to, said) => {
  expect((await broken(file, from, to)).join("\n")).toContain(said);
});

test("a call has its example, and an example its call", () => {
  const others = new Map([...examples, ["v1/node.GET.json", "{}"]]);
  others.delete("v1/nodes.GET.json");
  expect(check(others, pages)).toEqual([
    "listNodes: there is no v1/nodes.GET.json",
    "v1/node.GET.json: it is of no call",
  ]);
});

test("an operation that is described has an answer", () => {
  const others = new Map(examples);
  others.delete("kmip/Decrypt.json");
  expect(check(others, pages)).toEqual([
    "Decrypt: it is described, and there is no kmip/Decrypt.json",
  ]);
  const more = new Map([...examples, ["kmip/Paint.json", "{}"]]);
  expect(check(more, pages)).toEqual(["kmip/Paint.json: it is of no operation"]);
});
