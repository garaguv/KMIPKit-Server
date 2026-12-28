import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { act, refusedKmip, renderAlone, screen } from "#test";
import { kmipReply } from "#lib/kmip";

import { language } from "./language";
import { type Named, namedIn, useNamed } from "./names";
import { en } from "./names.en";
import { es } from "./names.es";

const id = "clients[](certificate)";
const named = namedIn({
  ...{ backend: {}, capability: {}, error: {}, node: {}, outcome: {}, reason: {}, run: {} },
  ...{ task: {}, verification: {} },
  journal: { Replace: "Destrucción de una clave que otra ha sustituido" },
  metric: { kmip_requests: "Peticiones atendidas" },
  setting: { [id]: { title: "El certificado", values: { look: "Mirar" } } },
  state: { Destroyed: "Destruido" },
});

test("what has a name is said by its kind and its name", () => {
  expect(named("state", "Destroyed", "Destroyed")).toBe("Destruido");
  expect(named("metric", "kmip_requests", "Requests answered")).toBe("Peticiones atendidas");
  expect(named("journal", "Replace", "Replace")).toMatch(/^Destrucción/);
  expect(named("setting", id, "The certificate", "title")).toBe("El certificado");
  expect(named("setting", id, "To look", { value: "look" })).toBe("Mirar");
});

test("when the page has no text the server speaks", () => {
  expect(named("state", "Archived", "Archived")).toBe("Archived");
  expect(named("state", "constructor", "constructor")).toBe("constructor");
  expect(named("setting", "listen", "Where it listens", "title")).toBe("Where it listens");
  expect(named("setting", id, "By which it is known.", "summary")).toBe("By which it is known.");
  expect(named("setting", id, "To change", { value: "change" })).toBe("To change");
});

test("a component says it in the language of the page", () => {
  function State() {
    return useNamed()("state", "PreActive", "PreActive");
  }
  renderAlone(<State />);
  expect(screen.getByText("Not active yet")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText("Todavía no activo")).toBeInTheDocument();
});

test("a sentence of the server is what is said, and never the name: the types refuse it", () => {
  const sentence = "the catalogue is not available" as Sentence;
  expect(named("error", "new_code", sentence)).toBe(sentence);
  // It does not compile if a Sentence could be the name.
  const refused: Sentence extends Parameters<Named>[1] ? never : true = true;
  expect(refused).toBe(true);
});

// The Result Reason enumeration of KMIP 3.0 (section 11.48, table 595), and the one that only 2.1 has, Unknown Object
// Group. It is here because no answer gives it: the description of KMIP has what the payloads are made of.
const reasons = [
  "Item Not Found",
  "Response Too Large",
  "Authentication Not Successful",
  "Invalid Message",
  "Operation Not Supported",
  "Missing Data",
  "Invalid Field",
  "Feature Not Supported",
  "Operation Canceled By Requester",
  "Cryptographic Failure",
  "Permission Denied",
  "Object Archived",
  "Application Namespace Not Supported",
  "Key Format Type Not Supported",
  "Key Compression Type Not Supported",
  "Encoding Option Error",
  "Key Value Not Present",
  "Attestation Required",
  "Attestation Failed",
  "Sensitive",
  "Not Extractable",
  "Object Already Exists",
  "Invalid Ticket",
  "Usage Limit Exceeded",
  "Numeric Range",
  "Invalid Data Type",
  "Read Only Attribute",
  "Multi Valued Attribute",
  "Unsupported Attribute",
  "Attribute Instance Not Found",
  "Attribute Not Found",
  "Attribute Read Only",
  "Attribute Single Valued",
  "Bad Cryptographic Parameters",
  "Bad Password",
  "Codec Error",
  "Illegal Object Type",
  "Incompatible Cryptographic Usage Mask",
  "Internal Server Error",
  "Invalid Asynchronous Correlation Value",
  "Invalid Attribute",
  "Invalid Attribute Value",
  "Invalid Correlation Value",
  "Invalid CSR",
  "Invalid Object Type",
  "Key Wrap Type Not Supported",
  "Missing Initialization Vector",
  "Non Unique Name Attribute",
  "Object Destroyed",
  "Object Not Found",
  "Not Authorised",
  "Server Limit Exceeded",
  "Unknown Enumeration",
  "Unknown Message Extension",
  "Unknown Tag",
  "Unsupported Cryptographic Parameters",
  "Unsupported Protocol Version",
  "Wrapping Object Archived",
  "Wrapping Object Destroyed",
  "Wrapping Object Not Found",
  "Wrong Key Lifecycle State",
  "Protection Storage Unavailable",
  "PKCS#11 Codec Error",
  "PKCS#11 Invalid Function",
  "PKCS#11 Invalid Interface",
  "Private Protection Storage Unavailable",
  "Public Protection Storage Unavailable",
  "Unknown Object Group",
  "Constraint Violation",
  "Duplicate Process Request",
  "Circular Link Error",
  "General Failure",
];
/** As the JSON of KMIP writes a name (KMIP Profiles 3.0, 5.5.1.1). */
const inJson = (name: string) => name.replace("#", "_").replaceAll(" ", "");

test.each(Object.entries({ en, es }))(
  "every reason of KMIP is said by its name in the standard and what it means: %s",
  (_, names) => {
    for (const reason of reasons) {
      const code = inJson(reason);
      expect(namedIn(names)("error", code, code)).toMatch(new RegExp(`^${reason}: .+\\.$`));
    }
  },
);

test("what the examples of the contract refuse has its reason among them", () => {
  for (const why of ["refused", "refused_not_allowed", "refused_not_found"] as const)
    expect(reasons.map(inJson)).toContain(kmipReply(refusedKmip(why))?.reason);
});
