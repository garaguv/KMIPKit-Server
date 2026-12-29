import { expect, test } from "vitest";

import type { Sentence } from "#lib/sentence";
import { act, refusedKmip, renderAlone, screen } from "#test";
import { kmipReply } from "#lib/kmip";

import type { Help } from "./help";
import { language } from "./language";
import { type Named, namedIn, useNamed } from "./names";
import { en } from "./names.en";
import { es } from "./names.es";

const id = "clients[](certificate)";
const names = {
  ...{ backend: {}, capability: {}, error: {}, node: {}, outcome: {}, reason: {}, run: {} },
  ...{ secret_data: {}, state_means: {}, task: {}, type: {}, verification: {} },
  journal: { Replace: "Destrucción de una clave que otra ha sustituido" },
  metric: { kmip_requests: "Peticiones atendidas" },
  state: { Destroyed: "Destruido" },
};
const spanish = {
  kmip: {
    Hash: ["Hashes.", "Calcula un hash."],
    "Hash.request.Data": ["Data to hash.", "Los datos."],
  },
  setting: {
    [id]: {
      title: ["The certificate", "El certificado"],
      values: { look: ["To look", "Mirar"] },
    },
  },
} satisfies Help;
const inEnglish = {
  kmip: {
    "Hash.request.Data": ["Data to hash.", "What is hashed."],
    "Log.request.At": ["In seconds since 1970.", "When."],
    "Log.request.Name": ["Names: Name.", ""],
  },
  setting: {},
} satisfies Help;
const named = namedIn(names, spanish, inEnglish);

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

test("a help is said only in the place of the English that it was written for", () => {
  expect(named("kmip", "Hash", "Hashes.")).toBe("Calcula un hash.");
  // A newer server, or a plugin of others with a setting of the same id.
  expect(named("kmip", "Hash", "Hashes, with SHA-3 too.")).toBe("Hashes, with SHA-3 too.");
  expect(named("setting", id, "Its certificate", "title")).toBe("Its certificate");
  expect(named("setting", id, "To look at it", { value: "look" })).toBe("To look at it");
});

test("what the page says in English in the place of the server is under every language", () => {
  expect(named("kmip", "Hash.request.Data", "Data to hash.")).toBe("Los datos.");
  expect(named("kmip", "Log.request.At", "In seconds since 1970.")).toBe("When.");
  expect(named("kmip", "Log.request.Name", "Names: Name.")).toBe("");
});

test.each([
  ["@attributes.Name", "Name."],
  ["@attributes.X_509CertificateSubject", "X.509 Certificate Subject."],
  ["@attributes.RotateDate", "Rotate Date. KMIP 2.1 and 3.0."],
  ["Constraints.Constraint", "Constraint, once for each."],
  ["@attributes.LeaseTime", "Lease Time, in seconds."],
])("a help that has only the name of its field is none: %s", (key, help) => {
  expect(named("kmip", key, help)).toBe("");
});

test("a help that has more than the name is shown", () => {
  for (const help of ["Salt Length, in bytes.", "Salt Length. Required in KMIP 2.x."])
    expect(named("kmip", "CryptographicParameters.SaltLength", help)).toBe(help);
});

test("a component says it in the language of the page", () => {
  function Type() {
    return useNamed()("type", "SymmetricKey", "SymmetricKey");
  }
  renderAlone(<Type />);
  expect(screen.getByText("Symmetric key")).toBeInTheDocument();
  act(() => {
    language.choose("es");
  });
  expect(screen.getByText("Clave simétrica")).toBeInTheDocument();
});

test("a state of an object is said as the standard writes it, the same in every language", () => {
  expect(en.state).toEqual(es.state);
  expect(Object.values(en.state).sort()).toEqual([
    "Active",
    "Compromised",
    "Deactivated",
    "Destroyed",
    "Destroyed Compromised",
    "Pre-Active",
  ]);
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
