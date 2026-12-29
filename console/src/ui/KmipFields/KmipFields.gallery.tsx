import { useState } from "react";

import type { KmipValues } from "#lib/kmip";
import type { Sentence } from "#lib/sentence";

import { Form } from "../Form/Form";
import type { GalleryEntry } from "../gallery";
import { type KmipDescription, KmipFields } from "./KmipFields";

const one = (type: string, of: string | null = null) => [{ type, of }];
const says = (text: string) => text as Sentence;

/** A little of what `describeKmip` gives. */
const kmip: KmipDescription = {
  version: "3.0",
  operations: [],
  attributes: [
    { tag: "Comment", values: one("TextString"), many: false },
    {
      tag: "CryptographicUsageMask",
      values: one("Integer", "CryptographicUsageMask"),
      many: false,
      summary: says("Cryptographic Usage Mask: what the object may be used for."),
    },
    { tag: "Name", values: one("TextString"), many: true },
    { tag: "ProtectionPeriod", values: one("Interval"), many: false },
    { tag: "Sensitive", values: one("Boolean"), many: false },
  ],
  objects: [
    { object_type: "Certificate", tag: "Certificate", structure: "Certificate" },
    { object_type: "SymmetricKey", tag: "SymmetricKey", structure: "SymmetricKey" },
  ],
  structures: {
    Certificate: [
      { tag: "CertificateType", values: one("Enumeration", "CertificateType"), required: true },
      { tag: "CertificateValue", values: one("ByteString"), required: true },
    ],
    KeyBlock: [
      { tag: "KeyFormatType", values: one("Enumeration", "KeyFormatType"), required: true },
      { tag: "KeyMaterial", values: one("ByteString"), required: true, secret: true },
    ],
    ProtocolVersion: [
      { tag: "ProtocolVersionMajor", values: one("Integer"), required: true },
      { tag: "ProtocolVersionMinor", values: one("Integer"), required: true },
    ],
    RevocationReason: [
      {
        tag: "RevocationReasonCode",
        values: one("Enumeration", "RevocationReasonCode"),
        required: true,
      },
      { tag: "RevocationMessage", values: one("TextString") },
    ],
    SymmetricKey: [{ tag: "KeyBlock", values: one("Structure", "KeyBlock"), required: true }],
  },
  enumerations: {
    CertificateType: ["X_509", "PGP"],
    KeyFormatType: ["Raw", "TransparentSymmetricKey"],
    ObjectType: ["Certificate", "SymmetricKey"],
    QueryFunction: ["QueryOperations", "QueryObjects", "QueryServerInformation"],
    RevocationReasonCode: ["Unspecified", "KeyCompromise", "Superseded"],
  },
  masks: { CryptographicUsageMask: ["Sign", "Verify", "Encrypt", "Decrypt"] },
};

const revoke = [
  {
    tag: "UniqueIdentifier",
    values: [...one("Identifier"), ...one("NameReference")],
    required: true,
    summary: says("Unique Identifier: the object."),
  },
  { tag: "RevocationReason", values: one("Structure", "RevocationReason") },
  { tag: "CompromiseOccurrenceDate", values: one("DateTime") },
];
const register = [
  { tag: "ObjectType", values: one("Enumeration", "ObjectType"), required: true },
  { tag: "Attributes", values: one("Structure", "@attributes"), required: true },
  { tag: null, values: one("Structure", "@object"), required: true },
];
const several = [
  { tag: "QueryFunction", values: one("Enumeration", "QueryFunction"), repeated: true },
  { tag: "ProtocolVersion", values: one("Structure", "ProtocolVersion"), repeated: true },
  { tag: "ValidationProfile", values: one("TextString"), repeated: true },
];

interface SampleProps {
  of: string;
  fields: typeof register | typeof revoke | typeof several;
  start?: KmipValues;
}

function Sample({ of, fields, start = {} }: SampleProps) {
  const [value, setValue] = useState(start);
  return (
    <Form submitLabel="Send" onSubmit={() => undefined}>
      <KmipFields kmip={kmip} fields={fields} of={of} value={value} onChange={setValue} />
    </Form>
  );
}

export const gallery: GalleryEntry = {
  component: "KmipFields",
  about:
    "The controls of some fields of KMIP, whatever they are, made from what the server describes: the request of an operation, the value of an attribute, the reason of a Revoke. A form that asks in other words for a few of them has its own controls. It goes in a Form.",
  samples: [
    {
      title: "A value of several types, a structure that may be left out and a date",
      show: () => <Sample of="Revoke.request" fields={revoke} />,
    },
    {
      title: "Some attributes, and an object with a secret in it",
      show: () => (
        <Sample
          of="Register.request"
          fields={register}
          start={{
            ObjectType: "SymmetricKey",
            Attributes: {
              Name: ["payroll", "payroll 2026"],
              CryptographicUsageMask: ["Encrypt", "Decrypt"],
              Sensitive: undefined,
            },
            SymmetricKey: { KeyBlock: { KeyFormatType: "Raw", KeyMaterial: "00".repeat(16) } },
          }}
        />
      ),
    },
    {
      title: "A certificate, which may come from a PEM",
      show: () => (
        <Sample of="Register.request" fields={register} start={{ ObjectType: "Certificate" }} />
      ),
    },
    {
      title: "What may be there several times",
      show: () => (
        <Sample
          of="Query.request"
          fields={several}
          start={{ ProtocolVersion: [{ ProtocolVersionMajor: 2, ProtocolVersionMinor: 1 }] }}
        />
      ),
    },
  ],
};
