import type { Help } from "./help";

/**
 * What the page says in English in the place of the server: where a form has a control that the text does not know of,
 * as a calendar or the unit of a length of time. The ID Placeholder is of a request with several operations, and the
 * page sends one. An empty text is not shown, in any language.
 */
export const en: Help = {
  kmip: {
    "ReKey.request.UniqueIdentifier": [
      "Unique Identifier of the key to replace. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key to replace.",
    ],
    "ReKey.request.Offset": [
      "Offset: seconds between the Initial Date and the Activation Date of the new key.",
      "Offset: the time between the Initial Date and the Activation Date of the new key.",
    ],
    "Check.request.UniqueIdentifier": [
      "Unique Identifier of the object to check. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to check.",
    ],
    "Check.request.LeaseTime": [
      "Lease Time the client wants, in seconds.",
      "Lease Time the client wants.",
    ],
    "Get.request.UniqueIdentifier": [
      "Unique Identifier of the object to return. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to return.",
    ],
    "GetAttributes.request.UniqueIdentifier": [
      "Unique Identifier of the object whose attributes are wanted. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object whose attributes are wanted.",
    ],
    "GetAttributeList.request.UniqueIdentifier": [
      "Unique Identifier of the object whose attributes are listed. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object whose attributes are listed.",
    ],
    "AddAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to add the attribute to. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to add the attribute to.",
    ],
    "ModifyAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to modify. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to modify.",
    ],
    "DeleteAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to delete the attribute from. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to delete the attribute from.",
    ],
    "GetUsageAllocation.request.UniqueIdentifier": [
      "Unique Identifier of the object whose usage is reserved. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object whose usage is reserved.",
    ],
    "Activate.request.UniqueIdentifier": [
      "Unique Identifier of the object to activate. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to activate.",
    ],
    "Revoke.request.UniqueIdentifier": [
      "Unique Identifier of the object to revoke. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to revoke.",
    ],
    "Revoke.request.CompromiseOccurrenceDate": [
      "Compromise Occurrence Date: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch.",
      "Compromise Occurrence Date: when the key was compromised, if that is the reason and it is known.",
    ],
    "Destroy.request.UniqueIdentifier": [
      "Unique Identifier of the object to destroy. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to destroy.",
    ],
    "ReKeyKeyPair.request.UniqueIdentifier": [
      "The identifier of the private key of the pair to replace. None, only in KMIP 2.x, means the ID Placeholder.",
      "The identifier of the private key of the pair to replace.",
    ],
    "ReKeyKeyPair.request.Offset": [
      "Offset: seconds between the Initial Date and the Activation Date of the new key pair.",
      "Offset: the time between the Initial Date and the Activation Date of the new key pair.",
    ],
    "Encrypt.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "Decrypt.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "Sign.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "SignatureVerify.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "MAC.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "MACVerify.request.UniqueIdentifier": [
      "Unique Identifier of the key. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the key.",
    ],
    "Export.request.UniqueIdentifier": [
      "Unique Identifier of the object to export. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to export.",
    ],
    "AdjustAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to adjust. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to adjust.",
    ],
    "SetAttribute.request.UniqueIdentifier": [
      "Unique Identifier of the object to set the attribute of. None, only in KMIP 2.x, means the ID Placeholder.",
      "Unique Identifier of the object to set the attribute of.",
    ],
    "Deactivate.request.DeactivationDate": [
      "Deactivation Date: when the deactivation happened, in seconds since the Unix epoch.",
      "Deactivation Date: when the deactivation happened.",
    ],
    "@attributes.CertificateSubjectCN": ["Certificate Attributes: Certificate Subject CN.", ""],
    "@attributes.CertificateIssuerCN": ["Certificate Attributes: Certificate Issuer CN.", ""],
    "@attributes.CertifyCounter": ["Counters: Certify Counter. KMIP 3.0.", ""],
    "@attributes.CertificateLink": [
      "Links: Certificate Link. KMIP 3.0, like every link below.",
      "",
    ],
    "@attributes.DerivationObjectLink": [
      "Derivation Base Object Link (the tag table calls it Derivation Object Link).",
      "The object from which this one was derived.",
    ],
    "@attributes.RotateAutomatic": [
      "Rotate Automatic. KMIP 2.1 and 3.0, like every rotate attribute.",
      "",
    ],
  },
  setting: {},
};
