import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { ObjectKind } from "./ObjectKind";

const nothing = {
  algorithm: null,
  length: null,
  curve: null,
  certificate_type: null,
  secret_data_type: null,
};
const objects = [
  { ...nothing, object_type: "SymmetricKey", algorithm: "AES", length: 256 },
  { ...nothing, object_type: "PrivateKey", algorithm: "RSA", length: 3072 },
  { ...nothing, object_type: "PublicKey", algorithm: "ECDSA", length: 256, curve: "P_256" },
  { ...nothing, object_type: "Certificate", certificate_type: "X_509" },
  { ...nothing, object_type: "SecretData", secret_data_type: "Password" },
  { ...nothing, object_type: "OpaqueObject" },
  { ...nothing, object_type: "PGPKey", algorithm: "RSA", length: 2048 },
  { ...nothing, object_type: "Group" },
];

export const gallery: GalleryEntry = {
  component: "ObjectKind",
  about:
    "Exactly what an object is, wherever it is said. The name of KMIP is in its tooltip. A type that the page does not know is said by its name.",
  samples: [
    {
      title: "Each type",
      show: () => (
        <Stack gap="small">
          {objects.map((object) => (
            <ObjectKind key={object.object_type} object={object} />
          ))}
        </Stack>
      ),
    },
    {
      title: "In the row of a table",
      show: () => objects[0] && <ObjectKind object={objects[0]} passing />,
    },
  ],
};
