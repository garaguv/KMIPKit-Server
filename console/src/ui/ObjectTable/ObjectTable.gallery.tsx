import type { GalleryEntry } from "../gallery";
import { ObjectTable } from "./ObjectTable";

const known = {
  names: ["payroll 2026"],
  state: "Active",
  key_gone: false,
  object_type: "SymmetricKey",
  algorithm: "AES",
  length: 256,
  curve: null,
  certificate_type: null,
  secret_data_type: null,
  owner: "app",
  initial_date: "2026-12-27T18:20:33Z",
} as const;

export const gallery: GalleryEntry = {
  component: "ObjectTable",
  about: "Every list of objects: the same columns in the same order, wherever they come from.",
  samples: [
    {
      title: "Of all the clients",
      show: () => (
        <ObjectTable
          caption="Objects"
          objects={[
            { id: "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11", known },
            {
              id: "9b2e01aa-90c3-4bd2-8f5e-77a1c02d6e54",
              known: {
                ...known,
                names: [],
                state: "Deactivated",
                key_gone: true,
                owner: "reports",
              },
            },
          ]}
        />
      ),
    },
    {
      title: "Of one client, and one of which only the identifier came",
      show: () => (
        <ObjectTable
          caption="Objects of app"
          ofOneOwner
          objects={[
            { id: "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11", known },
            { id: "9b2e01aa-90c3-4bd2-8f5e-77a1c02d6e54" },
          ]}
        />
      ),
    },
  ],
};
