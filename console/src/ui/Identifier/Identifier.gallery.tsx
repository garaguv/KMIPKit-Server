import type { GalleryEntry } from "../gallery";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Identifier } from "./Identifier";

const id = "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11";
const fingerprint = "9a42b5bb459765696a7d3ec08796d0775c3021886279295d460495c5c5d8a66f";

export const gallery: GalleryEntry = {
  component: "Identifier",
  about:
    "What a program calls a thing: an identifier, a fingerprint, the path of a setting. A value or a name of the file in the middle of a text is a Code.",
  samples: [
    {
      title: "Make the window narrow to see how they are cut",
      show: () => (
        <KeyValueList
          items={[
            {
              label: "An object, whose screen it goes to",
              value: <Identifier to={`/objects/${id}`}>{id}</Identifier>,
            },
            { label: "A fingerprint", value: <Identifier>{fingerprint}</Identifier> },
            {
              label: "A setting",
              value: <Identifier>clients[2].users[0].password_hash</Identifier>,
            },
            { label: "A short one", value: <Identifier>5f3a91c2</Identifier> },
          ]}
        />
      ),
    },
  ],
};
