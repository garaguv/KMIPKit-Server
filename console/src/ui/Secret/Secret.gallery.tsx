import type { GalleryEntry } from "../gallery";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Secret } from "./Secret";

export const gallery: GalleryEntry = {
  component: "Secret",
  about: "What the server says of a secret. It takes no value: there is no way of showing one.",
  samples: [
    {
      title: "Set, with the place it comes from; set; and not set",
      show: () => (
        <KeyValueList
          items={[
            {
              label: "In the configuration",
              value: <Secret set from="clients[2].users[0].password_hash" />,
            },
            { label: "The password of a user", value: <Secret set /> },
            { label: "That of another", value: <Secret set={false} /> },
          ]}
        />
      ),
    },
  ],
};
