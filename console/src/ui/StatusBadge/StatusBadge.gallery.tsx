import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { named, type NamedState } from "./named";
import { StatusBadge } from "./StatusBadge";

export const gallery: GalleryEntry = {
  component: "StatusBadge",
  about:
    "How something is. The word says it, and the icon and the colour help to find it in a table. A state that the server names is given by its kind and its name, and never by a word of the screen.",
  samples: [
    {
      title: "The states that have a name, by their kind",
      show: () => (
        <KeyValueList
          items={Object.entries(named).map(([kind, names]) => ({
            label: kind,
            value: (
              <Inline>
                {Object.keys(names).map((name) => (
                  <StatusBadge key={name} kind={kind as NamedState} name={name} />
                ))}
              </Inline>
            ),
          }))}
        />
      ),
    },
    {
      title: "Every tone, for what has no name",
      show: () => (
        <Inline>
          <StatusBadge tone="neutral" label="Not used" />
          <StatusBadge tone="success" label="Sent" />
          <StatusBadge tone="info" label="Restoring" />
          <StatusBadge tone="warning" label="Expires soon" />
          <StatusBadge tone="danger" label="Expired" />
        </Inline>
      ),
    },
  ],
};
