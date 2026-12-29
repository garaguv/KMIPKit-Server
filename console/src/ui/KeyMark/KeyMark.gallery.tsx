import type { GalleryEntry } from "../gallery";
import { Identifier } from "../Identifier/Identifier";
import { Inline } from "../Inline/Inline";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { Stack } from "../Stack/Stack";
import { named } from "../StatusBadge/named";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { KeyMark } from "./KeyMark";

const id = "7f1c7f0e-2f0e-4b53-9d1c-1d5a0c3e8a11";
const others = [id, "9b2e01aa-90c3-4bd2-8f5e-77a1c02d6e54", "1", "2", "3"];

export const gallery: GalleryEntry = {
  component: "KeyMark",
  about:
    "The blade of an object, cut by its identifier: the same one in every place where the object is. It goes before the name of an object, and nothing else has one: not a client, nor a request. Its metal is the state, which a StatusBadge says in words.",
  samples: [
    {
      title: "The metal of each state, and one that this page does not know",
      show: () => (
        <KeyValueList
          items={[...Object.keys(named.state), "Lost"].map((state) => ({
            label: state,
            value: (
              <Inline gap="medium">
                <KeyMark identifier={id} state={state} />
                <StatusBadge kind="state" name={state} />
              </Inline>
            ),
          }))}
        />
      ),
    },
    {
      title: "Each identifier has its own",
      show: () => (
        <Stack gap="small">
          {others.map((it) => (
            <Inline key={it} gap="medium">
              <KeyMark identifier={it} state="Active" />
              <Identifier>{it}</Identifier>
            </Inline>
          ))}
        </Stack>
      ),
    },
    {
      title: "Where its state is not known",
      show: () => (
        <Inline gap="medium">
          <KeyMark identifier={id} />
          <Identifier>{id}</Identifier>
        </Inline>
      ),
    },
    {
      title: "Large, on the page of the object",
      show: () => (
        <Inline gap="huge">
          <KeyMark identifier={id} state="Active" size="large" />
          <KeyMark identifier={id} state="Compromised" size="large" />
          <KeyMark identifier={id} state="Destroyed" size="large" />
        </Inline>
      ),
    },
  ],
};
