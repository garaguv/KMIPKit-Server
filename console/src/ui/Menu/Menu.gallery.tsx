import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { Menu, type MenuItem } from "./Menu";

const items: MenuItem[] = [
  { label: "Activate", icon: "check", onPress: () => undefined },
  { label: "Change its attributes", onPress: () => undefined },
  { label: "Destroy", tone: "danger", icon: "danger", onPress: () => undefined },
  { label: "Take the key out", icon: "download", why: "This key never leaves the server." },
];

export const gallery: GalleryEntry = {
  component: "Menu",
  about:
    "Several actions of one thing. One or two are a Button each. Another screen is a Link, and one of a few values a Select.",
  samples: [
    {
      title: "In a header, and in a row",
      show: () => (
        <Inline>
          <Menu label="Actions" items={items} />
          <Menu label="Actions of payroll 2026" items={items} iconOnly />
        </Inline>
      ),
    },
    {
      title: "In groups, and with what has to be known before",
      show: () => (
        <Menu
          label="Actions"
          items={[
            { label: "Encrypt", group: "Use it", why: "It is not active any more." },
            {
              label: "Decrypt",
              group: "Use it",
              hint: "Only for some clients.",
              onPress: () => undefined,
            },
            { label: "Destroy", group: "Change it", tone: "danger", onPress: () => undefined },
          ]}
        />
      ),
    },
    {
      title: "A filter, that counts and that does not",
      show: () => (
        <Inline>
          <Menu label="State: Active" items={items} chip="on" />
          <Menu label="State: Destroyed" items={items} chip="off" />
        </Inline>
      ),
    },
  ],
};
