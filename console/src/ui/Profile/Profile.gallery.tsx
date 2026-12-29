import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Profile } from "./Profile";

const names = ["ana", "Víctor García", "reports.nightly", "机器", "operator"];

export const gallery: GalleryEntry = {
  component: "Profile",
  about:
    "Who is here, with a face made from their name, and over it what is theirs. There is one, at the foot of the navigation.",
  samples: [
    {
      title: "The same name has always the same colour",
      show: () => (
        <Stack gap="small">
          {names.map((name) => (
            <Profile key={name} name={name} of="operations">
              {(close) => <Button label="Sign out" onPress={close} />}
            </Profile>
          ))}
        </Stack>
      ),
    },
  ],
};
