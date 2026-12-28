import { useState } from "react";

import { Button } from "../Button/Button";
import { Disclosure } from "../Disclosure/Disclosure";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { TextInput } from "../TextInput/TextInput";
import { GoTo } from "./GoTo";

const nothing = () => undefined;

function Sample() {
  const [times, setTimes] = useState(0);
  return (
    <Stack>
      <Button
        label="Go to the name of the second"
        onPress={() => {
          setTimes(times + 1);
        }}
      />
      <Disclosure title="Clients" path="sample">
        {["backup", "reports"].map((name, at) => (
          <Disclosure key={name} title={name} path={`sample[${at}]`}>
            <TextInput label="Name" path={`sample[${at}].name`} value={name} onChange={nothing} />
          </Disclosure>
        ))}
      </Disclosure>
      {times > 0 && <GoTo key={times} path="sample[1].name" />}
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "GoTo",
  about:
    "Goes to a place of the page that an address or a search names, whatever is closed around it. A Form goes by itself to what the server found wrong.",
  samples: [{ title: "Press it with everything closed, and again", show: () => <Sample /> }],
};
