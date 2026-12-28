import { useState } from "react";

import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { CheckboxGroup } from "./CheckboxGroup";

const names = ["Activate", "Create", "Decrypt", "Destroy", "Encrypt", "Get", "Locate", "Query"];
const options = names.map((name) => ({ value: name, label: name }));

function Samples() {
  const [value, setValue] = useState(["Query", "Locate"]);
  return (
    <Stack>
      <CheckboxGroup
        label="Operations"
        hint="Any other is refused."
        actions={
          <Button
            label="All"
            size="small"
            onPress={() => {
              setValue(names);
            }}
          />
        }
        options={options}
        value={value}
        onChange={setValue}
      />
      <CheckboxGroup
        label="With one that is not known"
        options={options.slice(0, 2)}
        value={["Create", "Other"]}
        onChange={setValue}
      />
      <CheckboxGroup
        label="Not now"
        disabled
        options={options.slice(0, 2)}
        value={value}
        onChange={setValue}
      />
    </Stack>
  );
}

export const gallery: GalleryEntry = {
  component: "CheckboxGroup",
  about:
    "Some of those that are known, when their order means nothing: the operations of a client. When the order counts it is an ItemList, and a mask of KMIP is a MaskInput.",
  samples: [{ title: "With a button for all, and its states", show: () => <Samples /> }],
};
