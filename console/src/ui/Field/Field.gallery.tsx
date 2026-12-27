import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Select } from "../Select/Select";
import { Stack } from "../Stack/Stack";
import { TextInput } from "../TextInput/TextInput";

const nothing = () => undefined;

export const gallery: GalleryEntry = {
  component: "Field",
  about:
    "The label, the hint and the error of a control, tied to it. A screen uses the controls that are made with it; to write another control, start from TextInput.",
  samples: [
    {
      title: "In some controls: a hint, an error, what is required, and a button beside the label",
      show: () => (
        <Stack>
          <TextInput
            label="Address"
            hint="An IP address and a port."
            required
            value="127.0.0.1:8443"
            onChange={nothing}
          />
          <Select
            label="Encoding"
            error="The other server does not read XML."
            value="xml"
            options={[
              { value: "ttlv", label: "TTLV" },
              { value: "xml", label: "XML" },
            ]}
            onChange={nothing}
          />
          <TextInput
            label="Path"
            actions={<Button label="Leave the default" size="small" onPress={nothing} />}
            code
            value="/kmip"
            onChange={nothing}
          />
        </Stack>
      ),
    },
  ],
};
