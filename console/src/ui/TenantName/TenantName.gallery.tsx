import type { GalleryEntry } from "../gallery";
import { Stack } from "../Stack/Stack";
import { Text } from "../Text/Text";
import { TenantName } from "./TenantName";

export const gallery: GalleryEntry = {
  component: "TenantName",
  about:
    "The organisation that something is of, in a server with several: under its client or, where no client is said, under its object. It is given what `useTenants().of` says, which is nothing in a server with one.",
  samples: [
    {
      title: "Under a client",
      show: () => (
        <Stack gap="none">
          <Text>acme-payroll</Text>
          <TenantName>acme</TenantName>
        </Stack>
      ),
    },
  ],
};
