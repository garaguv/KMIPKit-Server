import type { Schemas } from "#api";
import { defaultTenant } from "#lib/tenant";
import { Alert, Text } from "#ui";

import { isOf, type ObjectDetail } from "./operations";
import { useTexts } from "./texts";

/** That the object is not of who is signed in, as whom KMIP is asked (decision 0103): the server will refuse it all. */
export function NotOurs({ object, kmip }: { object: ObjectDetail; kmip: Schemas["Kmip"] }) {
  const t = useTexts();
  if (isOf(object, kmip)) return null;
  const { owner, tenant } = object;
  const [title, description] =
    tenant === defaultTenant
      ? [t.notTheirs.title(owner), t.notTheirs.description(kmip.client)]
      : [t.otherTenant.title(tenant), t.otherTenant.description(kmip.client)];
  return (
    <Alert tone="warning" title={title}>
      <Text>{description}</Text>
    </Alert>
  );
}
