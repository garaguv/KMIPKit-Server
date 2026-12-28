import type { ConsolePath } from "#lib/path";
import { Card, Grid, KeyValueList, Link, Stack, Text } from "#ui";

import { type Kmip, KmipPage } from "./KmipPage";
import { useTexts } from "./texts";
import { small } from "./uses";

/** What can be asked of KMIP from here: what is done every day, each with its form, and everything else. */
export function KmipScreen() {
  const t = useTexts();
  return (
    <KmipPage title={t.title} description={t.description}>
      {(kmip) => <Home kmip={kmip} />}
    </KmipPage>
  );
}

function Home({ kmip }: { kmip: Kmip }) {
  const t = useTexts();
  const groups = [
    {
      ...t.home.make,
      forms: [
        { operation: "Create", to: "/kmip/create", ...t.create },
        { operation: "CreateKeyPair", to: "/kmip/create-pair", ...t.pair },
        { operation: "Register", to: "/kmip/register", ...t.register },
      ],
    },
    {
      ...t.home.find,
      forms: [{ operation: "Locate", to: "/kmip/find", ...t.find }],
    },
    {
      ...t.home.use,
      forms: small.map((it) => ({ operation: it, to: `/kmip/use/${it}`, ...t.use[it] })),
    },
  ] as const satisfies { forms: { operation: string; to: ConsolePath; title: string }[] }[];
  return (
    <Stack>
      <KeyValueList
        items={[
          { label: t.home.client, value: kmip.client },
          { label: t.home.secrets, value: kmip.secret_material ? t.home.leave : t.home.stay },
        ]}
      />
      <Grid>
        {groups.map(({ title, description, forms }) => {
          // What the client may not is not offered.
          const offered = forms.filter(({ operation }) => kmip.operations.includes(operation));
          return (
            offered.length > 0 && (
              <Card key={title} title={title} description={description}>
                <Stack gap="medium">
                  {offered.map((form) => (
                    <Stack key={form.to} gap="none">
                      <Link to={form.to}>{form.title}</Link>
                      <Text size="small" muted>
                        {form.description}
                      </Text>
                    </Stack>
                  ))}
                </Stack>
              </Card>
            )
          );
        })}
        <Card title={t.home.rest.title} description={t.home.rest.description}>
          <Link to="/kmip/operations">{t.operations.title}</Link>
        </Card>
      </Grid>
    </Stack>
  );
}
