import type { ConsolePath } from "#lib/path";
import { Card, Grid, type IconName, Inline, KeyValueList, Link, Stack, Text } from "#ui";

import { type Kmip, KmipPage } from "./KmipPage";
import { useTexts } from "./texts";
import { small } from "./uses";

/** What can be asked of KMIP from here: what is done every day, large; the rest of what has its form; and every operation. */
export function KmipScreen() {
  const t = useTexts();
  return (
    <KmipPage title={t.title} description={t.description}>
      {(kmip) => <Home kmip={kmip} />}
    </KmipPage>
  );
}

interface Task {
  operation: string;
  to: ConsolePath;
  title: string;
  description: string;
}

function Home({ kmip }: { kmip: Kmip }) {
  const t = useTexts();
  // What the client may not is not offered.
  const may = ({ operation }: Task) => kmip.operations.includes(operation);
  const uses = small.map((it): Task => ({ operation: it, to: `/kmip/use/${it}`, ...t.use[it] }));
  const usual: (Task & { icon: IconName })[] = [
    { operation: "Create", to: "/kmip/create", icon: "plus", ...t.create },
    { operation: "Locate", to: "/kmip/find", icon: "search", ...t.find },
    ...uses
      .filter(({ operation }) => operation === "Encrypt")
      .map((it) => ({ ...it, icon: "lock" as const })),
  ];
  const withNoKey = ["Hash", "RNGRetrieve"];
  const others: { label: string; tasks: Task[] }[] = [
    {
      label: t.home.make,
      tasks: [
        { operation: "CreateKeyPair", to: "/kmip/create-pair", ...t.pair },
        { operation: "Register", to: "/kmip/register", ...t.register },
      ],
    },
    {
      label: t.home.use,
      tasks: uses.filter(({ operation }) => ![...withNoKey, "Encrypt"].includes(operation)),
    },
    {
      label: t.home.noKey,
      tasks: uses.filter(({ operation }) => withNoKey.includes(operation)),
    },
  ];
  return (
    <Stack gap="vast">
      <Text muted>
        {t.home.asks(kmip.client)} {kmip.secret_material ? t.home.leave : t.home.stay}
      </Text>
      <Grid fill>
        {usual.filter(may).map(({ to, icon, title, description }) => (
          <Card key={to} {...{ to, icon, title, description }} />
        ))}
      </Grid>
      <KeyValueList
        items={[
          ...others.flatMap(({ label, tasks }) => {
            const offered = tasks.filter(may);
            return offered.length === 0
              ? []
              : {
                  label,
                  value: (
                    <Inline gap="large">
                      {offered.map(({ to, title }) => (
                        <Link key={to} to={to}>
                          {title}
                        </Link>
                      ))}
                    </Inline>
                  ),
                };
          }),
          {
            label: t.home.rest(kmip.operations.length),
            value: (
              <Stack gap="none">
                <Link to="/kmip/operations">{t.operations.title}</Link>
                <Text size="small" muted>
                  {t.home.restOf}
                </Text>
              </Stack>
            ),
          },
        ]}
      />
    </Stack>
  );
}
