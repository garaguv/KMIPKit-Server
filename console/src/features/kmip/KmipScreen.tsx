import { Card, Grid, type IconName, KeyValueList, Link, Stack, Text } from "#ui";

import { type Kmip, KmipPage } from "./KmipPage";
import { type Task, useTasks } from "./tasks";
import { useTexts } from "./texts";

/** What can be asked of KMIP from here: what is done every day, large; the rest of what has its form; and every operation. */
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
  // What the client may not is not offered.
  const may = ({ operation }: Task) => kmip.operations.includes(operation);
  const all = useTasks();
  const usual: Readonly<Record<string, IconName>> = {
    Create: "plus",
    Locate: "search",
    Encrypt: "lock",
  };
  const make = ["CreateKeyPair", "Register"];
  const withNoKey = ["Hash", "RNGRetrieve"];
  const others: { label: string; what: string; tasks: Task[] }[] = [
    {
      label: t.home.make,
      what: t.home.makeWhat,
      tasks: all.filter(({ operation }) => make.includes(operation)),
    },
    {
      label: t.home.use,
      what: t.home.useWhat,
      tasks: all.filter(
        ({ operation }) => !(operation in usual) && ![...make, ...withNoKey].includes(operation),
      ),
    },
    {
      label: t.home.noKey,
      what: t.home.noKeyWhat,
      tasks: all.filter(({ operation }) => withNoKey.includes(operation)),
    },
  ];
  return (
    <Stack gap="vast">
      <Text muted>
        {t.home.asks(kmip.client)} {kmip.secret_material ? t.home.leave : t.home.stay}
      </Text>
      <Grid fill>
        {all.filter(may).map(({ operation, to, title, description }) => {
          const icon = usual[operation];
          return icon && <Card key={to} {...{ to, icon, title, description }} />;
        })}
      </Grid>
      <KeyValueList
        items={[
          ...others.flatMap(({ label, what, tasks }) => {
            const offered = tasks.filter(may);
            return offered.length === 0
              ? []
              : {
                  label,
                  value: (
                    <Stack gap="medium">
                      <Text muted>{what}</Text>
                      {offered.map(({ to, title, description }) => (
                        <Stack key={to} gap="none">
                          <Link to={to}>{title}</Link>
                          <Text size="small" muted>
                            {description}
                          </Text>
                        </Stack>
                      ))}
                    </Stack>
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
