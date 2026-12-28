import { Code, Select, Stack, Table, Text } from "#ui";

import { Described, KmipPage } from "./KmipPage";
import { useTexts } from "./texts";
import { useVersion, versions } from "./version";

/** Every operation that the server describes in a version of KMIP. */
export function OperationsScreen() {
  const t = useTexts();
  const [version, setVersion] = useVersion();
  return (
    <KmipPage title={t.operations.title} description={t.operations.description} inside={[]}>
      {(kmip) => (
        <Stack>
          <Select
            label={t.operations.version}
            options={versions.map((it) => ({ value: it, label: t.operations.kmip(it) }))}
            value={version}
            onChange={setVersion}
          />
          <Described version={version}>
            {({ operations }) => {
              const may = operations.filter(({ name }) => kmip.operations.includes(name));
              const others = operations.filter(({ name }) => !kmip.operations.includes(name));
              return (
                <>
                  <Table
                    caption={t.operations.title}
                    captionHidden
                    columns={[
                      {
                        key: "name",
                        label: t.operations.operation,
                        cell: ({ name }: (typeof may)[number]) => <Code>{name}</Code>,
                      },
                      {
                        key: "summary",
                        label: t.operations.does,
                        cell: ({ summary }) => <Text fromServer>{summary}</Text>,
                      },
                    ]}
                    rows={may}
                    rowKey={({ name }) => name}
                    rowTo={({ name }) =>
                      `/kmip/operations/${encodeURIComponent(name)}?version=${version}`
                    }
                  />
                  {others.length > 0 && (
                    <Text muted>
                      {t.operations.others(kmip.client, others.map(({ name }) => name).join(", "))}
                    </Text>
                  )}
                </>
              );
            }}
          </Described>
        </Stack>
      )}
    </KmipPage>
  );
}
