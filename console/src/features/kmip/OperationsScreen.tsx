import { useSearchParams } from "react-router";

import { Code, EmptyState, Filters, SearchInput, Select, Stack, Table, Text } from "#ui";

import { Described, KmipPage } from "./KmipPage";
import { useTexts } from "./texts";
import { useVersion, versions } from "./version";

/** Whoever looks for "re-key" or "signature verify" finds ReKey and SignatureVerify. */
const lettersOf = (text: string) => text.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

/** Every operation that the server describes in a version of KMIP, and a search among them. */
export function OperationsScreen() {
  const t = useTexts();
  const [version, setVersion] = useVersion();
  // In the address, to be there for who comes back from an operation.
  const [address, setAddress] = useSearchParams();
  const sought = address.get("search") ?? "";
  const setSought = (text: string) => {
    setAddress(
      (now) => {
        if (text === "") now.delete("search");
        else now.set("search", text);
        return now;
      },
      { replace: true },
    );
  };
  return (
    <KmipPage title={t.operations.title} description={t.operations.description} inside={[]}>
      {(kmip) => (
        <Stack>
          <Filters
            applied={sought === "" ? [] : [{ label: t.operations.search, value: sought }]}
            onClear={() => {
              setSought("");
            }}
          >
            <SearchInput label={t.operations.search} value={sought} onChange={setSought} />
            <Select
              label={t.operations.version}
              options={versions.map((it) => ({ value: it, label: t.operations.kmip(it) }))}
              value={version}
              onChange={setVersion}
            />
          </Filters>
          <Described version={version}>
            {({ operations }) => {
              const may = operations.filter(({ name }) => kmip.operations.includes(name));
              const others = operations.filter(({ name }) => !kmip.operations.includes(name));
              const found = may.filter(({ name, summary }) =>
                lettersOf(`${name} ${summary}`).includes(lettersOf(sought)),
              );
              return (
                <Stack gap="medium">
                  <Text size="small" muted>
                    {t.operations.shown(found.length, may.length)}
                  </Text>
                  {found.length === 0 ? (
                    <EmptyState {...t.operations.noneLikeThat} />
                  ) : (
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
                          cell: ({ name, summary }) => (
                            <Text fromServer>{withoutName(name, summary)}</Text>
                          ),
                        },
                      ]}
                      rows={found}
                      rowKey={({ name }) => name}
                      rowTo={({ name }) =>
                        `/kmip/operations/${encodeURIComponent(name)}?version=${version}`
                      }
                    />
                  )}
                  {others.length > 0 && (
                    <Text muted>
                      {t.operations.others(kmip.client, others.map(({ name }) => name).join(", "))}
                    </Text>
                  )}
                </Stack>
              );
            }}
          </Described>
        </Stack>
      )}
    </KmipPage>
  );
}

/** What it does, without its name before it, which the row says already. */
function withoutName(name: string, summary: string) {
  const at = summary.indexOf(":");
  return at > 0 && lettersOf(summary.slice(0, at)) === lettersOf(name)
    ? summary.slice(at + 1).trim()
    : summary;
}
