import { type Schemas, useDeniedCertificates } from "#api";
import {
  Alert,
  DataView,
  Identifier,
  Inline,
  RefreshButton,
  Stack,
  StatusBadge,
  Table,
  type TableColumn,
  Text,
} from "#ui";

import { useTexts } from "./texts";
import { ToConfiguration } from "./ToConfiguration";

type Enrolment = Schemas["Enrolment"];

/** What tells a certificate from the others, by the way that it is known. */
const known = (it: Enrolment) => {
  if (it.by === "certificate_sha256") return it.sha256;
  return it.by === "issuer_and_serial_number" ? it.serial_number : it.subject;
};

/** The certificates that get nothing, whatever client they are of. */
export function DeniedList() {
  const t = useTexts();
  const denied = useDeniedCertificates();
  const columns = (mayBeRewritten: boolean): TableColumn<Enrolment>[] => [
    {
      key: "certificate",
      label: t.certificate.title,
      cell: (it) => <Identifier>{known(it)}</Identifier>,
    },
    {
      key: "by",
      label: t.denied.how,
      cell: ({ by }) => (
        <Inline>
          <Text inline>{t.enrolled[by].how}</Text>
          {mayBeRewritten && by === "certificate_sha256" && (
            <StatusBadge tone="warning" label={t.denied.rewritten.short} />
          )}
        </Inline>
      ),
    },
    {
      key: "authority",
      label: t.certificate.authority,
      hideNarrow: true,
      cell: (it) =>
        it.by === "certificate_sha256" ? (
          <Text muted>{t.denied.anyAuthority}</Text>
        ) : (
          <Identifier>{it.issuer_key_sha256}</Identifier>
        ),
    },
  ];
  return (
    <Stack gap="medium">
      <Inline justify="between">
        <Text muted>{t.denied.about}</Text>
        <Inline gap="medium">
          <ToConfiguration setting="denied_certificates" what={t.denied.tab} />
          <RefreshButton answer={denied} />
        </Inline>
      </Inline>
      <DataView
        answer={denied}
        what={t.denied.what}
        skeleton="table"
        empty={{
          when: ({ items }) => items.length === 0,
          title: t.denied.none.title,
          description: t.denied.none.description,
        }}
      >
        {({ items, may_be_rewritten }) => (
          <Stack gap="medium">
            {may_be_rewritten && (
              <Alert tone="warning" title={t.denied.rewritten.title}>
                <Text>{t.denied.rewritten.why}</Text>
              </Alert>
            )}
            <Table
              caption={t.denied.tab}
              captionHidden
              columns={columns(may_be_rewritten)}
              rows={items}
              rowKey={(it) =>
                it.by === "certificate_sha256" ? it.sha256 : `${it.issuer_key_sha256} ${known(it)}`
              }
            />
          </Stack>
        )}
      </DataView>
    </Stack>
  );
}
