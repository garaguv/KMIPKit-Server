import { useState } from "react";

import {
  type Schemas,
  useAcceptRestored,
  useDoes,
  useMay,
  useSession,
  useStatus,
  useTenants,
} from "#api";
import { objectPath } from "#lib/tenant";
import { useNamed } from "#i18n";
import {
  Alert,
  Button,
  ConfirmDialog,
  Identifier,
  NotYet,
  ObjectName,
  Prose,
  Section,
  Stack,
  Table,
  type TableColumn,
  Text,
} from "#ui";

import { useTexts } from "./texts";

/** A catalogue that was restored from a copy and waits for somebody to accept it, and what it had half done once it is. */
export function Restored() {
  const t = useTexts();
  const { product } = useSession();
  const may = useMay("change");
  const restored = useStatus().data?.restored ?? null;
  const does = useDoes(may && restored !== null ? "acceptRestored" : undefined);
  const accept = useAcceptRestored();
  const [asking, setAsking] = useState(false);
  return (
    <>
      {restored !== null && (
        <Alert
          filled
          tone="danger"
          title={t.restored.title}
          actions={
            may &&
            does === true && (
              <Button
                label={t.restored.accept}
                tone="danger"
                disabled={!restored.compared}
                onPress={() => {
                  setAsking(true);
                }}
              />
            )
          }
        >
          <Stack gap="small">
            <Text fromServer>{restored.why}</Text>
            <Text>{restored.compared ? t.restored.compared : t.restored.notCompared}</Text>
            {!may && <Prose>{t.restored.mayNot}</Prose>}
            {does === false && <NotYet />}
          </Stack>
        </Alert>
      )}
      {accept.data !== undefined && <Accepted halfDone={accept.data.half_done} />}
      <ConfirmDialog
        open={asking}
        onClose={() => {
          setAsking(false);
        }}
        title={t.restored.question}
        confirmLabel={t.restored.accept}
        tone="danger"
        name={product.name}
        onConfirm={() => accept.mutateAsync({})}
      >
        <Prose>{t.restored.means}</Prose>
      </ConfirmDialog>
    </>
  );
}

type HalfDone = Schemas["RestoredAccepted"]["half_done"][number];

/** It is seen while the screen is: after that, the audit trail has it. */
function Accepted({ halfDone }: { halfDone: HalfDone[] }) {
  const t = useTexts();
  const named = useNamed();
  const tenants = useTenants();
  const columns: TableColumn<HalfDone>[] = [
    { key: "kind", label: t.accepted.kind, cell: ({ kind }) => named("journal", kind, kind) },
    {
      key: "object",
      label: t.object,
      // One that was being made is not in the catalogue.
      cell: ({ kind, object, tenant }) => (
        <ObjectName
          id={object}
          tenant={tenants.of(tenant)}
          to={kind === "Create" || kind === "Import" ? undefined : objectPath(object, tenant)}
        />
      ),
    },
    {
      key: "label",
      label: t.label,
      hideNarrow: true,
      cell: ({ label }) => <Identifier>{label}</Identifier>,
    },
    { key: "look", label: t.accepted.look, cell: ({ kind }) => t.accepted.lookAt[kind] },
  ];
  return (
    <Section title={t.accepted.title}>
      <Stack gap="medium">
        <Alert tone="success" title={t.accepted.serves} announce>
          <Prose>{t.accepted.next}</Prose>
        </Alert>
        {halfDone.length > 0 && (
          <Table
            caption={t.accepted.halfDone}
            columns={columns}
            rows={halfDone}
            rowKey={({ kind, tenant, object }) => `${kind} ${tenant} ${object}`}
          />
        )}
      </Stack>
    </Section>
  );
}
