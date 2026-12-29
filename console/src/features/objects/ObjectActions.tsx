import { useState } from "react";
import { useNavigate } from "react-router";

import { type Schemas, useSendKmip } from "#api";
import { kmipText, type KmipValues } from "#lib/kmip";
import { useNamed } from "#i18n";
import {
  Alert,
  Button,
  ConfirmDialog,
  Disclosure,
  KmipFields,
  Menu,
  saveFile,
  Stack,
  Text,
  useToast,
} from "#ui";

import { contentOf, fileOf, formatOf } from "./file";
import {
  isDangerous,
  isSecret,
  type ObjectDetail,
  offered,
  type Operation,
  operations,
  refusalOf,
  stateAfter,
} from "./operations";
import { useTexts } from "./texts";

export interface OfferedProps {
  object: ObjectDetail;
  kmip: Schemas["Kmip"];
  description: Schemas["KmipDescription"];
}

/** What can be done to the object, by its operation of KMIP. Each one asks before. */
export function ObjectActions({ object, kmip, description }: OfferedProps) {
  const t = useTexts();
  // The one that was asked for last stays while its dialog closes.
  const [asked, setAsked] = useState<Operation>();
  const [open, setOpen] = useState(false);
  const can = offered(object, kmip);
  const ask = (operation: Operation) => () => {
    setAsked(operation);
    setOpen(true);
  };
  const items = operations.flatMap((operation) => {
    const { action: label } = saysOf(t, operation, object);
    if (can.includes(operation))
      // What it waits for is a button of its own.
      return operation === "Activate"
        ? []
        : {
            label,
            tone: isDangerous(operation, object) ? ("danger" as const) : ("neutral" as const),
            onPress: ask(operation),
          };
    const why = kmip.operations.includes(operation)
      ? refusalOf(operation, object, kmip)
      : undefined;
    return why === undefined ? [] : { label, why: t.refusals[why] };
  });
  return (
    <>
      {items.length > 0 && <Menu label={t.actions} items={items} />}
      {can.includes("Activate") && (
        <Button label={t.operations.Activate.action} tone="accent" onPress={ask("Activate")} />
      )}
      {asked !== undefined && (
        <OperationDialog
          key={asked}
          {...{ object, kmip, description, open }}
          operation={asked}
          onClose={() => {
            setOpen(false);
          }}
        />
      )}
    </>
  );
}

const saysOf = (
  t: ReturnType<typeof useTexts>,
  operation: Operation,
  object: ObjectDetail,
): { action: string; title: string; what: string } =>
  operation === "Get" && isSecret(object) ? t.getSecret : t.operations[operation];

interface OperationDialogProps extends OfferedProps {
  operation: Operation;
  open: boolean;
  onClose: () => void;
}

/** What is asked for though KMIP lets it be left out: why something is revoked is worth knowing afterwards. */
const begins: Readonly<Partial<Record<Operation, KmipValues>>> = {
  Revoke: { RevocationReason: {} },
};

function OperationDialog({
  object,
  kmip,
  description,
  operation,
  open,
  onClose,
}: OperationDialogProps) {
  const t = useTexts();
  const named = useNamed();
  const send = useSendKmip();
  const toast = useToast();
  const navigate = useNavigate();
  const [values, setValues] = useState(begins[operation] ?? {});
  const { action, title, what } = saysOf(t, operation, object);
  const name = object.names[0] ?? object.id;
  const isGet = operation === "Get";
  const isRekey = operation === "ReKey" || operation === "ReKeyKeyPair";

  // The object is this one, and a Get has its format. This server takes no Protection Storage Masks (docs/objects.md).
  const fields = isGet
    ? []
    : (description.operations.find((it) => it.name === operation)?.request ?? []).filter(
        ({ tag }) => tag !== "UniqueIdentifier" && tag?.endsWith("ProtectionStorageMasks") !== true,
      );
  const form = fields.length > 0 && (
    <KmipFields kmip={description} fields={fields} value={values} onChange={setValues} />
  );

  async function confirm() {
    const after = stateAfter(operation, object.state);
    const { values: given, payload } = await send(operation, {
      UniqueIdentifier: object.id,
      ...(isGet && { KeyFormatType: formatOf[object.object_type] }),
      ...values,
    });
    if (isGet) {
      saveFile(fileOf(object), contentOf(object, payload));
      toast({ tone: "success", title: t.saved(fileOf(object)) });
    } else if (isRekey) {
      toast({ tone: "success", title: t.replaced(name) });
      // Of a pair, its private key.
      const made = kmipText(given.PrivateKeyUniqueIdentifier ?? given.UniqueIdentifier);
      await navigate(`/objects/${encodeURIComponent(made)}`);
    } else if (after !== undefined) {
      toast({ tone: "success", title: t.isNow(name, named("state", after, after)) });
    }
  }

  return (
    <ConfirmDialog
      open={open}
      onClose={() => {
        setValues(begins[operation] ?? {});
        onClose();
      }}
      title={title}
      confirmLabel={action}
      onConfirm={confirm}
      {...(isDangerous(operation, object) && { tone: "danger", name })}
    >
      <Stack gap="medium">
        <NotTheirs object={object} client={kmip.client} />
        <Text>{what}</Text>
        {isGet && <Text>{t.file(fileOf(object))}</Text>}
        {isRekey && form !== false ? <Disclosure title={t.different}>{form}</Disclosure> : form}
        <Text size="small" muted>
          {t.byKmip(operation)}
        </Text>
      </Stack>
    </ConfirmDialog>
  );
}

/** That an object is of another client, and what comes of it: KMIP is asked as who is signed in (decision 0103). */
export function NotTheirs({ object: { owner }, client }: { object: ObjectDetail; client: string }) {
  const t = useTexts();
  if (owner === client) return null;
  return (
    <Alert tone="warning" title={t.notTheirs.title(owner)}>
      <Text>{t.notTheirs.description(client)}</Text>
    </Alert>
  );
}
