import { useState } from "react";
import { useNavigate } from "react-router";

import { type Schemas, useSendKmip } from "#api";
import { kmipText, type KmipValues } from "#lib/kmip";
import { cut, visible } from "#lib/visible";
import { useNamed } from "#i18n";
import {
  Button,
  ConfirmDialog,
  Disclosure,
  KmipFields,
  Menu,
  type MenuItem,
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
  usesNow,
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
  const navigate = useNavigate();
  const can = offered(object, kmip);
  const ask = (operation: Operation) => () => {
    setAsked(operation);
    setOpen(true);
  };
  const items = operations.flatMap((operation): MenuItem[] => {
    const { action: label } = saysOf(t, operation, object);
    if (can.includes(operation))
      // What it waits for is a button of its own.
      return operation === "Activate"
        ? []
        : [
            {
              label,
              group: t.changes,
              tone: isDangerous(operation, object) ? "danger" : "neutral",
              onPress: ask(operation),
            },
          ];
    const why = refusalOf(operation, object, kmip);
    return why === undefined
      ? []
      : [
          {
            label,
            group: t.changes,
            why: why === "otherTenant" ? t.otherTenant.refusal(object.tenant) : t.refusals[why],
          },
        ];
  });
  // What it can be used for goes first, each to its screen, and those that cannot be now say why.
  const uses = usesNow(object, kmip).map(({ operation, why }): MenuItem => {
    const item = { label: operation, group: t.uses.title };
    if (why === undefined || why === "onlySome")
      return {
        ...item,
        hint: why && t.uses.onlySome,
        onPress: () => {
          void navigate(`/kmip/use/${operation}?object=${encodeURIComponent(object.id)}`);
        },
      };
    return {
      ...item,
      why:
        why === "otherTenant"
          ? t.otherTenant.refusal(object.tenant)
          : why === "notTheirs"
            ? t.refusals.notTheirs
            : why === "notForClient"
              ? t.uses.notForClient(kmip.client)
              : t.uses[why],
    };
  });
  return (
    <>
      {items.length + uses.length > 0 && <Menu label={t.actions} items={[...uses, ...items]} />}
      {can.includes("Activate") && (
        <Button label={t.operations.Activate.action} tone="accent" onPress={ask("Activate")} />
      )}
      {asked !== undefined && (
        <OperationDialog
          key={asked}
          {...{ object, description, open }}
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

interface OperationDialogProps extends Omit<OfferedProps, "kmip"> {
  operation: Operation;
  open: boolean;
  onClose: () => void;
}

/** What is asked for though KMIP lets it be left out: why something is revoked is worth knowing afterwards. */
const begins: Readonly<Partial<Record<Operation, KmipValues>>> = {
  Revoke: { RevocationReason: {} },
};

function OperationDialog({ object, description, operation, open, onClose }: OperationDialogProps) {
  const t = useTexts();
  const named = useNamed();
  const send = useSendKmip();
  const toast = useToast();
  const navigate = useNavigate();
  const [values, setValues] = useState(begins[operation] ?? {});
  const { action, title, what } = saysOf(t, operation, object);
  const own = object.names[0] ?? object.id;
  const name = cut(visible(own));
  const isGet = operation === "Get";
  const isRekey = operation === "ReKey" || operation === "ReKeyKeyPair";

  // The object is this one, and a Get has its format. This server takes no Protection Storage Masks (docs/objects.md).
  const fields = isGet
    ? []
    : (description.operations.find((it) => it.name === operation)?.request ?? []).filter(
        ({ tag }) => tag !== "UniqueIdentifier" && tag?.endsWith("ProtectionStorageMasks") !== true,
      );
  const form = fields.length > 0 && (
    <KmipFields
      kmip={description}
      fields={fields}
      of={`${operation}.request`}
      value={values}
      onChange={setValues}
    />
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
      {...(isDangerous(operation, object) && { tone: "danger", name: own, id: object.id })}
    >
      <Stack gap="medium">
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
