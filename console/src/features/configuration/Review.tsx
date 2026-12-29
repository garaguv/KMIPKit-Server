import type { ReactNode } from "react";

import { useChangeConfiguration, type Schemas } from "#api";
import {
  Alert,
  Button,
  Code,
  ConfirmDialog,
  Dialog,
  Diff,
  Identifier,
  KeyValueList,
  Prose,
  Stack,
  Text,
  useToast,
} from "#ui";

import { useSay } from "./around";
import type { Danger } from "./dangers";
import { useTexts } from "./texts";

/** A change that was checked, and what the server says that it would do. */
export interface Checked {
  asked: Schemas["ProposedConfiguration"];
  validation: Schemas["Validation"];
  would: Schemas["ConfigurationChanged"];
  dangers: Danger[];
}

export interface ReviewProps {
  file: string;
  checked: Checked | undefined;
  onClose: () => void;
  /** It is in the file: what was asked for. */
  onDone: (asked: Checked["asked"]) => void;
  /** It was not done: the file is another than the one it was made from, or something else. It gives the failure to say. */
  onFailed: (error: unknown) => Promise<void>;
}

/** What a valid change would do, and the one way of doing it: asking for it here. */
export function Review({ file, checked, onClose, onDone, onFailed }: ReviewProps) {
  const t = useTexts();
  const toast = useToast();
  const change = useChangeConfiguration();
  const notWritable = checked?.would.not_writable;

  if (checked !== undefined && typeof notWritable === "string")
    return (
      <Dialog
        open
        title={t.byHand.title}
        onClose={onClose}
        actions={<Button label={t.byHand.close} onPress={onClose} />}
      >
        <Text fromServer>{notWritable}</Text>
        <KeyValueList items={[{ label: t.byHand.where, value: <Identifier>{file}</Identifier> }]} />
        <What {...checked} label={t.byHand.diff} />
        {checked.would.diff.includes("<secret>") && <Prose>{t.byHand.secret}</Prose>}
        <Text>{t.byHand.then}</Text>
      </Dialog>
    );

  const dangers = checked?.dangers ?? [];
  return (
    <ConfirmDialog
      open={checked !== undefined}
      title={t.confirm.title}
      confirmLabel={t.confirm.apply}
      {...(dangers.length === 0
        ? {}
        : { tone: "danger", name: file.slice(file.lastIndexOf("/") + 1) })}
      onClose={onClose}
      onConfirm={async () => {
        if (checked === undefined) return;
        try {
          const { applied, changes } = await change.mutateAsync({ ...checked.asked, apply: true });
          if (!applied) throw new Error(t.confirm.notApplied);
          const waiting = changes.filter((it) => it.takes_effect === "restart").length;
          onDone(checked.asked);
          toast({
            tone: "success",
            title: t.written.done,
            detail: waiting === 0 ? undefined : t.written.waits(waiting),
          });
        } catch (error) {
          await onFailed(error);
        }
      }}
    >
      {checked !== undefined && (
        <>
          <What {...checked} label={t.confirm.diff} />
          <Prose>{t.confirm.stays}</Prose>
          <Dangers dangers={dangers} />
        </>
      )}
    </ConfirmDialog>
  );
}

/** What the server warns of, and what it did not look at because the client may only look. */
export function Checks({
  warnings,
  unchecked,
}: {
  warnings: Schemas["Finding"][];
  unchecked: string[];
}) {
  const t = useTexts();
  return (
    <>
      {warnings.length > 0 && (
        <Alert tone="warning" title={t.confirm.warnings(warnings.length)}>
          <Findings of={warnings} />
        </Alert>
      )}
      {unchecked.length > 0 && <Places title={t.confirm.unchecked} paths={unchecked} />}
    </>
  );
}

/** What the server says of some places of the file. */
export function Findings({ of }: { of: Schemas["Finding"][] }) {
  return (
    <Stack gap="small">
      {of.map(({ path, why }) => (
        <Said key={`${path ?? ""} ${why}`} path={path}>
          <Text inline fromServer>
            {why}
          </Text>
        </Said>
      ))}
    </Stack>
  );
}

/** What was found when it was checked, the difference of the file, and when each part of it takes effect. */
function What({ validation, would, label }: Checked & { label: string }) {
  const t = useTexts();
  // The two calls may warn of the same.
  const warnings = [...validation.warnings, ...would.warnings].filter(
    (it, at, all) => all.findIndex(({ path, why }) => path === it.path && why === it.why) === at,
  );
  const when = (effect: Schemas["TakesEffect"], title: string) => {
    const some = would.changes.filter((it) => it.takes_effect === effect);
    return (
      some.length > 0 && (
        <Places
          title={title}
          paths={some.map(({ path }) => path)}
          notes={some.map(({ how }) => t.confirm.how[how])}
        />
      )
    );
  };
  return (
    <Stack gap="medium">
      <Text>{would.diff === "" ? t.confirm.nothing : t.confirm.fine}</Text>
      <Checks warnings={warnings} unchecked={validation.not_checked} />
      {would.diff !== "" && <Diff label={label} diff={would.diff} />}
      {when("read_again", t.confirm.whenReadAgain)}
      {when("restart", t.confirm.whenRestart)}
    </Stack>
  );
}

function Places({
  title,
  paths,
  notes = [],
}: {
  title: string;
  paths: readonly string[];
  /** What is said of each, beside it. */
  notes?: readonly string[];
}) {
  return (
    <Stack gap="tiny">
      <Text strong>{title}</Text>
      {paths.map((path, at) => (
        <Text key={path}>
          <Code>{path}</Code> {notes[at]}
        </Text>
      ))}
    </Stack>
  );
}

/** Something that is said of a place of the file, or of the whole. */
function Said({ path, children }: { path: string | null; children: ReactNode }) {
  return (
    <Text>
      {path !== null && (
        <>
          <Code>{path}</Code>{" "}
        </>
      )}
      {children}
    </Text>
  );
}

function Dangers({ dangers }: { dangers: readonly Danger[] }) {
  const t = useTexts();
  const say = useSay();
  if (dangers.length === 0) return null;
  return (
    <Alert tone="danger" title={t.confirm.dangers}>
      <Stack gap="small">
        {dangers.map((danger) => {
          const { risk, path } = danger;
          const warning = risk === "warning" ? say.text(danger.setting, "warning") : undefined;
          return (
            <Stack key={`${risk} ${path}`} gap="tiny">
              <Text>
                <Code>{path}</Code>
              </Text>
              {warning !== undefined && (
                <Prose fromServer={warning.fromServer}>{warning.text}</Prose>
              )}
              {(risk === "gone" || risk === "yourself") && (
                <Text>{t.dangers[risk](danger.name)}</Text>
              )}
              {risk !== "warning" && risk !== "gone" && risk !== "yourself" && (
                <Text>{t.dangers[risk]}</Text>
              )}
            </Stack>
          );
        })}
      </Stack>
    </Alert>
  );
}
