import type { Schemas } from "#api";
import { useNamed } from "#i18n";
import type { ConsolePath } from "#lib/path";
import { Alert, Link, Moment, Section, Stack, Text } from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];
type Reason = Schemas["Reason"];

/** Where each thing is mended, or where one sees how: the text of the link, and its path. */
const screens = {
  audit: "/audit?view=chain",
  backend: "/backend",
  comparison: "/comparison",
  configuration: "/configuration",
  gone: "/objects?key_gone=true",
  keys: "/comparison",
  restored: "/comparison",
  settling: "/journal",
} as const;

type Goes = keyof typeof screens;

/** PostgreSQL has none: it is mended outside. Nor has a reason that this page does not know. */
function goesTo({ code }: Reason, { backend, comparison }: Status): Goes[] {
  if (code === "catalogue") return [];
  if (code === "backend" && backend.state === "settling") return ["settling"];
  if (code === "keys" && (comparison.last?.found.gone ?? 0) > 0) return ["gone", "keys"];
  return Object.hasOwn(screens, code) ? [code] : [];
}

/** From what does most harm to what does least. One that this page does not know goes first: nobody knows how bad it is. */
const worst: readonly string[] = [
  "catalogue",
  "restored",
  "audit",
  "backend",
  "keys",
  "configuration",
  "comparison",
];
const byHarm = (reasons: readonly Reason[]) =>
  reasons.toSorted((one, other) => worst.indexOf(one.code) - worst.indexOf(other.code));

/** Where one sees how each of what takes long goes. */
const tasksAt: Record<Status["under_way"][number], ConsolePath> = {
  adoption: "/comparison?view=adoption",
  audit_verification: "/audit?view=chain",
  comparison: "/comparison",
};

/** What somebody asked for and has not ended, each with the way to it. */
export function UnderWay({ tasks }: { tasks: Status["under_way"] }) {
  const t = useTexts();
  const named = useNamed();
  if (tasks.length === 0) return null;
  return (
    <Alert
      tone="info"
      title={t.underWay}
      actions={tasks.map((task) => (
        <Link key={task} to={tasksAt[task]}>
          {named("task", task, task)}
        </Link>
      ))}
    />
  );
}

/** What it was the last time that it answered, when it does not answer now. */
function Was({ status }: { status: Status }) {
  const t = useTexts();
  const { at, can_serve, cannot_serve, degraded } = status;
  const reasons = [...cannot_serve, ...degraded];
  return (
    <Stack gap="huge">
      <Alert lead tone="info" title={t.was.title}>
        <Text>
          {can_serve ? t.was.serving(degraded.length) : t.was.notServing} <Moment at={at} />
        </Text>
      </Alert>
      {reasons.length > 0 && (
        <Section title={t.was.wrong}>
          <Reasons of={reasons} tone="warning" status={status} />
        </Section>
      )}
    </Stack>
  );
}

/** Whether the server serves, before anything else; and under it what is wrong, each with why and with where to go. */
export function Answer({ status, isOld }: { status: Status; isOld: boolean }) {
  const t = useTexts();
  const { can_serve, cannot_serve, degraded } = status;
  if (isOld) return <Was status={status} />;
  if (!can_serve) {
    return (
      <Stack gap="huge">
        <Alert lead filled tone="danger" title={t.answer.notServing}>
          <Reasons of={cannot_serve} tone="danger" status={status} />
        </Alert>
        {degraded.length > 0 && (
          <Section title={t.answer.besides}>
            <Reasons of={degraded} tone="warning" status={status} />
          </Section>
        )}
      </Stack>
    );
  }
  if (degraded.length === 0) {
    return (
      <Alert lead tone="success" title={t.answer.serving}>
        <Text>{t.answer.well}</Text>
      </Alert>
    );
  }
  return (
    <Stack gap="huge">
      <Alert lead tone="warning" title={t.answer.servingWith(degraded.length)} />
      <Reasons of={degraded} tone="warning" status={status} />
    </Stack>
  );
}

interface ReasonsProps {
  of: readonly Reason[];
  tone: "danger" | "warning";
  status: Status;
}

function Reasons({ of, tone, status }: ReasonsProps) {
  const t = useTexts();
  const named = useNamed();
  const { restored } = status;
  return (
    <Stack>
      {byHarm(of).map((reason) => {
        const { code, text } = reason;
        const title = named("reason", code, text);
        return (
          <Alert
            key={code + text}
            tone={tone}
            title={title}
            actions={goesTo(reason, status).map((it) => (
              <Link key={it} to={screens[it]}>
                {t.mend[it]}
              </Link>
            ))}
          >
            {title !== text && <Text fromServer>{text}</Text>}
            {code === "catalogue" && <Text>{t.catalogue}</Text>}
            {code === "restored" && restored !== null && (
              <Text>{restored.compared ? t.restored.compared : t.restored.notCompared}</Text>
            )}
          </Alert>
        );
      })}
    </Stack>
  );
}
