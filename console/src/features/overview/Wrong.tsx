import type { Schemas } from "#api";
import { useNamed } from "#i18n";
import { Alert, Link, Section, Stack, Text } from "#ui";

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

/** What is wrong, each with why and with where to go: first what makes the server not serve. */
export function Wrong({ status }: { status: Status }) {
  const t = useTexts();
  const { can_serve, cannot_serve, degraded } = status;
  return (
    <>
      {cannot_serve.length > 0 && (
        <Section title={t.wrong.cannotServe}>
          <Reasons of={cannot_serve} tone="danger" status={status} />
        </Section>
      )}
      {degraded.length > 0 && (
        <Section title={can_serve ? t.wrong.degraded : t.wrong.besides}>
          <Reasons of={degraded} tone="warning" status={status} />
        </Section>
      )}
    </>
  );
}

interface ReasonsProps {
  of: Reason[];
  tone: "danger" | "warning";
  status: Status;
}

function Reasons({ of, tone, status }: ReasonsProps) {
  const t = useTexts();
  const named = useNamed();
  const { restored } = status;
  return (
    <Stack gap="small">
      {of.map((reason) => {
        const { code, text } = reason;
        const title = named("reason", code, text);
        return (
          <Alert
            key={code + text}
            tone={tone}
            filled={tone === "danger"}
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
