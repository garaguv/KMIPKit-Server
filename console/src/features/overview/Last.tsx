import type { Schemas } from "#api";
import { useNamed } from "#i18n";
import type { ConsolePath } from "#lib/path";
import { Alert, Link, Moment, Section, Text } from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];

/** Where one sees how each of what takes long goes. */
const tasksAt: Record<Status["under_way"][number], ConsolePath> = {
  adoption: "/comparison?view=adoption",
  audit_verification: "/audit?view=chain",
  comparison: "/comparison",
};

/** What somebody asked for and has not ended, and the last comparison. With none there is nothing. */
export function Last({ status: { under_way, comparison } }: { status: Status }) {
  const t = useTexts();
  const named = useNamed();
  const { last } = comparison;
  if (under_way.length === 0 && last === null) return null;
  return (
    <Section title={t.last.title}>
      {under_way.length > 0 && (
        <Alert
          tone="info"
          title={t.last.underWay}
          actions={under_way.map((task) => (
            <Link key={task} to={tasksAt[task]}>
              {named("task", task, task)}
            </Link>
          ))}
        />
      )}
      {last !== null && (
        <Alert
          tone="info"
          title={t.last.comparison}
          actions={<Link to="/comparison">{t.mend.keys}</Link>}
        >
          <Text>{t.last.found(last.found)}</Text>
          <Moment at={last.ended_at} />
        </Alert>
      )}
    </Section>
  );
}
