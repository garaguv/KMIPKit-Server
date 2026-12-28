import type { Schemas } from "#api";
import { useNamed } from "#i18n";
import type { ConsolePath } from "#lib/path";
import { Inline, KeyValueList, Link, Moment, Stack, StatusBadge, Text } from "#ui";

import { useTexts } from "./texts";

type Status = Schemas["Status"];

/** Where one sees how each of what takes long goes. */
const screens: Record<Status["under_way"][number], ConsolePath> = {
  adoption: "/comparison?view=adoption",
  audit_verification: "/audit?view=chain",
  comparison: "/comparison",
};

const node = ({ can_serve, degraded }: Status) => {
  if (!can_serve) return "not_serving";
  return degraded.length > 0 ? "degraded" : "serving";
};

/** How the server is, a line for each thing. */
export function Health({ status }: { status: Status }) {
  const t = useTexts();
  const named = useNamed();
  const { at, backend, comparison, under_way } = status;
  return (
    <KeyValueList
      items={[
        { label: t.health.serves, value: <StatusBadge kind="node" name={node(status)} /> },
        {
          label: t.health.backend,
          value: (
            <Inline>
              <StatusBadge kind="backend" name={backend.state} />
              <Link to="/backend">{t.health.seeBackend}</Link>
            </Inline>
          ),
        },
        {
          label: t.health.comparison,
          value: (
            <Inline>
              <Text inline>
                {comparison.last === null
                  ? t.health.neverCompared
                  : t.health.found(comparison.last.found)}
              </Text>
              {comparison.last !== null && <Moment at={comparison.last.ended_at} />}
              <Link to="/comparison">{t.health.seeComparison}</Link>
            </Inline>
          ),
        },
        {
          label: t.health.underWay,
          value:
            under_way.length === 0 ? null : (
              <Stack gap="tiny">
                {under_way.map((task) => (
                  <Link key={task} to={screens[task]}>
                    {named("task", task, task)}
                  </Link>
                ))}
              </Stack>
            ),
        },
        { label: t.health.asked, value: <Moment at={at} /> },
      ]}
    />
  );
}
