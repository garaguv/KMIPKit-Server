import type { ReactNode } from "react";

import { nowOf, refusedWithAlarm, type Seen } from "#lib/metrics";
import type { ConsolePath } from "#lib/path";
import { useFormats, useNamed } from "#i18n";
import { Inline, KeyValueList, Link, Stack, StatusBadge, Text } from "#ui";

import { grown, type Metrics } from "./history";
import { useTexts } from "./texts";

const backends = ["ok", "settling", "degraded", "down"] as const;

interface Alarm {
  label: string;
  /** What it is now, with a badge if it is a state. */
  value: ReactNode;
  /** When it sounds. */
  alarm: string;
  /** Whether it is as it should be now. `undefined`: it is not known. */
  isFine: boolean | undefined;
  /** It is not only worth a look: nobody is served. */
  isDown?: boolean;
}

/**
 * The numbers that docs/metrics.md has an alarm for, a row for each with its alarm. What it waits for before it sounds is in
 * the text: here it is as it is now, and those to be looked at go first.
 */
export function Alarms({ now, history }: { now: Metrics; history: readonly Seen[] }) {
  const t = useTexts();
  const named = useNamed();
  const { number, duration } = useFormats();

  const serves = nowOf(now, "kmipkit_can_serve");
  const backend = backends.find(
    (name) => nowOf(now, "kmipkit_backend_state", ({ state }) => state === name) === 1,
  );
  const journal = nowOf(now, "kmipkit_journal_oldest_seconds");
  const audit = nowOf(now, "kmipkit_audit_oldest_seconds");
  const auditFails = nowOf(now, "kmipkit_audit_failing") === 1;
  const keys = nowOf(
    now,
    "kmipkit_comparison_differences",
    ({ kind }) => kind === "gone" || kind === "different",
  );
  const refused = grown(history, refusedWithAlarm, 300);

  const link = (to: ConsolePath, text: string) => <Link to={to}>{text}</Link>;
  const all: Alarm[] = [
    {
      label: t.alarms.serves.label,
      value: serves === 1 ? t.yes : t.no,
      alarm: t.alarms.serves.alarm,
      isFine: serves === undefined ? undefined : serves === 1,
      isDown: true,
    },
    {
      label: t.alarms.backend.label,
      value: backend && link("/backend", named("backend", backend, backend)),
      alarm: t.alarms.backend.alarm,
      // One that is settling answers nothing yet, though no alarm sounds for it.
      isFine: backend && backend === "ok",
      isDown: backend === "down",
    },
    {
      label: t.alarms.journal.label,
      value: journal !== undefined && link("/journal", duration(journal)),
      alarm: t.alarms.journal.alarm,
      isFine: journal === undefined ? undefined : journal <= 900,
    },
    {
      label: t.alarms.audit.label,
      value: audit !== undefined && link("/audit?view=chain", duration(audit)),
      alarm: auditFails ? t.alarms.audit.failing : t.alarms.audit.alarm,
      isFine: auditFails ? false : audit === undefined ? undefined : audit <= 60,
    },
    {
      label: t.alarms.keys.label,
      value: keys !== undefined && link("/comparison", number(keys)),
      alarm: t.alarms.keys.alarm,
      isFine: keys === undefined ? undefined : keys === 0,
    },
    {
      label: t.alarms.refused.label,
      value: refused !== undefined && number(refused),
      alarm: t.alarms.refused.alarm,
      isFine: refused === undefined ? undefined : refused === 0,
    },
  ];
  // What has to be looked at, what is not known, and what is as it should be: in each, in its order.
  const rows = [false, undefined, true].flatMap((state) =>
    all.filter(({ isFine }) => isFine === state),
  );
  return (
    <KeyValueList
      aside
      items={rows.map(({ label, value, alarm, isFine, isDown = false }) => ({
        label,
        value: (
          <Stack gap="none">
            {isFine === undefined ? (
              <StatusBadge tone="neutral" label={t.unknown} />
            ) : (
              <Inline justify="between">
                <Text strong inline>
                  {value}
                </Text>
                <StatusBadge
                  tone={isFine ? "success" : isDown ? "danger" : "warning"}
                  label={isFine ? t.alarms.fine : t.alarms.look}
                />
              </Inline>
            )}
            <Text size="small" muted>
              {alarm}
            </Text>
          </Stack>
        ),
      }))}
    />
  );
}
