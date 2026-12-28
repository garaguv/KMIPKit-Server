import { useFormats, useNamed } from "#i18n";
import { Link, type Stat, StatList } from "#ui";

import { grown, type Metrics, nowOf, refusedWithAlarm, type Seen } from "./history";
import { useTexts } from "./texts";

const backendTones = {
  ok: "success",
  settling: "info",
  degraded: "warning",
  down: "danger",
} as const;
type Backend = keyof typeof backendTones;
const backends = Object.keys(backendTones) as Backend[];

/**
 * The numbers that docs/metrics.md has an alarm for, each with its alarm. What it waits for before it sounds is in
 * the text: here the tone is of now.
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

  const items: Stat[] = [
    {
      label: t.alarms.serves.label,
      value: serves === undefined ? t.unknown : serves === 1 ? t.yes : t.no,
      hint: t.alarms.serves.alarm,
      tone: serves === undefined ? undefined : serves === 1 ? "success" : "danger",
    },
    {
      label: t.alarms.backend.label,
      value:
        backend === undefined ? (
          t.unknown
        ) : (
          <Link to="/backend">{named("backend", backend, backend)}</Link>
        ),
      hint: t.alarms.backend.alarm,
      tone: backend && backendTones[backend],
    },
    {
      label: t.alarms.journal.label,
      value: journal === undefined ? t.unknown : <Link to="/journal">{duration(journal)}</Link>,
      hint: t.alarms.journal.alarm,
      tone: journal !== undefined && journal > 900 ? "warning" : undefined,
    },
    {
      label: t.alarms.audit.label,
      value:
        audit === undefined ? t.unknown : <Link to="/audit?view=chain">{duration(audit)}</Link>,
      hint: auditFails ? t.alarms.audit.failing : t.alarms.audit.alarm,
      tone: auditFails || (audit !== undefined && audit > 60) ? "warning" : undefined,
    },
    {
      label: t.alarms.keys.label,
      value: keys === undefined ? t.unknown : <Link to="/comparison">{number(keys)}</Link>,
      hint: t.alarms.keys.alarm,
      tone: keys !== undefined && keys > 0 ? "warning" : undefined,
    },
    {
      label: t.alarms.refused.label,
      value: refused === undefined ? t.unknown : number(refused),
      hint: t.alarms.refused.alarm,
      tone: refused !== undefined && refused > 0 ? "warning" : undefined,
    },
  ];
  return <StatList items={items} />;
}
