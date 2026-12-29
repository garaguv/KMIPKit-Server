import type { ReactNode } from "react";

import { type Schemas, useComparisonRun, useDoes, useMay, useStatus } from "#api";
import { useFormats } from "#i18n";
import {
  Alert,
  DataView,
  Disclosure,
  KeyValueList,
  Moment,
  NotYet,
  RefreshButton,
  Section,
  Split,
  Stack,
  Text,
} from "#ui";

import { Run, RunFacts } from "./Run";
import { useTexts } from "./texts";
import { FoundQuietly, Verdict } from "./Verdict";

type OnAdopt = ((key: string) => void) | undefined;

/** Whether the catalogue and the backend agree, and each difference. */
export function Compared({ onAdopt }: { onAdopt: OnAdopt }) {
  const t = useTexts();
  const may = useMay("change");
  const does = useDoes("runComparison");
  if (does === false)
    return (
      <Answered>
        <Section title={t.run.title}>
          <NotYet />
        </Section>
      </Answered>
    );
  // Until it is known, what was found is said all the same.
  if (may) return does === undefined ? <Answered>{null}</Answered> : <WithRun onAdopt={onAdopt} />;
  return (
    <Answered>
      {/* It is there only if the configuration lets the console change something, and to ask leaves a line: so, when it is opened. */}
      <Disclosure title={t.run.title} description={t.run.others}>
        <Opened />
      </Disclosure>
    </Answered>
  );
}

function WithRun({ onAdopt }: { onAdopt: OnAdopt }) {
  const run = useComparisonRun();
  return (
    <Answered run={run}>
      <Run run={run} onAdopt={onAdopt} isUnder />
    </Answered>
  );
}

const Opened = () => <Run run={useComparisonRun()} />;

/**
 * There are two comparisons: the one that the server does by itself, which only counts, and the one that is asked for
 * here. The answer is that of the one that ended last, and it says which it is. The other is beside it, with its numbers.
 * Each difference is read the last, because there may be a thousand.
 */
function Answered({
  run,
  children,
}: {
  run?: ReturnType<typeof useComparisonRun>;
  children: ReactNode;
}) {
  const t = useTexts();
  // The status has what `getComparison` says, and leaves no line in the audit trail.
  const status = useStatus();
  // Until both are here nobody knows which ended last, and the answer would change under the eyes of who reads it.
  const waits = run !== undefined && run.data === undefined && run.error === null;
  const { found = null, ended_at = null, by = null } = run?.data ?? {};
  const own = status.data?.comparison.last ?? null;
  const asked =
    found !== null &&
    ended_at !== null &&
    (own === null || Date.parse(ended_at) >= Date.parse(own.ended_at))
      ? { found, ended_at }
      : null;
  const last = asked ?? own;
  return (
    <Split
      after={children}
      aside={
        <>
          {status.data !== undefined && (
            <Section
              title={t.last.title}
              description={t.last.description}
              actions={<RefreshButton answer={status} />}
            >
              <ByItself comparison={status.data.comparison} isAnswer={asked === null} />
            </Section>
          )}
          {asked === null && found !== null && (
            <Section title={t.run.asked}>
              <RunFacts run={run?.data} />
              <FoundQuietly found={found} />
            </Section>
          )}
        </>
      }
    >
      <DataView
        answer={waits ? { ...status, data: undefined } : status}
        what={t.last.what}
        empty={{
          when: ({ comparison: { failed } }) => last === null && failed === null,
          title: t.last.none.title,
          description: t.last.none.description,
        }}
      >
        {({ comparison: { failed } }) => (
          <Stack gap="huge">
            {last !== null && (
              <Verdict
                found={last.found}
                at={last.ended_at}
                who={asked === null || by === null ? undefined : t.who(by.client, by.user)}
              />
            )}
            {failed !== null && (
              <Alert tone="warning" title={t.last.failed}>
                <Text fromServer>{failed}</Text>
              </Alert>
            )}
          </Stack>
        )}
      </DataView>
    </Split>
  );
}

function ByItself({
  comparison: { last, every_seconds },
  isAnswer,
}: {
  comparison: Schemas["Comparison"];
  /** The answer of the screen is of this one, and is not said twice. */
  isAnswer: boolean;
}) {
  const t = useTexts();
  const { exact } = useFormats();
  return (
    <>
      <KeyValueList
        aside
        items={[
          { label: t.ended, value: last && <Moment at={last.ended_at} /> },
          { label: t.last.every, value: exact(every_seconds, "duration") },
        ]}
      />
      {!isAnswer && last !== null && <FoundQuietly found={last.found} />}
    </>
  );
}
