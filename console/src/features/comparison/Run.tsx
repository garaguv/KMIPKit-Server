import {
  type Schemas,
  type useComparisonRun,
  useMay,
  useRunComparison,
  useStopComparison,
  useUnderWay,
} from "#api";
import { useNamed } from "#i18n";
import {
  Alert,
  Button,
  DataView,
  ErrorState,
  Inline,
  Moment,
  Progress,
  RefreshButton,
  Section,
  Stack,
  Text,
} from "#ui";

import { Differences } from "./Differences";
import { useTexts } from "./texts";

/** The comparison that somebody asks for here, which says each difference and not only how many. */
export function Run({
  run,
  onAdopt,
}: {
  run: ReturnType<typeof useComparisonRun>;
  /** Chooses a key of the backend to make an object of it. Without it, it is not offered. */
  onAdopt?: (key: string) => void;
}) {
  const t = useTexts();
  const named = useNamed();
  const may = useMay("change");
  const begin = useRunComparison();
  const stop = useStopComparison();
  const adopting = useUnderWay("adoption");
  return (
    <Section
      title={t.run.title}
      description={t.run.description}
      actions={
        <Inline>
          <RefreshButton answer={run} />
          {may && run.underWay && (
            <Button
              label={t.run.stop}
              busy={stop.isPending}
              onPress={() => {
                stop.mutate({});
              }}
            />
          )}
          {may && (
            <Button
              label={t.run.begin}
              tone="accent"
              busy={begin.isPending || run.underWay}
              disabled={adopting}
              onPress={() => {
                begin.mutate({});
              }}
            />
          )}
        </Inline>
      }
    >
      <Stack gap="medium">
        {may && adopting && (
          <Alert tone="info" title={t.oneAtATime}>
            <Text>{t.nowThereIs(named("task", "adoption", "adoption"))}</Text>
          </Alert>
        )}
        {begin.error !== null && <ErrorState title={t.run.notBegun} error={begin.error} />}
        {run.underWay && stop.error !== null && (
          <ErrorState title={t.notStopped} error={stop.error} />
        )}
        <DataView
          answer={run}
          what={t.run.what}
          empty={{
            when: ({ state }) => state === "never" && !run.underWay,
            title: t.run.none.title,
            description: t.run.none.description,
          }}
        >
          {(last) => (
            <Stack gap="medium">
              {run.underWay ? <Comparing last={last} /> : <Ended last={last} />}
              {/* If somebody else began this one, what is known is of the one before. */}
              {!(run.underWay && last.state !== "running") && (
                <Differences
                  found={last.differences}
                  leftOut={last.differences_left_out}
                  onAdopt={onAdopt}
                />
              )}
            </Stack>
          )}
        </DataView>
      </Stack>
    </Section>
  );
}

type Last = Schemas["ComparisonRun"];

/** What it had found when it was last asked for. Only "Refresh" asks for it: each time is a line of the audit trail. */
function Comparing({ last }: { last: Last }) {
  const t = useTexts();
  const found = last.state === "running" ? last.differences.length + last.differences_left_out : 0;
  return <Progress label={t.run.goes} hint={found === 0 ? t.wait : t.run.soFar(found)} />;
}

function Ended({ last }: { last: Last }) {
  const t = useTexts();
  const { state, by, why, found, differences, differences_left_out, ended_at } = last;
  return (
    <Stack gap="medium">
      {(state === "failed" || state === "stopped") && (
        <Alert
          tone={state === "failed" ? "danger" : "warning"}
          title={state === "failed" ? t.run.failed : t.run.stopped}
          announce
        >
          <Stack gap="small">
            {why !== null && <Text fromServer>{why}</Text>}
            <Text>{t.run.notWhole}</Text>
          </Stack>
        </Alert>
      )}
      <Inline>
        {by !== null && <Text inline>{t.run.by(t.who(by.client, by.user))}</Text>}
        {ended_at !== null && <Moment at={ended_at} />}
      </Inline>
      {found !== null && differences.length + differences_left_out === 0 && (
        <Text>{t.run.nothing}</Text>
      )}
    </Stack>
  );
}
