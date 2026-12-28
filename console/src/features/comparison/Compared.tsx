import { type Schemas, useMay, useStatus } from "#api";
import { useFormats } from "#i18n";
import {
  Alert,
  DataView,
  Disclosure,
  KeyValueList,
  Moment,
  RefreshButton,
  Section,
  Stack,
  Text,
} from "#ui";

import { Counts } from "./Counts";
import { Run } from "./Run";
import { useTexts } from "./texts";

/** The comparison that the server does by itself, and the one that is asked for here. */
export function Compared({ onAdopt }: { onAdopt: (key: string) => void }) {
  const t = useTexts();
  const may = useMay("change");
  // The status has what `getComparison` says, and leaves no line in the audit trail.
  const status = useStatus();
  const run = <Run onAdopt={onAdopt} />;
  return (
    <Stack>
      <Section
        title={t.last.title}
        description={t.last.description}
        actions={<RefreshButton answer={status} />}
      >
        <DataView
          answer={status}
          what={t.last.what}
          empty={{
            when: ({ comparison: { last, failed } }) => last === null && failed === null,
            title: t.last.none.title,
            description: t.last.none.description,
          }}
        >
          {({ comparison }) => <Last comparison={comparison} />}
        </DataView>
      </Section>
      {may ? (
        run
      ) : (
        // It is there only if the configuration lets the console change something, and to ask leaves a line: so, when it is opened.
        <Disclosure title={t.run.title} description={t.run.others}>
          {run}
        </Disclosure>
      )}
    </Stack>
  );
}

function Last({ comparison }: { comparison: Schemas["Comparison"] }) {
  const t = useTexts();
  const { exact } = useFormats();
  const { last, failed } = comparison;
  return (
    <Stack gap="medium">
      {failed !== null && (
        <Alert tone="warning" title={t.last.failed}>
          <Text fromServer>{failed}</Text>
        </Alert>
      )}
      {last !== null && <Counts found={last.found} />}
      <KeyValueList
        items={[
          { label: t.ended, value: last === null ? null : <Moment at={last.ended_at} /> },
          { label: t.last.every, value: exact(comparison.every_seconds, "duration") },
        ]}
      />
    </Stack>
  );
}
