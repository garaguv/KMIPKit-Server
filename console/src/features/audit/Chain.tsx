import { type Schemas, useAuditChain, useAuditVerification, useVerifyAudit } from "#api";
import { useFormats } from "#i18n";
import {
  Alert,
  Button,
  Code,
  DataView,
  Disclosure,
  ErrorState,
  Identifier,
  Inline,
  KeyValueList,
  Moment,
  Progress,
  Prose,
  RefreshButton,
  Section,
  Split,
  Stack,
  Text,
} from "#ui";

import { useTexts } from "./texts";

/** Whether the chain of the trail holds, and where it ends. */
export function Chain() {
  const t = useTexts();
  const check = useAuditVerification();
  const begin = useVerifyAudit();
  const chain = useAuditChain();
  const last = check.data;
  const isEnded = !check.underWay && last !== undefined && last.state !== "never";
  const end = (
    <Section
      title={t.end.title}
      description={t.end.description}
      actions={<RefreshButton answer={chain} />}
    >
      <DataView
        answer={chain}
        what={t.end.what}
        empty={{
          // With no line in its place yet it may be stopped already, and that is what has to be said.
          when: ({ place, failing, stops_the_server: stops }) =>
            place === 0 && failing === null && !stops,
          title: t.end.none.title,
          description: t.end.none.description,
        }}
      >
        {(end) => <End end={end} />}
      </DataView>
    </Section>
  );
  const verdict = (
    <Section
      title={t.check.title}
      description={t.check.description}
      actions={
        <Inline>
          <RefreshButton answer={check} />
          <Button
            label={t.check.begin}
            tone="accent"
            busy={begin.isPending || check.underWay}
            onPress={() => {
              begin.mutate({});
            }}
          />
        </Inline>
      }
    >
      <Stack gap="medium">
        {begin.error !== null && <ErrorState title={t.check.notBegun} error={begin.error} />}
        <DataView
          answer={check}
          what={t.check.what}
          empty={{
            when: ({ state }) => state === "never" && !check.underWay,
            title: t.check.never.title,
            description: t.check.never.description,
          }}
        >
          {(last) => (check.underWay ? <Checking last={last} /> : <Verdict last={last} />)}
        </DataView>
        <Disclosure title={t.check.limits.title} description={t.check.limits.description}>
          <Prose>{t.check.limits.why}</Prose>
        </Disclosure>
      </Stack>
    </Section>
  );
  return (
    <Split aside={isEnded ? <Facts last={last} /> : undefined} after={end}>
      {verdict}
    </Split>
  );
}

type Verification = Schemas["AuditVerification"];

/** How far it was when it was last asked for. Only "Refresh" asks for it: each time is a line of the trail. */
function Checking({ last }: { last: Verification }) {
  const t = useTexts();
  // If somebody else began it, what is known is of the one before.
  const lines = last.state === "running" ? last.lines : 0;
  return (
    <Progress
      label={t.check.goes}
      value={lines === 0 ? undefined : lines}
      max={last.place}
      hint={lines === 0 ? t.check.wait : t.check.soFar(lines, last.place)}
    />
  );
}

/** Who asked for it, when, and how far it went. */
function Facts({ last }: { last: Verification }) {
  const t = useTexts();
  const { number } = useFormats();
  const { by, place, hash } = last;
  return (
    <Section title={t.check.last}>
      <KeyValueList
        aside
        items={[
          {
            label: t.check.began,
            value: last.started_at === null ? null : <Moment at={last.started_at} />,
          },
          {
            label: t.check.ended,
            value: last.ended_at === null ? null : <Moment at={last.ended_at} />,
          },
          { label: t.check.by, value: by === null ? null : t.check.who(by.client, by.user) },
          { label: t.check.lines, value: number(last.lines) },
          { label: t.check.place, value: place === null ? null : number(place) },
          { label: t.hash, value: hash === null ? null : <Identifier>{hash}</Identifier> },
        ]}
      />
    </Section>
  );
}

/** What it found, which is what the screen is opened for. */
function Verdict({ last: { state, why, has_key: hasKey } }: { last: Verification }) {
  const t = useTexts();
  return (
    <>
      {state === "fits" && (
        <Alert lead tone="success" title={t.check.fits} announce>
          <Text>{hasKey ? t.withKey : t.withoutKey}</Text>
        </Alert>
      )}
      {(state === "broken" || state === "unread") && (
        <Alert
          lead
          tone={state === "broken" ? "danger" : "warning"}
          title={t.check[state].title}
          announce
        >
          <Stack gap="small">
            {why !== null && <Text fromServer>{why}</Text>}
            <Text>{t.check[state].what}</Text>
          </Stack>
        </Alert>
      )}
    </>
  );
}

function End({ end }: { end: Schemas["AuditChain"] }) {
  const t = useTexts();
  const { exact, number } = useFormats();
  const { failing, sent, stops_the_server: stops, refuse_after_seconds: refuses } = end;
  return (
    <Stack gap="medium">
      {(failing !== null || stops) && (
        <Alert
          tone={stops ? "danger" : "warning"}
          filled={stops}
          title={stops ? t.end.stops : t.end.failing}
        >
          {failing !== null && <Text fromServer>{failing}</Text>}
        </Alert>
      )}
      <KeyValueList
        items={[
          { label: t.end.place, value: end.place === 0 ? t.end.none.title : number(end.place) },
          ...(end.place === 0
            ? []
            : [{ label: t.hash, value: <Identifier>{end.hash}</Identifier> }]),
          { label: t.end.waiting, value: t.end.lines(end.waiting) },
          { label: t.end.key, value: end.has_key ? t.withKey : t.withoutKey },
          { label: t.end.sent, value: sent === null ? null : <Code>{sent.to}</Code> },
          ...(sent === null
            ? []
            : [
                { label: t.end.upTo, value: t.end.sentUpTo(sent.up_to, end.place) },
                {
                  label: t.end.ifNotTaken,
                  value:
                    refuses === null ? t.end.goesOn : t.end.refuses(exact(refuses, "duration")),
                },
              ]),
        ]}
      />
      {end.place > 0 && <Text muted>{t.end.writeDown}</Text>}
    </Stack>
  );
}
