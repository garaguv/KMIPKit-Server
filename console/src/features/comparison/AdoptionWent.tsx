import type { ReactNode } from "react";

import type { Schemas } from "#api";
import { cut, visible } from "#lib/visible";
import { useFormats } from "#i18n";
import {
  Alert,
  Button,
  Code,
  Inline,
  KeyValueList,
  Link,
  Moment,
  Split,
  Stack,
  StatusBadge,
  Table,
  Text,
} from "#ui";

import { useTexts } from "./texts";

type Last = Schemas["Adoption"];
type Request = Schemas["AdoptionRequest"];

interface AdoptionWentProps {
  last: Last;
  /** Asks whether to do what was only said. Without it, it is not offered. */
  onApply?: ((request: Request, count: number) => void) | undefined;
  /** Why what was only said cannot be done now. */
  cannot?: string | undefined;
}

/** How the last adoption went, or what it would have done, and the way to do it. */
export function AdoptionWent({ last, onApply, cannot }: AdoptionWentProps) {
  const t = useTexts();
  const { number } = useFormats();
  const { asked, by, done } = last;
  return (
    <Split
      aside={
        <KeyValueList
          aside
          items={[
            ...(asked === null
              ? []
              : [
                  { label: t.adopt.owner, value: <Code>{asked.owner}</Code> },
                  {
                    label: t.adopt.state,
                    value:
                      asked.state === null ? (
                        t.adopt.stateOfBackend
                      ) : (
                        <StatusBadge kind="state" name={asked.state} />
                      ),
                  },
                  {
                    label: t.adopt.which,
                    value:
                      asked.keys.length === 0 ? t.adopt.all : t.adopt.chosen(asked.keys.length),
                  },
                ]),
            ...(done === null
              ? []
              : [
                  { label: t.adopt.listed, value: number(done.listed) },
                  { label: t.adopt.known, value: number(done.known) },
                  { label: t.adopt.leftOut, value: number(done.left_out) },
                ]),
            { label: t.by, value: by === null ? null : t.who(by.client, by.user) },
            {
              label: t.began,
              value: last.started_at === null ? null : <Moment at={last.started_at} />,
            },
            {
              label: t.ended,
              value: last.ended_at === null ? null : <Moment at={last.ended_at} />,
            },
          ]}
        />
      }
    >
      <Stack gap="huge">
        <Answer last={last} onApply={onApply} cannot={cannot} />
        <AdoptionLines last={last} />
      </Stack>
    </Split>
  );
}

function Answer({ last, onApply, cannot }: AdoptionWentProps) {
  const t = useTexts();
  const { state, asked, done, why } = last;
  if (state === "done" && done !== null) {
    if (asked?.apply === true) {
      return (
        <Alert
          tone="success"
          title={t.adopt.did(done.adopted, cut(visible(asked.owner)))}
          announce
          actions={
            <Inline>
              <Link to={`/objects?owner=${encodeURIComponent(asked.owner)}`}>
                {t.adopt.toObjects}
              </Link>
              <Link to="/audit?operation=Adopt">{t.adopt.toTrail}</Link>
            </Inline>
          }
        >
          <Text>{t.adopt.after}</Text>
        </Alert>
      );
    }
    return (
      <Alert
        tone="info"
        title={t.adopt.would(done.adopted)}
        announce
        actions={
          onApply !== undefined &&
          asked !== null &&
          done.adopted > 0 && (
            <Button
              label={t.adopt.apply}
              tone="accent"
              onPress={() => {
                onApply(asked, done.adopted);
              }}
            />
          )
        }
      >
        <Text>{t.adopt.nothingChanged}</Text>
        {cannot !== undefined && done.adopted > 0 && <Text>{cannot}</Text>}
      </Alert>
    );
  }
  if (state !== "failed" && state !== "stopped") return null;
  return (
    <Alert
      tone={state === "failed" ? "danger" : "warning"}
      title={state === "failed" ? t.run.failed : t.run.stopped}
      announce
    >
      <Stack gap="small">
        {why !== null && <Text fromServer>{why}</Text>}
        <Text>{asked?.apply === true ? t.adopt.partly : t.adopt.nothingChanged}</Text>
      </Stack>
    </Alert>
  );
}

/** What the server said of each key, in its words. */
export function AdoptionLines({ last }: { last: Last }): ReactNode {
  const t = useTexts();
  if (last.lines.length === 0) return null;
  return (
    <Stack gap="small">
      <Table
        caption={t.adopt.lines}
        columns={[
          {
            key: "line",
            label: t.adopt.line,
            cell: ({ line }) => (
              <Text fromServer inline>
                {line}
              </Text>
            ),
          },
        ]}
        rows={last.lines.map((line, at) => ({ line, at }))}
        rowKey={({ at }) => String(at)}
      />
      {last.lines_left_out > 0 && <Text muted>{t.adopt.linesLeftOut(last.lines_left_out)}</Text>}
    </Stack>
  );
}
