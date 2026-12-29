import type { Schemas } from "#api";
import { useFormats } from "#i18n";
import {
  Code,
  Identifier,
  Inline,
  KeyMark,
  KeyValueList,
  Link,
  Moment,
  Prose,
  Stack,
  Text,
} from "#ui";

import { useTexts } from "./texts";

/** The object of these is saved when they end well: until then there is none to go to. */
const makesTheObject: readonly Schemas["JournalKind"][] = ["Create", "Import"];

/** One operation that is half done: why it waits, what the server does with it, and what there is to do. */
export function EntryDetails({ entry }: { entry: Schemas["JournalEntry"] }) {
  const t = useTexts();
  const { number } = useFormats();
  const { object, kind, last_error: why } = entry;
  const id = encodeURIComponent(object);
  return (
    <KeyValueList
      items={[
        {
          label: t.entry.why,
          value: why === null ? t.entry.notYet : <Text fromServer>{why}</Text>,
        },
        { label: t.entry.server, value: <Prose>{t.kinds[kind].server}</Prose> },
        { label: t.entry.operator, value: <Prose>{t.kinds[kind].operator}</Prose> },
        { label: t.entry.opened, value: <Moment at={entry.opened_at} exact /> },
        { label: t.entry.due, value: <Moment at={entry.due_at} exact /> },
        { label: t.entry.attempts, value: number(entry.attempts) },
        {
          label: t.entry.object,
          value: (
            <Stack gap="tiny">
              <Inline>
                <KeyMark identifier={object} />
                <Identifier to={makesTheObject.includes(kind) ? undefined : `/objects/${id}`}>
                  {object}
                </Identifier>
              </Inline>
              <Link to={`/audit?object=${id}`}>{t.entry.trail}</Link>
            </Stack>
          ),
        },
        { label: t.entry.label, value: <Identifier>{entry.label}</Identifier> },
        { label: t.entry.number, value: number(entry.id) },
        { label: t.entry.tenant, value: <Code>{entry.tenant}</Code> },
      ]}
    />
  );
}
