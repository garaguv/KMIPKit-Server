import { type Schemas, useTenants } from "#api";
import { objectPath } from "#lib/tenant";
import { useFormats } from "#i18n";
import { Code, Identifier, KeyValueList, Link, Moment, ObjectName, Prose, Stack, Text } from "#ui";

import { useTexts } from "./texts";

/** The object of these is saved when they end well: until then there is none to go to. */
const makesTheObject: readonly Schemas["JournalKind"][] = ["Create", "Import"];

/** One operation that is half done: why it waits, what the server does with it, and what there is to do. */
export function EntryDetails({ entry }: { entry: Schemas["JournalEntry"] }) {
  const t = useTexts();
  const { number } = useFormats();
  const { object, kind, last_error: why } = entry;
  const tenant = useTenants().of(entry.tenant);
  const trail = `/audit?object=${encodeURIComponent(object)}${
    tenant === undefined ? "" : `&tenant=${encodeURIComponent(tenant)}`
  }` as const;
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
              <ObjectName
                id={object}
                to={makesTheObject.includes(kind) ? undefined : objectPath(object, entry.tenant)}
              />
              <Link to={trail}>{t.entry.trail}</Link>
            </Stack>
          ),
        },
        { label: t.entry.label, value: <Identifier>{entry.label}</Identifier> },
        { label: t.entry.number, value: number(entry.id) },
        ...(tenant === undefined ? [] : [{ label: t.entry.tenant, value: <Code>{tenant}</Code> }]),
      ]}
    />
  );
}
