import { type Schemas, useTenants } from "#api";
import { makesNoObject } from "#lib/kmip";
import { objectPath } from "#lib/tenant";
import { Code, Identifier, KeyValueList, Link, Moment, ObjectName, Stack, Text } from "#ui";

import { useTexts } from "./texts";

/** What the trail has in the place of a user that is not there. What was sent is not written. */
const nobody = "(unknown)";

/** Everything that a line of the trail says, letter by letter, because its hashes are of that text. */
export function LineDetails({ line }: { line: Schemas["AuditLine"] }) {
  const t = useTexts();
  const tenant = useTenants().of(line.tenant);
  const { object, client, user, door, outcome, place, hash } = line;
  return (
    <KeyValueList
      items={[
        { label: t.line.at, value: <Moment at={line.at} exact /> },
        { label: t.line.operation, value: <Code>{line.operation}</Code> },
        {
          label: t.line.outcome,
          value: outcome === null ? t.line.intention : <Text fromServer>{outcome}</Text>,
        },
        {
          label: t.line.object,
          value:
            object === null ? null : makesNoObject.has(line.operation) ? (
              // What it made is a user, a group or a credential, which has no page.
              <Identifier>{object}</Identifier>
            ) : (
              <ObjectName id={object} to={objectPath(object, line.tenant)} />
            ),
        },
        { label: t.line.client, value: client === null ? t.line.server : <Code>{client}</Code> },
        {
          label: t.line.user,
          value:
            user === null ? null : (
              <Stack gap="tiny">
                <Code>{user}</Code>
                {user === nobody && (
                  <Text size="small" muted>
                    {t.line.nobody}
                  </Text>
                )}
              </Stack>
            ),
        },
        { label: t.line.door, value: door === null ? null : <Code>{door}</Code> },
        {
          label: t.line.request,
          value: (
            <Stack gap="tiny">
              <Identifier>{line.request}</Identifier>
              <Link to={`/audit?request=${line.request}`}>{t.line.ofRequest}</Link>
            </Stack>
          ),
        },
        { label: t.line.number, value: String(line.number) },
        { label: t.line.place, value: place === null ? t.line.waits : String(place) },
        { label: t.line.lineHash, value: <Identifier>{line.line_hash}</Identifier> },
        { label: t.line.hash, value: hash === null ? null : <Identifier>{hash}</Identifier> },
        ...(tenant === undefined ? [] : [{ label: t.line.tenant, value: <Code>{tenant}</Code> }]),
      ]}
    />
  );
}
