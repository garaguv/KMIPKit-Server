import type { Schemas } from "#api";
import {
  EmptyState,
  Identifier,
  Inline,
  type KeyValue,
  KeyValueList,
  Name,
  Section,
  Split,
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { opensSomething } from "./groups";
import { OperationsTable } from "./Operations";
import { hasSpecial } from "./Special";
import { useTexts } from "./texts";
import { ToConfiguration } from "./ToConfiguration";

interface PermissionsProps {
  client: Schemas["ClientDetail"];
}

/** Who the client is, and everything it may do. */
export function Permissions({ client }: PermissionsProps) {
  const t = useTexts();
  const { name, certificate, console, operations, process_with_keys, wrapped_keys } = client;
  const special = (
    <Section title={t.special.title} description={t.special.about}>
      <KeyValueList
        items={[
          {
            label: t.special.console.title,
            value: (
              <Stack gap="tiny">
                {console === null ? (
                  <Text>{t.special.console.none}</Text>
                ) : (
                  <>
                    <StatusBadge
                      tone={console === "change" ? "info" : "neutral"}
                      label={t.special.console[console].short}
                    />
                    <Text muted>{t.special.console[console].means}</Text>
                  </>
                )}
                <ToConfiguration
                  setting="clients[].console"
                  client={name}
                  what={t.special.console.title}
                />
              </Stack>
            ),
          },
          {
            label: t.special.keys.title,
            value: (
              <Stack gap="tiny">
                {process_with_keys.length === 0 ? (
                  <Text>{t.special.keys.none}</Text>
                ) : (
                  <>
                    <Inline>
                      {process_with_keys.map((state) => (
                        <StatusBadge key={state} kind="state" name={state} />
                      ))}
                    </Inline>
                    <Text muted>
                      {opensSomething(operations) ? t.special.keys.means : t.special.keys.idle}
                    </Text>
                    {process_with_keys.includes("Compromised") && (
                      <Text muted>{t.special.keys.compromised}</Text>
                    )}
                  </>
                )}
                <ToConfiguration
                  setting="clients[].process_with_keys"
                  client={name}
                  what={t.special.keys.title}
                />
              </Stack>
            ),
          },
          {
            label: t.special.wrapped.title,
            value: (
              <Stack gap="tiny">
                {wrapped_keys.length === 0 ? (
                  <Text>{t.special.wrapped.none}</Text>
                ) : (
                  wrapped_keys.map((what) => (
                    <Stack key={what} gap="none">
                      <Text>{t.special.wrapped[what].short}</Text>
                      <Text muted>{t.special.wrapped[what].means}</Text>
                    </Stack>
                  ))
                )}
                <ToConfiguration
                  setting="clients[].wrapped_keys"
                  client={name}
                  what={t.special.wrapped.title}
                />
              </Stack>
            ),
          },
        ]}
      />
    </Section>
  );
  // What few clients have goes first when this one has it, for nobody to miss it.
  const isUnusual = hasSpecial(client);
  return (
    <Split
      asideFirst
      aside={
        <Section title={t.certificate.title} description={t.certificate.about}>
          <KeyValueList
            aside
            items={[
              {
                label: t.certificate.how,
                value: (
                  <Stack gap="none">
                    <Text>{t.enrolled[certificate.by].how}</Text>
                    <Text muted>{t.enrolled[certificate.by].means}</Text>
                  </Stack>
                ),
              },
              ...partsOf(certificate, t),
            ]}
          />
          <ToConfiguration setting="clients[]" client={name} what={t.certificate.title} />
        </Section>
      }
    >
      {isUnusual && special}
      <Section
        title={t.operations.title}
        description={t.operations.about}
        actions={
          <ToConfiguration setting="clients[].operations" client={name} what={t.operations.title} />
        }
      >
        {operations.length === 0 ? (
          <EmptyState title={t.operations.none.title} description={t.operations.none.description} />
        ) : (
          <OperationsTable operations={operations} />
        )}
      </Section>
      {!isUnusual && special}
    </Split>
  );
}

/** What the server compares of a certificate, to be copied. Its subject is a text that an authority wrote. */
function partsOf(it: Schemas["Enrolment"], t: ReturnType<typeof useTexts>): KeyValue[] {
  if (it.by === "certificate_sha256")
    return [{ label: t.certificate.fingerprint, value: <Identifier>{it.sha256}</Identifier> }];
  return [
    ...(it.by === "issuer_and_serial_number"
      ? [{ label: t.certificate.serialNumber, value: <Identifier>{it.serial_number}</Identifier> }]
      : [
          { label: t.certificate.subject, value: <Name whole>{it.subject}</Name> },
          {
            label: t.certificate.subjectFingerprint,
            value: <Identifier>{it.subject_sha256}</Identifier>,
          },
        ]),
    { label: t.certificate.authority, value: <Identifier>{it.issuer_key_sha256}</Identifier> },
  ];
}
