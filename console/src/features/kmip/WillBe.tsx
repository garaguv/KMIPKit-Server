import type { ReactNode } from "react";

import { type KmipValues, kmipText } from "#lib/kmip";
import { useFormats } from "#i18n";
import { Arrival, Card, Split, Stack, Text } from "#ui";

import type { Kmip } from "./KmipPage";
import type { Kind, When } from "./newObject";
import { useTexts } from "./texts";

interface WillBeProps {
  kmip: Kmip;
  title: string;
  /** What it is: a pair is two. */
  of: Kind | "pair";
  /** What it is and what for, in a sentence. */
  what: string;
  when: When;
  /** The attributes that are sent for what is a secret. Without them, nothing is said of whether it leaves. */
  secret?: KmipValues | undefined;
  /** It is here again, after something was made: the focus goes to it. */
  isAgain: boolean;
  /** The form. */
  children: ReactNode;
}

/** A form that makes something, and beside it what will come of it, made from the same values that are sent. */
export function WillBe({ kmip, title, of, what, when, secret, isAgain, children }: WillBeProps) {
  const t = useTexts();
  const { dateTime } = useFormats();
  const { kind, date } = when;
  const says = t.will.of[of];
  const all = (
    <Split
      follows
      aside={
        <Card title={title}>
          <Stack gap="medium">
            <Text size="large">{what}</Text>
            <Text>
              {kind === "date"
                ? says.date(date === undefined ? undefined : dateTime(date))
                : says[kind]}
            </Text>
            {secret !== undefined && (
              <Text>{secret.Extractable === false ? says.stays : says.leaves}</Text>
            )}
            <Text muted>{says.owner(kmip.client)}</Text>
          </Stack>
        </Card>
      }
    >
      {children}
    </Split>
  );
  return isAgain ? <Arrival label={title}>{all}</Arrival> : all;
}

/** What an attribute has, as a text, or nothing if it is not sent. */
export const textOf = (value: KmipValues[string]) =>
  value === undefined ? undefined : kmipText(value);
/** What a mask has, by the names of its bits. */
export const bitsOfMask = (value: KmipValues[string]) =>
  Array.isArray(value) ? value.map(String) : [];
