import { useState } from "react";

import { useFailureText, useNamed } from "#i18n";
import { cipherOf } from "#lib/cipher";
import { cut, visible } from "#lib/visible";
import type { List, Schemas } from "#api";
import {
  Alert,
  Button,
  Inline,
  KeyMark,
  ListFoot,
  RadioGroup,
  RefreshButton,
  SearchInput,
  Spinner,
  Stack,
  StatusBadge,
  Text,
  TextInput,
} from "#ui";

import { type Kmip, Tag } from "./KmipPage";
import { useTexts } from "./texts";
import { asksOf, identifierOf, type UseName } from "./uses";

type AnObject = Schemas["ObjectSummary"];

/** How many keys are seen at a time: those that one tells apart at a glance. */
const seen = 6;

/** Of some objects, the keys of a type that there still are. The first are those that are active. */
export const usable = (objects: readonly AnObject[] | undefined, types: readonly string[] = []) =>
  objects
    ?.filter(
      ({ object_type: type, state, key_gone }) =>
        types.includes(type) && !state.startsWith("Destroyed") && !key_gone,
    )
    .sort((a, b) => Number(b.state === "Active") - Number(a.state === "Active"));

interface KeyInputProps {
  kmip: Kmip;
  operation: UseName;
  /** What was asked of the objects of the client, and of them those that can do it. */
  keys: List<"listObjects">;
  known: readonly AnObject[] | undefined;
  /** The one that was chosen before coming here. It goes first. */
  chosen: string;
  id: string;
  setId: (id: string) => void;
}

/** Those that have the use and the type, and cannot do it any more: how many were destroyed, and of how many the backend lost the key. */
function lostOf(objects: readonly AnObject[] = [], types: readonly string[] = []) {
  const those = objects.filter(({ object_type: type }) => types.includes(type));
  const destroyed = those.filter(({ state }) => state.startsWith("Destroyed"));
  const gone = those.filter((it) => it.key_gone && !destroyed.includes(it));
  return { destroyed: destroyed.length, gone: gone.length };
}

/** The key, by its mark and its name among those of the client that can do it. Any other is written by its identifier. */
export function KeyInput({ kmip, operation, keys, known, chosen, id, setId }: KeyInputProps) {
  const t = useTexts();
  const say = useFailureText();
  const named = useNamed();
  const [sought, setSought] = useState("");
  const [asked, setAsked] = useState<boolean>();
  const { key: { usage, types } = { usage: "", types: [] }, protects = false } = asksOf(operation);
  const { error } = keys;
  const isHere = (it: AnObject) => it.id === id;

  const all = known ?? [];
  const isPending = known === undefined && error === null;
  const isComing = isPending && asked !== true;
  // The first page may have none that can do it, and another one some.
  const isNone = all.length === 0 && !keys.foot.more;
  const isWritten = asked ?? (isNone || (chosen !== "" && !all.some(isHere)));
  const text = sought.trim().toLowerCase();
  const like = all.filter(
    ({ names, id: own }) =>
      names.some((it) => it.toLowerCase().includes(text)) ||
      own.toLowerCase().includes(identifierOf(text, all).toLowerCase()),
  );
  const lost = lostOf(keys.data?.items, types);
  const isLost = lost.destroyed + lost.gone > 0;
  const isMore = all.length > seen;
  const it = all.find(isHere);
  const first = [...like]
    .sort((a, b) => Number(b.id === chosen) - Number(a.id === chosen))
    .slice(0, seen);
  // What is chosen is always seen, and nothing changes its place when it is chosen.
  const shown = it === undefined || first.includes(it) ? first : [...first, it];
  // What is written may be one of the list, though it is destroyed or came with other dashes.
  const whole = identifierOf(id, keys.data?.items);
  const one = keys.data?.items.find((its) => its.id === whole);
  const warningOf = ({ state, key_gone }: AnObject) => {
    const said = named("state", state, state);
    if (key_gone) return t.key.isGone;
    if (state === "Active") return undefined;
    return protects || state === "PreActive" || state.startsWith("Destroyed")
      ? t.key.notActive(said)
      : t.key.past(said);
  };
  const shownOne = isWritten ? one : it;
  const warning = shownOne && warningOf(shownOne);
  const written = (
    <>
      <TextInput
        label={t.key.label}
        hint={
          error !== null
            ? t.key.failed(say(error).text)
            : known !== undefined && isNone
              ? isLost
                ? t.key.noneNow(kmip.client, usage, lost)
                : t.key.none(kmip.client, usage)
              : t.key.hint
        }
        actions={<Tag name="UniqueIdentifier" />}
        required
        code
        value={id}
        onChange={(identifier) => {
          setAsked(true);
          setId(identifier);
        }}
      />
      {one !== undefined && (
        <Inline>
          <KeyMark identifier={one.id} state={one.state} />
          <Text inline>
            {one.names.length === 0
              ? t.key.isUnnamed
              : t.key.is(cut(visible(one.names.join(", "))))}
          </Text>
          <StatusBadge kind="state" name={one.state} />
        </Inline>
      )}
      {error !== null && (
        <Inline>
          <RefreshButton answer={keys} />
        </Inline>
      )}
    </>
  );
  const list = (
    <>
      {(isMore || keys.foot.more) && (
        <SearchInput
          label={t.key.search}
          // With no key to choose, there is none to send either.
          error={like.length === 0 && it === undefined ? t.key.noneLikeThat : undefined}
          value={sought}
          onChange={setSought}
        />
      )}
      <RadioGroup
        label={t.key.label}
        actions={<Tag name="UniqueIdentifier" />}
        required
        options={shown.map(({ id: own, names, state, algorithm, length }) => ({
          value: own,
          label: names.length === 0 ? own : cut(visible(names.join(", "))),
          mark: <KeyMark identifier={own} state={state} />,
          hint: [cipherOf({ algorithm, length }), named("state", state, state)]
            .filter((part) => part !== null)
            .join(" · "),
        }))}
        value={id}
        onChange={setId}
      />
      {isMore && (
        <Text size="small" muted>
          {t.key.shown(shown.length, all.length)}
        </Text>
      )}
      {protects && !keys.foot.more && all.every(({ state }) => state !== "Active") && (
        <Text size="small" muted>
          {t.key.noneActive(all.length)}
        </Text>
      )}
      {keys.foot.more && <ListFoot {...keys.foot} />}
      {isLost && (
        <Text size="small" muted>
          {t.key.leftOut(lost)}
        </Text>
      )}
    </>
  );
  return (
    <Stack gap="small">
      {isComing ? <Spinner label={t.key.coming} /> : isWritten ? written : list}
      {warning !== undefined && <Alert tone="warning" title={warning} />}
      {/* In its place in the three, for the focus to stay on it. */}
      {(!isNone || isPending) && (
        <Inline>
          <Button
            label={isWritten && !isComing ? t.key.choose : t.key.write}
            tone="quiet"
            size="small"
            onPress={() => {
              const writes = isComing || !isWritten;
              setAsked(writes);
              setSought("");
              if (!writes && !all.some(isHere)) setId("");
            }}
          />
        </Inline>
      )}
    </Stack>
  );
}
