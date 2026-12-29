import { useState } from "react";

import { useFailureText, useNamed } from "#i18n";
import { cipherOf } from "#lib/cipher";
import { identifierOf, isUuid } from "#lib/identifier";
import { cut, visible } from "#lib/visible";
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
import type { AnObject, Keys } from "./useKeys";
import { asksOf, type UseName } from "./uses";

/** How many keys are seen at a time: those that one tells apart at a glance. */
const seen = 6;

interface KeyInputProps {
  kmip: Kmip;
  operation: UseName;
  /** What is known of the keys of the client. */
  keys: Keys;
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
export function KeyInput({ kmip, operation, keys, chosen, id, setId }: KeyInputProps) {
  const t = useTexts();
  const say = useFailureText();
  const named = useNamed();
  const [sought, setSought] = useState("");
  const [asked, setAsked] = useState<boolean>();
  const { key: { usage, types } = { usage: "", types: [] }, protects = false } = asksOf(operation);
  const { list: pages, items, known, one, wrong, failure, named: byName } = keys;
  const { error } = pages;
  // It may have come in the address in capitals, or without its dashes.
  const own = identifierOf(id, items);
  const isHere = (it: AnObject) => it.id === own;

  const all = known ?? [];
  const more = pages.foot.more;
  const isPending = known === undefined && error === null;
  const isComing = isPending && asked !== true;
  // The first page may have none that can do it, and another one some.
  const isNone = all.length === 0 && !more;
  const isWritten = asked ?? (isNone || (id !== "" && !all.some(isHere)));
  const text = sought.trim().toLowerCase();
  const like = all.filter(
    ({ names, id: its }) =>
      names.some((it) => it.toLowerCase().includes(text)) ||
      its.toLowerCase().includes(identifierOf(text).toLowerCase()),
  );
  const lost = lostOf(items, types);
  const isLost = lost.destroyed + lost.gone > 0;
  const isMore = all.length > seen;
  const it = all.find(isHere);
  const before = identifierOf(chosen, items);
  const shownFirst = [...like]
    .sort((a, b) => Number(b.id === before) - Number(a.id === before))
    .slice(0, seen);
  // What is chosen is always seen, and nothing changes its place when it is chosen.
  const shown = it === undefined || shownFirst.includes(it) ? shownFirst : [...shownFirst, it];
  const warningOf = ({ owner, state, key_gone }: AnObject) => {
    const said = named("state", state, state);
    if (wrong === "notOurs") return t.key.notOurs(cut(visible(owner)), kmip.client);
    if (wrong !== undefined) return t.key.cannot(usage);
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
            : failure?.code === "not_found"
              ? t.key.notThere
              : failure !== null
                ? say(failure).text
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
          <RefreshButton answer={pages} />
        </Inline>
      )}
    </>
  );
  const look = () => {
    if (text === "" || !more) return;
    // An identifier is looked for as one.
    if (isUuid(sought)) {
      setAsked(true);
      setId(sought.trim());
    } else byName.look(sought.trim());
  };
  const list = (
    <>
      {(isMore || more) && (
        <SearchInput
          label={t.key.search}
          // With no key to choose, there is none to send either.
          error={
            like.length > 0 || it !== undefined || byName.busy
              ? undefined
              : byName.none && byName.name === sought.trim()
                ? t.key.noneNamed
                : more
                  ? t.key.noneYet
                  : t.key.noneLikeThat
          }
          value={sought}
          onChange={setSought}
          onSearch={look}
        />
      )}
      {more && text !== "" && (
        <Inline>
          <Button
            label={t.key.askServer}
            icon="search"
            size="small"
            busy={byName.busy}
            onPress={look}
          />
        </Inline>
      )}
      <RadioGroup
        label={t.key.label}
        actions={<Tag name="UniqueIdentifier" />}
        required
        options={shown.map(({ id: its, names, state, algorithm, length }) => ({
          value: its,
          label: names.length === 0 ? its : cut(visible(names.join(", "))),
          mark: <KeyMark identifier={its} state={state} />,
          hint: [cipherOf({ algorithm, length }), named("state", state, state)]
            .filter((part) => part !== null)
            .join(" · "),
        }))}
        value={own}
        onChange={setId}
      />
      {isMore && !more && (
        <Text size="small" muted>
          {t.key.shown(all.length)}
        </Text>
      )}
      {protects && !more && all.every(({ state }) => state !== "Active") && (
        <Text size="small" muted>
          {t.key.noneActive(all.length)}
        </Text>
      )}
      {more && (
        <ListFoot {...pages.foot} count={t.key.lookedAt(pages.foot.shown, kmip.client, usage)} />
      )}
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
