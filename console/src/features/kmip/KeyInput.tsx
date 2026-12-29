import { useState } from "react";

import { useFailureText, useNamed } from "#i18n";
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

/** The key, by its mark and its name among those of the client that can do it. Any other is written by its identifier. */
export function KeyInput({ kmip, operation, keys, known, chosen, id, setId }: KeyInputProps) {
  const t = useTexts();
  const say = useFailureText();
  const named = useNamed();
  const [sought, setSought] = useState("");
  const [asked, setAsked] = useState<boolean>();
  const { key: { usage } = { usage: "" }, protects = false } = asksOf(operation);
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
  const isMore = all.length > seen;
  const it = all.find(isHere);
  const first = [...like]
    .sort((a, b) => Number(b.id === chosen) - Number(a.id === chosen))
    .slice(0, seen);
  // What is chosen is always seen, and nothing changes its place when it is chosen.
  const shown = it === undefined || first.includes(it) ? first : [...first, it];
  const written = (
    <>
      <TextInput
        label={t.key.label}
        hint={
          error !== null
            ? t.key.failed(say(error).text)
            : known !== undefined && isNone
              ? t.key.none(kmip.client, usage)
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
          label: names.length === 0 ? own : names.join(", "),
          mark: <KeyMark identifier={own} state={state} />,
          hint: [
            algorithm,
            length === null ? null : t.length.bits(length),
            named("state", state, state),
          ]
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
      {keys.foot.more && <ListFoot {...keys.foot} />}
      {it !== undefined && it.state !== "Active" && (
        <Alert
          tone="warning"
          title={
            protects || it.state === "PreActive"
              ? t.key.notActive(named("state", it.state, it.state))
              : t.key.past(named("state", it.state, it.state))
          }
        />
      )}
    </>
  );
  return (
    <Stack gap="small">
      {isComing ? <Spinner label={t.key.coming} /> : isWritten ? written : list}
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
