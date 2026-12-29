import { useState } from "react";

import { passwordHash, shortestPassword } from "#lib/password";

import { Button } from "../Button/Button";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { useFocusKept } from "../focus";
import { useForgotten } from "../forgotten";
import { Inline } from "../Inline/Inline";
import { useLatest } from "../latest";
import { Secret } from "../Secret/Secret";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { readObject } from "../TextArea/json";
import { TextArea } from "../TextArea/TextArea";
import { useTexts } from "../texts";
import { TextInput } from "../TextInput/TextInput";

/** What the server gives in the place of a secret. Sent back, it means the one there was: `SecretValue`. */
export interface SecretValue {
  secret: "set";
  /** Its place: `clients[2].users[0].password_hash`. */
  from: string;
}

/** A block of which the server says nothing: `free`. */
export type FreeBlock = Record<string, unknown>;

export type SecretInputProps = Omit<FieldOptions, "error"> &
  (
    | {
        /** A password, of which only the hash is given, made here. */
        format: "password_hash";
        value: SecretValue | string | undefined;
        onChange: (value: SecretValue | string) => void;
      }
    | {
        /** A block of settings that nobody describes, and may have a secret. It is written in JSON. */
        format: "free";
        value: SecretValue | FreeBlock | undefined;
        onChange: (value: SecretValue | FreeBlock) => void;
      }
  );

const isKept = (value: unknown): value is SecretValue =>
  typeof value === "object" && value !== null && "secret" in value && value.secret === "set";

/**
 * A secret: that it is set and where, to keep it as it is or to give another. What is written is taken with a
 * button, and from then on it is not here.
 */
export function SecretInput(props: SecretInputProps) {
  const { value, onChange, required, label, hint, labelHidden, path, actions } = props;
  const group = { label, hint, labelHidden, path, actions };
  const t = useTexts();
  const [writing, setWriting] = useState(false);
  // The one there was, to go back to it.
  const [before, setBefore] = useState(isKept(value) ? value : undefined);
  if (isKept(value) && value.from !== before?.from) setBefore(value);

  useForgotten(() => {
    if (value === undefined || isKept(value)) return;
    if (before !== undefined) onChange(before);
    else if (props.format === "free") props.onChange({});
  });

  const asks = value === undefined || writing;
  const shown = useFocusKept(asks ? "asks" : isKept(value) ? "kept" : "new");

  if (asks) {
    const done = () => {
      setWriting(false);
    };
    return (
      <FieldGroup {...group} ref={shown} required={required}>
        {props.format === "password_hash" ? (
          <NewPassword
            required={required === true || writing}
            onTake={(hash) => {
              props.onChange(hash);
              done();
            }}
          />
        ) : (
          <NewBlock
            required={required === true || writing}
            onTake={(block) => {
              props.onChange(block);
              done();
            }}
          />
        )}
        {writing && <Button label={t.confirmDialog.cancel} size="small" onPress={done} />}
      </FieldGroup>
    );
  }
  return (
    <FieldGroup {...group} ref={shown} required={required}>
      <Inline>
        {isKept(value) ? (
          <Secret set from={value.from} />
        ) : (
          <StatusBadge tone="info" label={t.secretInput.taken} />
        )}
        <Button
          label={t.secretInput.another}
          size="small"
          onPress={() => {
            setWriting(true);
          }}
        />
        {!isKept(value) && before !== undefined && (
          <Button
            label={t.secretInput.keep}
            size="small"
            onPress={() => {
              onChange(before);
            }}
          />
        )}
      </Inline>
    </FieldGroup>
  );
}

interface NewProps<Value> {
  required: boolean;
  onTake: (value: Value) => void;
}

/** A password, twice because it is not seen, of which only the hash goes out of here. */
function NewPassword({ required, onTake }: NewProps<string>) {
  const t = useTexts();
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const take = useLatest(onTake);
  const short = Array.from(password).length < shortestPassword;
  const written = password !== "" || again !== "";
  return (
    <>
      <TextInput
        label={t.secretInput.password}
        hint={t.secretInput.shortest(shortestPassword)}
        type="password"
        autoComplete="new-password"
        required={required}
        error={password !== "" && short ? t.secretInput.shortest(shortestPassword) : undefined}
        unfinished={written || busy ? t.secretInput.unfinished(t.secretInput.take) : undefined}
        value={password}
        onChange={setPassword}
      />
      <TextInput
        label={t.secretInput.again}
        type="password"
        autoComplete="new-password"
        required={required}
        error={again !== "" && again !== password ? t.secretInput.different : undefined}
        value={again}
        onChange={setAgain}
      />
      <Button
        label={t.secretInput.take}
        size="small"
        busy={busy}
        disabled={short || password !== again}
        onPress={() => {
          setBusy(true);
          setPassword("");
          setAgain("");
          void passwordHash(password).then(take);
        }}
      />
    </>
  );
}

/** A block of settings in JSON. */
function NewBlock({ required, onTake }: NewProps<FreeBlock>) {
  const t = useTexts();
  const [text, setText] = useState("");
  const block = readObject(text);
  useForgotten(() => {
    setText("");
  });
  return (
    <>
      <TextArea
        label={t.secretInput.block}
        json
        required={required}
        unfinished={text === "" ? undefined : t.secretInput.unfinished(t.secretInput.take)}
        value={text}
        onChange={setText}
      />
      <Button
        label={t.secretInput.take}
        size="small"
        disabled={block === undefined}
        onPress={() => {
          if (block !== undefined) onTake(block);
        }}
      />
    </>
  );
}
