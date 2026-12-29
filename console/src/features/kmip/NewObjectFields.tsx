import { type ReactNode, useState } from "react";

import { usePlugin } from "#api";
import {
  Checkbox,
  DataView,
  DateTimeInput,
  MaskInput,
  NumberInput,
  RadioGroup,
  Select,
  Stack,
  TextInput,
} from "#ui";

import { type Description, type Kmip, Tag } from "./KmipPage";
import { type Algorithm, algorithmsFor, type Mode, type When } from "./newObject";
import { useTexts } from "./texts";

interface AlgorithmsProps {
  kmip: Kmip;
  description: Description;
  call: Parameters<typeof algorithmsFor>[1];
  keyClass: Parameters<typeof algorithmsFor>[2];
  children: (algorithms: Algorithm[]) => ReactNode;
}

/** Asks the backend with which algorithms and lengths it does something. */
export function Algorithms({ kmip, description, call, keyClass, children }: AlgorithmsProps) {
  const t = useTexts();
  const plugin = usePlugin();
  const names = description.enumerations.CryptographicAlgorithm ?? [];
  const of = ({ capabilities }: NonNullable<typeof plugin.data>) =>
    algorithmsFor(capabilities.supports, call, keyClass, names, kmip.limits.rsa_bits);
  return (
    <DataView
      answer={plugin}
      what={t.what.algorithms}
      empty={{ when: (it) => of(it).length === 0, ...t.noAlgorithm }}
    >
      {(it) => children(of(it))}
    </DataView>
  );
}

interface ControlProps<Value> {
  value: Value;
  onChange: (value: Value) => void;
  /** Its place in what is sent, for what the server says of it: `Attributes.Name`. */
  path?: string | undefined;
}

interface NameInputProps extends ControlProps<string> {
  /** If there is more than one in the form. */
  label?: string | undefined;
}

export function NameInput({ label, ...control }: NameInputProps) {
  const t = useTexts();
  return (
    <TextInput
      label={label ?? t.name.label}
      hint={t.name.hint}
      actions={<Tag name="Name" />}
      {...control}
    />
  );
}

interface AlgorithmSelectProps extends ControlProps<string> {
  names: readonly string[];
  /** The server gives one if it is not said. */
  optional?: boolean | undefined;
}

export function AlgorithmSelect({ names, optional = false, ...control }: AlgorithmSelectProps) {
  const t = useTexts();
  return (
    <Select
      label={t.algorithm.label}
      hint={optional ? t.algorithm.optional : undefined}
      actions={<Tag name="CryptographicAlgorithm" />}
      required={!optional}
      options={[
        ...(optional ? [{ value: "", label: t.algorithm.ofTheServer }] : []),
        ...(!optional && control.value === "" ? [{ value: "", label: t.algorithm.choose }] : []),
        ...names.map((name) => ({ value: name, label: name })),
      ]}
      {...control}
    />
  );
}

interface LengthInputProps extends ControlProps<number | undefined> {
  /** Those there are. With none, it may be any. */
  lengths?: readonly number[] | undefined;
  /** Those that are offered first, where it may be any. */
  usual?: readonly number[] | undefined;
  /** The server refused this one. */
  refused?: boolean | undefined;
}

export function LengthInput({
  lengths = [],
  usual = [],
  refused = false,
  value,
  onChange,
  path,
}: LengthInputProps) {
  const t = useTexts();
  const [isOther, setIsOther] = useState(value !== undefined && !usual.includes(value));
  const about = {
    error: refused ? t.length.refused : undefined,
    label: t.length.label,
    required: true,
    actions: <Tag name="CryptographicLength" />,
    path,
  };
  const other = (
    <NumberInput
      {...about}
      // Only an HMAC has usual lengths, and any other. Its limits are of the backend, which does not say them.
      {...(usual.length > 0 ? { hint: t.length.ofBytes } : { minimum: 1 })}
      unit={t.length.unit}
      value={value}
      onChange={onChange}
    />
  );
  if (lengths.length === 0 && usual.length === 0) return other;
  if (lengths.length === 0)
    return (
      <Stack gap="small">
        <Select
          {...about}
          {...(isOther && { error: undefined, path: undefined })}
          label={isOther ? t.length.which : about.label}
          options={[
            ...usual.map((it) => ({ value: String(it), label: t.length.bits(it) })),
            { value: "other", label: t.length.other },
          ]}
          value={isOther ? "other" : String(value)}
          onChange={(chosen) => {
            setIsOther(chosen === "other");
            onChange(chosen === "other" ? undefined : Number(chosen));
          }}
        />
        {isOther && other}
      </Stack>
    );
  return (
    <Select
      {...about}
      options={lengths.map((it) => ({ value: String(it), label: t.length.bits(it) }))}
      value={String(value)}
      onChange={(chosen) => {
        onChange(Number(chosen));
      }}
    />
  );
}

interface UsesInputProps extends ControlProps<readonly string[]> {
  description: Description;
  /** Those that make sense, of all there are. */
  among: readonly string[];
  /** It may be left without any. */
  optional?: boolean | undefined;
}

export function UsesInput({
  description,
  among,
  optional = false,
  value,
  onChange,
  path,
}: UsesInputProps) {
  const t = useTexts();
  const bits = description.masks.CryptographicUsageMask ?? [];
  return (
    <MaskInput
      label={t.uses.label}
      path={path}
      hint={optional ? t.uses.optional : t.uses.hint}
      error={value.length === 0 && !optional ? t.uses.none : undefined}
      unfinished={value.length === 0 && !optional ? t.uses.none : undefined}
      actions={<Tag name="CryptographicUsageMask" />}
      bits={bits.filter((it) => among.includes(it))}
      value={value.join("|")}
      onChange={(joined) => {
        onChange(joined?.split("|") ?? []);
      }}
    />
  );
}

interface LeavesCheckboxProps extends ControlProps<boolean> {
  /** What may leave. Of a pair, its private key. */
  of: keyof ReturnType<typeof useTexts>["leaves"];
}

export function LeavesCheckbox({ of, value, onChange }: LeavesCheckboxProps) {
  const t = useTexts();
  return (
    <Checkbox
      label={t.leaves[of].label}
      hint={t.leaves[of].hint}
      actions={<Tag name="Extractable" />}
      checked={value}
      onChange={onChange}
    />
  );
}

interface ModeInputProps extends ControlProps<Mode> {
  /** Those of the algorithm: `modesFor`. */
  modes: readonly Mode[];
}

/** How the key encrypts, which is written on it. GCM is a yes or no; without it there is another to choose. */
export function ModeInput({ modes, value, onChange }: ModeInputProps) {
  const t = useTexts();
  const others = modes.filter((it): it is Exclude<Mode, "GCM"> => it !== "GCM");
  if (others.length === 0) return null;
  const tag = <Tag name="CryptographicParameters" />;
  return (
    <>
      {modes.includes("GCM") && (
        <Checkbox
          label={t.gcm.label}
          hint={t.gcm.hint}
          actions={tag}
          checked={value === "GCM"}
          onChange={(gcm) => {
            onChange(gcm ? "GCM" : (others[0] ?? "none"));
          }}
        />
      )}
      {value !== "GCM" && (
        <Select
          label={t.mode.label}
          hint={value === "none" ? t.mode.noneHint : t.mode.hint}
          actions={modes.includes("GCM") ? undefined : tag}
          options={others.map((it) => ({
            value: it,
            label: t.mode.of[it],
          }))}
          value={value}
          onChange={onChange}
        />
      )}
    </>
  );
}

export function WhenInput({ value, onChange, path }: ControlProps<When>) {
  const t = useTexts();
  return (
    <RadioGroup
      label={t.when.label}
      path={path}
      actions={<Tag name="ActivationDate" />}
      options={[
        { value: "later", ...t.when.later },
        { value: "now", ...t.when.now },
        {
          value: "date",
          ...t.when.date,
          children: (
            <DateTimeInput
              label={t.when.which}
              required
              value={value.date}
              onChange={(date) => {
                onChange({ kind: "date", date });
              }}
            />
          ),
        },
      ]}
      value={value.kind}
      onChange={(kind) => {
        onChange({ kind });
      }}
    />
  );
}
