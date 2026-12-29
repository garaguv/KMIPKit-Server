import type { ReactNode } from "react";

import { usePlugin } from "#api";
import {
  Checkbox,
  DataView,
  DateTimeInput,
  MaskInput,
  NumberInput,
  RadioGroup,
  Select,
  TextInput,
} from "#ui";

import { type Description, type Kmip, Tag } from "./KmipPage";
import { type Algorithm, algorithmsFor, type When } from "./newObject";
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
}

export function LengthInput({ lengths = [], value, onChange }: LengthInputProps) {
  const t = useTexts();
  const about = {
    label: t.length.label,
    required: true,
    actions: <Tag name="CryptographicLength" />,
  };
  if (lengths.length === 0)
    return (
      <NumberInput {...about} unit={t.length.unit} minimum={1} value={value} onChange={onChange} />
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
}: UsesInputProps) {
  const t = useTexts();
  const bits = description.masks.CryptographicUsageMask ?? [];
  return (
    <MaskInput
      label={t.uses.label}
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

export function GcmCheckbox({ value, onChange }: ControlProps<boolean>) {
  const t = useTexts();
  return (
    <Checkbox
      label={t.gcm.label}
      hint={t.gcm.hint}
      actions={<Tag name="CryptographicParameters" />}
      checked={value}
      onChange={onChange}
    />
  );
}

export function WhenInput({ value, onChange }: ControlProps<When>) {
  const t = useTexts();
  return (
    <RadioGroup
      label={t.when.label}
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
