import { useState } from "react";

import {
  type FilterField,
  type FilterOp,
  isTooLong,
  type ListFilter,
  longestValue,
  mostValues,
} from "#lib/filters";

import { Button } from "../Button/Button";
import { CheckboxGroup } from "../CheckboxGroup/CheckboxGroup";
import { DateTimeInput } from "../DateTimeInput/DateTimeInput";
import { Dialog } from "../Dialog/Dialog";
import { Form } from "../Form/Form";
import { NumberInput } from "../NumberInput/NumberInput";
import { Select } from "../Select/Select";
import { TextArea } from "../TextArea/TextArea";
import { TextInput } from "../TextInput/TextInput";
import { useTexts } from "../texts";
import type { PinnedFilter } from "./FilterBar";

interface FilterEditorProps {
  fields: readonly FilterField[];
  /** The one that is changed. Without it, it is a new one. */
  value: PinnedFilter | undefined;
  onChange: (filter: PinnedFilter) => void;
  onClose: () => void;
}

/** An operator, and whether it is asked for with several values: "is one of". */
type Way = FilterOp | "is_one_of" | "is_none_of";
const several: Partial<Record<Way, FilterOp>> = { is_one_of: "is", is_none_of: "is_not" };

const waysOf = ({ ops, kind, choices = [] }: FilterField): Way[] =>
  ops.flatMap((op): Way[] => {
    const hasMany = kind !== "choice" || choices.length > 2;
    if (op === "is") return hasMany ? ["is", "is_one_of"] : ["is"];
    if (op === "is_not") return hasMany ? ["is_not", "is_none_of"] : ["is_not"];
    return [op];
  });

const wayOf = ({ op, values }: ListFilter): Way =>
  values.length < 2 ? op : op === "is" ? "is_one_of" : op === "is_not" ? "is_none_of" : op;

/** A filter by its parts: what is looked at, how it is compared, and with what. */
export function FilterEditor({ fields, value, onChange, onClose }: FilterEditorProps) {
  const t = useTexts();
  const [first] = fields;
  const [name, setName] = useState(value?.field ?? first?.field ?? "");
  const field = fields.find((it) => it.field === name) ?? first;
  const ways = field === undefined ? [] : waysOf(field);
  const [chosen, setChosen] = useState<Way>(value === undefined ? "is" : wayOf(value));
  const way = ways.includes(chosen) ? chosen : (ways[0] ?? "is");
  const [values, setValues] = useState<readonly string[]>(value?.values ?? []);
  if (field === undefined) return null;
  const { kind, choices = [] } = field;
  const isMany = way in several;
  const isBare = way === "exists" || way === "does_not_exist";
  const [only = ""] = values;
  const set = (text: string) => {
    setValues(text === "" ? [] : [text]);
  };
  const label = isMany ? t.filterBar.values : t.filterBar.value;
  const missing = values.length === 0 ? t.filterBar.missing : undefined;
  const lines = kind === "number" ? /^\d{1,9}$/ : /^.*$/u;
  const isWrong =
    values.length > mostValues || values.some((it) => isTooLong(it) || (isMany && !lines.test(it)));

  const control = isBare ? null : kind === "choice" && isMany ? (
    <CheckboxGroup
      label={label}
      options={choices.map((it) => ({ value: it.value, label: it.label }))}
      value={values}
      unfinished={missing}
      onChange={setValues}
    />
  ) : kind === "choice" ? (
    <Select
      label={label}
      required
      options={[{ value: "", label: t.filterBar.choose }, ...choices]}
      value={only}
      onChange={set}
    />
  ) : isMany ? (
    <TextArea
      label={label}
      hint={t.filterBar.oneInEach}
      lines={4}
      required
      error={isWrong ? t.filterBar.cannotBe(mostValues, longestValue) : undefined}
      value={values.join("\n")}
      onChange={(text) => {
        setValues(text === "" ? [] : text.split("\n"));
      }}
    />
  ) : kind === "number" ? (
    <NumberInput
      label={label}
      required
      minimum={0}
      value={/^\d+$/.test(only) ? Number(only) : undefined}
      onChange={(number) => {
        set(number === undefined ? "" : String(number));
      }}
    />
  ) : kind === "date" ? (
    <DateTimeInput
      label={label}
      required
      value={only === "" ? undefined : only}
      onChange={(at) => {
        set(at ?? "");
      }}
    />
  ) : (
    <TextInput
      label={label}
      required
      known={choices.length === 0 ? undefined : choices}
      error={isWrong ? t.filterBar.cannotBe(mostValues, longestValue) : undefined}
      value={only}
      onChange={set}
    />
  );

  return (
    <Dialog open onClose={onClose} title={value === undefined ? t.filterBar.add : t.filterBar.edit}>
      <Form
        submitLabel={t.filterBar.apply}
        actions={<Button label={t.confirmDialog.cancel} onPress={onClose} />}
        onSubmit={() => {
          const given = isMany
            ? [...new Set(values.map((it) => it.trim()).filter((it) => it !== ""))]
            : values.slice(0, 1);
          onChange({
            field: name,
            op: several[way] ?? (way as FilterOp),
            values: isBare ? [] : given,
            ...(value?.off === true && { off: true }),
          });
        }}
      >
        <Select
          label={t.filterBar.field}
          options={fields.map((it) => ({ value: it.field, label: it.label }))}
          value={name}
          onChange={(next) => {
            setName(next);
            setValues([]);
          }}
        />
        <Select
          label={t.filterBar.way}
          options={ways.map((it) => ({ value: it, label: t.filterBar.ways[it] }))}
          value={way}
          onChange={(next) => {
            setChosen(next);
            if (!(next in several)) setValues(values.slice(0, 1));
          }}
        />
        {control}
      </Form>
    </Dialog>
  );
}
