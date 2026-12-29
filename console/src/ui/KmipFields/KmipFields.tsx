import { useState } from "react";

import { useNamed } from "#i18n";
import {
  isKmipTyped,
  type KmipField,
  type KmipForm,
  kmipForm,
  type KmipTables,
  type KmipValue,
  type KmipValues,
} from "#lib/kmip";
import { kmipObject, pemsOf } from "#lib/pem";

import { BlockList } from "../BlockList/BlockList";
import { BytesInput } from "../BytesInput/BytesInput";
import { CheckboxGroup } from "../CheckboxGroup/CheckboxGroup";
import { DateTimeInput } from "../DateTimeInput/DateTimeInput";
import { Disclosure } from "../Disclosure/Disclosure";
import { useDraft } from "../draft";
import type { FieldOptions } from "../Field/Field";
import { FieldGroup } from "../Field/FieldGroup";
import { ItemList } from "../ItemList/ItemList";
import { MaskInput } from "../MaskInput/MaskInput";
import { NumberInput } from "../NumberInput/NumberInput";
import { type Pem, PemInput } from "../PemInput/PemInput";
import { Select } from "../Select/Select";
import { Text } from "../Text/Text";
import { TextInput } from "../TextInput/TextInput";
import { useTexts } from "../texts";

/** What `describeKmip` gives, of which this draws. */
export interface KmipDescription extends KmipTables {
  objects: readonly { object_type: string; tag: string; structure: string }[];
  enumerations: Readonly<Record<string, readonly string[]>>;
  masks: Readonly<Record<string, readonly string[]>>;
}

export interface KmipFieldsProps {
  /** The description of KMIP of one version. With fewer `attributes`, only those are offered. */
  kmip: KmipDescription;
  /** Those of the request of an operation, or of a structure: `structures.RevocationReason`. */
  fields: readonly KmipField[];
  /** What they are of, by which their help is found: `Revoke.request`, `RevocationReason`. */
  of: string;
  /** What is written: it goes to `useAskKmip` as it is. An attribute that is `undefined` is there to be filled. */
  value: KmipValues;
  /** Takes what is right, and only that. A structure in which nothing is written is not there. */
  onChange: (value: KmipValues) => void;
}

/** The controls of some fields of KMIP, whatever they are, made from the description of the server. It goes in a Form. */
export function KmipFields(props: KmipFieldsProps) {
  return <Fields {...props} needed />;
}

interface FieldsProps extends KmipFieldsProps {
  /** The place of the structure that they are in: `RevocationReason`. There is none for those of the operation. */
  path?: string | undefined;
  /** What is required in them is. In a structure that may be left out it is once something is written there. */
  needed: boolean;
}

/** The place of a field, as the server writes it: `Attributes.CryptographicLength`. */
const placeOf = (path: string | undefined, tag: string) =>
  path === undefined ? tag : `${path}.${tag}`;

function Fields({ kmip, fields, of, value, onChange, needed, path }: FieldsProps) {
  const t = useTexts();
  const object = kmip.objects.find((it) => it.object_type === value.ObjectType);
  const ofObject = fields.some(({ tag }) => tag === null);

  function set(tag: string, given: KmipValue | undefined) {
    // What was written of an object is not of another.
    const gone = ofObject && tag === "ObjectType" ? kmip.objects.map((it) => it.tag) : [];
    onChange(
      Object.fromEntries(
        Object.entries({ ...value, [tag]: given }).filter(
          ([name, it]) => it !== undefined && !gone.includes(name),
        ),
      ),
    );
  }

  return fields.map((field) => {
    const { tag } = field;
    if (tag !== null)
      return (
        <Described
          key={tag}
          kmip={kmip}
          field={{ ...field, tag }}
          of={of}
          path={placeOf(path, tag)}
          needed={needed}
          value={value[tag]}
          onChange={(given) => {
            set(tag, given);
          }}
        />
      );
    if (object === undefined)
      return (
        <Text key="object" muted>
          {t.kmipFields.object(kmip.objects.map((it) => it.object_type))}
        </Text>
      );
    return (
      <AnObject
        key={object.tag}
        kmip={kmip}
        object={object}
        path={placeOf(path, object.tag)}
        value={value[object.tag]}
        onChange={(given) => {
          set(object.tag, given);
        }}
      />
    );
  });
}

/** What every control of a value takes. */
interface ValueProps extends Pick<FieldOptions, "label" | "labelHidden" | "hint" | "path"> {
  kmip: KmipDescription;
  required: boolean;
  /** `undefined` is that nothing is written, or that it is wrong. */
  value: KmipValue | undefined;
  onChange: (value: KmipValue | undefined) => void;
}

interface DescribedProps extends Pick<ValueProps, "kmip" | "value" | "onChange" | "path"> {
  field: KmipField & { tag: string };
  of: string;
  needed: boolean;
}

/** What a field is, in the language of the page. Nothing, if there is no more to say than its name. */
function useHint() {
  const named = useNamed();
  return (of: string, tag: string, summary: KmipField["summary"]) => {
    const help = summary ? named("kmip", `${of}.${tag}`, summary) : "";
    return help === "" ? undefined : help;
  };
}

/** A field of the description, which may be there once or several times. */
function Described({ field, of, needed, ...rest }: DescribedProps) {
  const hintOf = useHint();
  const { tag, values: forms, repeated, required = false, secret = false, summary } = field;
  const about = { label: tag, hint: hintOf(of, tag, summary) };
  if (repeated === true) return <Several {...rest} {...about} forms={forms} secret={secret} />;
  return <Value {...rest} {...about} forms={forms} secret={secret} required={needed && required} />;
}

const isList = (value: KmipValue | undefined): value is readonly KmipValue[] =>
  Array.isArray(value);

const listOf = (value: KmipValue | undefined): readonly KmipValue[] =>
  value === undefined ? [] : isList(value) ? value : [value];

/** The names that a value of an enumeration may have. `undefined` if the standard gives it none. */
const namesOf = (kmip: KmipDescription, { of }: KmipForm): readonly string[] | undefined =>
  of === "@attribute"
    ? kmip.attributes.flatMap(({ tag }) => tag ?? [])
    : of === null
      ? undefined
      : kmip.enumerations[of];

interface SomeProps extends ValueProps {
  forms: readonly KmipForm[];
  secret: boolean;
}

function Several({
  kmip,
  label,
  hint,
  path,
  forms,
  secret,
  value,
  onChange,
}: Omit<SomeProps, "required">) {
  const t = useTexts();
  // Those that were put and have nothing yet are here, and are not given.
  const [items, setItems] = useDraft(value, (it): readonly (KmipValue | undefined)[] => listOf(it));
  const change = (next: readonly (KmipValue | undefined)[]) => {
    const written = next.filter((it) => it !== undefined);
    const given = written.length === 0 ? undefined : written;
    setItems(next, given);
    onChange(given);
  };
  const addLabel = t.kmipFields.add(label);
  const list = { label, hint, path, value: items, onChange: change, addLabel };
  const [form, another] = forms;

  if (form !== undefined && another === undefined) {
    const names = form.type === "Enumeration" ? namesOf(kmip, form) : undefined;
    if (names !== undefined)
      return (
        <CheckboxGroup
          label={label}
          hint={hint}
          path={path}
          options={names.map((name) => ({ value: name, label: name }))}
          value={listOf(value).map(String)}
          onChange={change}
        />
      );
    if (form.type === "Structure")
      return (
        <BlockList
          {...list}
          blank={() => ({})}
          title={(block) => t.itemList.item(label, items.indexOf(block) + 1)}
          removeLabel={t.kmipFields.remove(label)}
          removed={t.kmipFields.removed}
        >
          {(block) => (
            <InStructure
              kmip={kmip}
              of={form.of}
              path={block.path}
              needed
              value={block.value}
              onChange={block.onChange}
            />
          )}
        </BlockList>
      );
  }
  return (
    <ItemList {...list} blank={() => undefined}>
      {(item) => (
        <Value
          kmip={kmip}
          forms={forms}
          secret={secret}
          required
          label={item.label}
          labelHidden={item.labelHidden}
          path={item.path}
          value={item.value}
          onChange={item.onChange}
        />
      )}
    </ItemList>
  );
}

/** One value. If it may be of several types, the type is chosen first. */
function Value({ forms, ...props }: SomeProps) {
  const [form, another] = forms;
  if (form === undefined) return null;
  return another === undefined ? (
    <OfForm {...props} form={form} />
  ) : (
    <OfForms {...props} forms={forms} />
  );
}

const nameOf = ({ type, of }: KmipForm) => (type === "Structure" ? (of ?? type) : type);

function OfForms({ forms, value, onChange, hint, labelHidden, ...props }: SomeProps) {
  const t = useTexts();
  const { kmip, label, required } = props;
  // The type that was chosen stays when what is written goes away.
  const [at, setAt] = useDraft(value, (it) => {
    const form = it === undefined ? undefined : kmipForm(kmip, forms, it);
    return form === undefined ? 0 : forms.indexOf(form);
  });
  const form = forms[at];
  const change = (next: number, given: KmipValue | undefined) => {
    setAt(next, given);
    if (given !== value) onChange(given);
  };
  return (
    <FieldGroup label={label} labelHidden={labelHidden} hint={hint} required={required}>
      <Select
        label={t.kmipFields.form}
        options={forms.map((it, index) => ({ value: String(index), label: nameOf(it) }))}
        value={String(at)}
        onChange={(chosen) => {
          change(Number(chosen), undefined);
        }}
      />
      {form !== undefined && (
        <OfForm
          key={at}
          {...props}
          // The group has the name too, and between it and what is written is its type.
          label={form.type === "Structure" ? nameOf(form) : label}
          form={form}
          value={value !== undefined && isKmipTyped(value) ? value.value : value}
          onChange={(plain) => {
            // It says its type only when it would be taken for one of another.
            const same = plain === undefined || kmipForm(kmip, forms, plain) === form;
            change(at, same ? plain : { type: form.type, value: plain });
          }}
        />
      )}
    </FieldGroup>
  );
}

interface FormProps extends Omit<SomeProps, "forms"> {
  form: KmipForm;
}

/** One value of one type: the table of the README. */
function OfForm({ kmip, form, secret, value, onChange, ...field }: FormProps) {
  const t = useTexts();
  const { type, of } = form;
  const text = typeof value === "string" ? value : "";
  const giveText = (written: string) => {
    onChange(written === "" ? undefined : written);
  };
  const nothing = {
    value: "",
    label: field.required ? t.kmipFields.choose : t.kmipFields.leftOut,
  };

  switch (type) {
    case "Structure":
      return <Structure kmip={kmip} of={of} value={value} onChange={onChange} {...field} />;
    case "Enumeration": {
      const names = namesOf(kmip, form);
      if (names === undefined)
        return (
          <TextInput
            {...field}
            hint={[field.hint, t.kmipFields.number].filter((it) => it !== undefined).join(" ")}
            code
            pattern="0x[0-9A-Fa-f]{8}"
            value={text}
            onChange={giveText}
          />
        );
      return (
        <Select
          {...field}
          options={[nothing, ...names.map((name) => ({ value: name, label: name }))]}
          value={text}
          onChange={giveText}
        />
      );
    }
    case "Boolean":
      return (
        <Select
          {...field}
          options={[
            nothing,
            { value: "true", label: t.kmipFields.yes },
            { value: "false", label: t.kmipFields.no },
          ]}
          value={typeof value === "boolean" ? String(value) : ""}
          onChange={(chosen) => {
            onChange(chosen === "" ? undefined : chosen === "true");
          }}
        />
      );
    case "Integer":
    case "LongInteger":
    case "Interval":
    case "DateTimeExtended": {
      if (of !== null)
        return (
          <MaskInput
            label={field.label}
            labelHidden={field.labelHidden}
            hint={field.hint}
            path={field.path}
            bits={kmip.masks[of] ?? []}
            value={listOf(value).map(String).join("|")}
            onChange={(bits) => {
              onChange(bits?.split("|"));
            }}
          />
        );
      return (
        <NumberInput
          {...field}
          kind={type === "Interval" ? "duration" : "integer"}
          // shortcut: one too large to be exact in JSON (2^52) is drawn empty, until a key has such a limit.
          value={typeof value === "number" ? value : undefined}
          onChange={onChange}
        />
      );
    }
    case "BigInteger":
      return <BigInteger {...field} secret={secret} value={value} onChange={onChange} />;
    case "ByteString":
      return (
        <BytesInput
          {...field}
          // Of the three it is the one in which what is written as another is seen to be wrong.
          form="hexadecimal"
          secret={secret}
          value={typeof value === "string" ? value : undefined}
          onChange={onChange}
        />
      );
    case "DateTime":
      return (
        <DateTimeInput
          {...field}
          value={value instanceof Date ? value.toISOString() : text === "" ? undefined : text}
          onChange={onChange}
        />
      );
    default:
      return (
        <TextInput
          {...field}
          {...(secret && { type: "password", autoComplete: "new-password" })}
          code={type !== "TextString"}
          value={text}
          onChange={giveText}
        />
      );
  }
}

/** The bytes of a number, as they are written. One that is read has `0x` before, if it is large. */
function bytesOf(value: KmipValue | undefined): string | undefined {
  if (typeof value === "string") return value.replace(/^0x/, "");
  if (typeof value !== "number" && typeof value !== "bigint") return undefined;
  const digits = value.toString(16);
  return digits.padStart(digits.length + (digits.length % 2), "0");
}

function BigInteger({ value, onChange, ...field }: Omit<ValueProps, "kmip"> & { secret: boolean }) {
  // The zeros before it are of who writes it, and not of the number.
  const [bytes, setBytes] = useDraft(value, bytesOf);
  return (
    <BytesInput
      {...field}
      form="hexadecimal"
      value={bytes}
      onChange={(written) => {
        const given = written === undefined ? undefined : BigInt(`0x${written}`);
        setBytes(written, given);
        onChange(given);
      }}
    />
  );
}

const isFields = (value: KmipValue | undefined): value is KmipValues =>
  typeof value === "object" && !isList(value) && !(value instanceof Date) && !isKmipTyped(value);

function Structure({
  kmip,
  of,
  label,
  labelHidden,
  hint,
  path,
  required,
  value,
  onChange,
}: ValueProps & Pick<KmipForm, "of">) {
  // After this it is of whoever writes: it does not close when what is inside is emptied.
  const [open] = useState(required || value !== undefined);
  const inside = isFields(value) ? value : undefined;
  const list = { kmip, label, labelHidden, hint, path, value: inside };
  if (of === "@attribute") return <AnAttribute {...list} required={required} onChange={onChange} />;
  const give = (next: KmipValues) => {
    onChange(required || Object.keys(next).length > 0 ? next : undefined);
  };
  if (of === "@attributes") return <Attributes {...list} onChange={give} />;
  return (
    <Disclosure title={label} description={hint} open={open} path={path}>
      <InStructure
        kmip={kmip}
        of={of}
        path={path}
        needed={required || value !== undefined}
        value={inside}
        onChange={give}
      />
    </Disclosure>
  );
}

interface InStructureProps extends Pick<FieldsProps, "kmip" | "needed" | "onChange" | "path"> {
  of: string | null;
  value: KmipValue | undefined;
}

const InStructure = ({ kmip, of, value, ...rest }: InStructureProps) => (
  <Fields
    {...rest}
    kmip={kmip}
    fields={kmip.structures[of ?? ""] ?? []}
    of={of ?? ""}
    value={isFields(value) ? value : {}}
  />
);

/** An attribute that was chosen. It may have nothing yet, and then it is not given. */
interface Chosen {
  tag: string;
  value: KmipValue | undefined;
}

const attributeOf = (kmip: KmipDescription, tag: string) =>
  kmip.attributes.find((it) => it.tag === tag);

type AttributesProps = Omit<ValueProps, "required" | "value" | "onChange"> & {
  value: KmipValues | undefined;
};

/** Any number of attributes, each chosen by its name. */
function Attributes({
  kmip,
  value,
  onChange,
  ...group
}: AttributesProps & { onChange: (value: KmipValues) => void }) {
  const t = useTexts();
  const isMany = (tag: string) => attributeOf(kmip, tag)?.many === true;
  const [chosen, setChosen] = useDraft(value, (it): readonly Chosen[] =>
    Object.entries(it ?? {}).flatMap(([tag, one]) =>
      isMany(tag) && isList(one) ? one.map((each) => ({ tag, value: each })) : { tag, value: one },
    ),
  );
  /** Its place is by its name, and by its number among those of that name. One with nothing yet is not sent. */
  const pathOf = (one: Chosen) => {
    const place = placeOf(group.path, one.tag);
    if (!isMany(one.tag)) return place;
    const sent = chosen.filter((it) => it.tag === one.tag && it.value !== undefined);
    return sent.includes(one) ? `${place}[${sent.indexOf(one)}]` : undefined;
  };
  return (
    <ItemList
      {...group}
      addLabel={t.kmipFields.addAttribute}
      choices={kmip.attributes.flatMap(({ tag }) =>
        tag === null || (!isMany(tag) && chosen.some((it) => it.tag === tag))
          ? []
          : { value: tag, label: tag },
      )}
      blank={(tag): Chosen => ({ tag, value: undefined })}
      title={({ tag }, at) => {
        const before = chosen.slice(0, at).filter((it) => it.tag === tag).length;
        return before === 0 ? tag : t.itemList.item(tag, before + 1);
      }}
      value={chosen}
      onChange={(next) => {
        const given: Record<string, KmipValue> = {};
        for (const { tag, value: one } of next)
          if (one !== undefined) given[tag] = isMany(tag) ? [...listOf(given[tag]), one] : one;
        setChosen(next, given);
        onChange(given);
      }}
    >
      {(item) => (
        <OfAttribute
          kmip={kmip}
          tag={item.value.tag}
          path={pathOf(item.value)}
          label={item.label}
          value={item.value.value}
          onChange={(one) => {
            item.onChange({ ...item.value, value: one });
          }}
        />
      )}
    </ItemList>
  );
}

/** One attribute, which is chosen. */
function AnAttribute({
  kmip,
  value,
  onChange,
  required,
  ...group
}: AttributesProps & Pick<ValueProps, "required" | "onChange">) {
  const t = useTexts();
  // With one alone there is nothing to choose.
  const [only, another] = kmip.attributes;
  const isAlone = required && another === undefined && only !== undefined;
  const [tag, setTag] = useDraft(
    value,
    (it) => Object.keys(it ?? {})[0] ?? (isAlone ? (only.tag ?? "") : ""),
  );
  const change = (chosen: string, one: KmipValue | undefined) => {
    const given = one === undefined ? undefined : { [chosen]: one };
    setTag(chosen, given);
    onChange(given);
  };
  return (
    <FieldGroup {...group} required={required} onlyHere>
      {!isAlone && (
        <Select
          label={t.kmipFields.attribute}
          required={required}
          options={[
            { value: "", label: required ? t.kmipFields.choose : t.kmipFields.leftOut },
            ...kmip.attributes.flatMap((it) =>
              it.tag === null ? [] : { value: it.tag, label: it.tag },
            ),
          ]}
          value={tag}
          onChange={(chosen) => {
            change(chosen, undefined);
          }}
        />
      )}
      {tag !== "" && (
        <OfAttribute
          key={tag}
          kmip={kmip}
          tag={tag}
          path={placeOf(group.path, tag)}
          label={tag}
          value={value?.[tag]}
          onChange={(one) => {
            change(tag, one);
          }}
        />
      )}
    </FieldGroup>
  );
}

function OfAttribute({
  tag,
  ...rest
}: Pick<ValueProps, "kmip" | "label" | "value" | "onChange" | "path"> & { tag: string }) {
  const hintOf = useHint();
  const { values = [], secret = false, summary } = attributeOf(rest.kmip, tag) ?? {};
  const hint = hintOf("@attributes", tag, summary);
  return <Value {...rest} hint={hint} forms={values} secret={secret} required />;
}

interface AnObjectProps extends Pick<ValueProps, "kmip" | "value" | "onChange" | "path"> {
  object: KmipDescription["objects"][number];
}

/** An object, field by field. A PEM has all of a certificate or of a key, and fills them. */
function AnObject({ kmip, object: { tag, structure }, path, value, onChange }: AnObjectProps) {
  const t = useTexts();
  // It goes with what it filled: when the form is emptied, or something of it is changed by hand.
  const [pem, setPem] = useDraft(value, (): Pem | undefined => undefined);
  const accept = pemsOf(tag);
  return (
    <Disclosure title={tag} open path={path}>
      {accept.length > 0 && (
        <PemInput
          label={t.kmipFields.pem}
          hint={t.kmipFields.pemFills}
          accept={accept}
          value={pem}
          onChange={(read) => {
            const given = read && kmipObject(read)?.object;
            setPem(read, given);
            onChange(given);
          }}
        />
      )}
      <InStructure
        kmip={kmip}
        of={structure}
        path={path}
        needed
        value={value}
        onChange={onChange}
      />
    </Disclosure>
  );
}
