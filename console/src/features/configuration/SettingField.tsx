import { type ReactNode, useState } from "react";

import {
  BlockList,
  Button,
  Checkbox,
  CheckboxGroup,
  Disclosure,
  FingerprintInput,
  type FreeBlock,
  Inline,
  ItemList,
  NumberInput,
  RadioGroup,
  Secret,
  SecretInput,
  type SecretValue,
  Select,
  Stack,
  Switch,
  Text,
  TextInput,
} from "#ui";

import { useAround, useBlockName, useSay } from "./around";
import { About, Facts } from "./Facts";
import { defaultOf, isCalledBy, type Known, keyedOf, type Setting, settledOf } from "./settings";
import { Unwritten } from "./SettingShown";
import { useTexts } from "./texts";
import { type Block, isBlock, isSecret, join, type Value } from "./tree";

interface FieldProps {
  setting: Setting;
  /** The path of the block that it is in. */
  from: string;
  /** What it is worth or, if it is not written itself, as a `one_of`, the block that it is in. */
  value: Value | undefined;
  onChange: (value: Value | undefined) => void;
  /** The page that explains what it is inside of. */
  page?: string | undefined;
  /** What is around it has its name, or its place, already. */
  named?: boolean;
  placed?: boolean;
}

/** A setting to be changed: the control of its kind, and what there is to know of it. */
export function SettingField({
  setting: described,
  from,
  value,
  onChange,
  page,
  named = false,
  placed = false,
}: FieldProps) {
  const t = useTexts();
  const say = useSay();
  const { whole } = useAround();
  const setting = settledOf(described, whole, from);
  const path = setting.key === null ? from : join(from, setting.key);
  const key = say.key(setting);
  const { name, rest } = say.words(setting);
  const facts = <Facts setting={setting} path={path} value={value} page={page} />;
  const place = placed ? undefined : path;

  // What the server gives as a secret where another thing goes: the settings of a plugin that is not that one any more.
  if (isSecret(value) && setting.kind !== "secret" && setting.kind !== "free")
    return (
      <Stack gap="small">
        <Stray name={key} value={value} why={t.ofAnother} onRemove={onChange} />
        {facts}
      </Stack>
    );

  if (setting.kind === "block") {
    const inside = (
      <>
        {facts}
        <BlockFields
          settings={setting.settings}
          from={path}
          value={isBlock(value) ? value : {}}
          onChange={onChange}
          page={setting.page}
        />
      </>
    );
    if (setting.turns_on)
      return (
        <TurnedOn
          label={name}
          hint={placed ? undefined : rest}
          path={place}
          value={isBlock(value) ? value : undefined}
          onChange={onChange}
          whenOff={
            <>
              {facts}
              <Unwritten setting={setting} path={path} />
            </>
          }
        >
          {inside}
        </TurnedOn>
      );
    if (placed) return inside;
    return (
      <Disclosure title={name} description={rest} open path={path}>
        {inside}
      </Disclosure>
    );
  }

  if (setting.kind === "one_of")
    return (
      <Stack gap="small">
        <OneOf setting={setting} from={from} value={value} onChange={onChange} />
        {facts}
      </Stack>
    );

  return (
    <Stack gap="small">
      <Control
        setting={setting}
        label={name}
        labelHidden={named || placed}
        hint={named || placed ? undefined : rest}
        required={setting.required}
        path={place}
        at={path}
        value={value}
        onChange={onChange}
        actions={
          value !== undefined && !setting.required && !leavesItself(setting) ? (
            <Button
              size="small"
              tone="quiet"
              label={t.leaveOut(key)}
              onPress={() => {
                onChange(undefined);
              }}
            />
          ) : undefined
        }
      />
      {facts}
    </Stack>
  );
}

/** Whether its control leaves it out by itself, when nothing is left in it. */
function leavesItself(setting: Known): boolean {
  if (setting.kind === "boolean" || setting.kind === "secret" || setting.kind === "free")
    return false;
  if (setting.kind === "choice") return !isExplained(setting);
  return setting.kind !== "list" || setting.default === undefined;
}

const isExplained = ({ choices }: Extract<Setting, { kind: "choice" }>) =>
  choices.some(({ summary }) => summary !== undefined);

/** The settings of a block, in their order, and what is written in it that nobody describes. */
export function BlockFields({
  settings,
  from,
  value,
  onChange,
  page,
}: {
  settings: readonly Setting[];
  from: string;
  value: Block;
  onChange: (value: Block) => void;
  page: string;
}) {
  const t = useTexts();
  const { whole } = useAround();
  const known = keyedOf(settings, whole, from);
  return (
    <Stack gap="huge" divided>
      {settings.map((setting) => {
        const { id, key } = setting;
        return (
          // It may have a box of its own, and the line between two is not of that box.
          <Stack key={id}>
            <SettingField
              setting={setting}
              from={from}
              value={key === null ? value : value[key]}
              onChange={(next) => {
                if (key !== null) onChange({ ...value, [key]: next });
                else if (isBlock(next)) onChange(next);
              }}
              page={page}
            />
          </Stack>
        );
      })}
      {Object.entries(value).map(([key, it]) =>
        it === undefined || known.has(key) ? null : (
          <Stray
            key={key}
            name={key}
            value={it}
            why={t.stray}
            onRemove={() => {
              onChange({ ...value, [key]: undefined });
            }}
          />
        ),
      )}
    </Stack>
  );
}

/** Something that is in the file and has no control there. It is seen, and it can be taken out. */
function Stray({
  name,
  value,
  why,
  onRemove,
}: {
  name: string;
  value: Value;
  why: string;
  onRemove: (value: undefined) => void;
}) {
  const t = useTexts();
  return (
    <Stack gap="tiny">
      <Inline>
        <Text strong inline>
          {name}
        </Text>
        <Button
          size="small"
          label={t.leaveOut(name)}
          onPress={() => {
            onRemove(undefined);
          }}
        />
      </Inline>
      <StrayValue value={value} why={why} />
    </Stack>
  );
}

/** That it is there, and why there is no more of it: what nobody describes may be a secret, though it does not say so. */
export function StrayValue({ value, why }: { value: Value; why: string }) {
  const t = useTexts();
  return (
    <Stack gap="tiny">
      {isSecret(value) ? <Secret set from={value.from} /> : <Text>{t.values.written}</Text>}
      <Text size="small" muted>
        {why}
      </Text>
    </Stack>
  );
}

/**
 * What was written in something that is put away, to have it if it comes back. Not from one reading of the file to
 * another: its secrets are of the first.
 */
function useKept<Kept>() {
  const { version } = useAround();
  const [kept, setKept] = useState<{ version: string; value: Kept }>();
  return [
    kept?.version === version ? kept.value : undefined,
    (value: Kept) => {
      setKept({ version, value });
    },
  ] as const;
}

/** A block that turns something on by being there, though it is empty. */
function TurnedOn({
  value,
  onChange,
  whenOff,
  children,
  ...control
}: {
  label: string;
  hint: string | undefined;
  path: string | undefined;
  value: Block | undefined;
  onChange: (value: Block | undefined) => void;
  whenOff: ReactNode;
  children: ReactNode;
}) {
  const [before, keep] = useKept<Block>();
  return (
    <Stack gap="small">
      <Switch
        {...control}
        checked={value !== undefined}
        onChange={(on) => {
          if (value !== undefined) keep(value);
          onChange(on ? (before ?? {}) : undefined);
        }}
      >
        {children}
      </Switch>
      {value === undefined && whenOff}
    </Stack>
  );
}

/** One of several settings of the block it is in. Choosing one takes the others out. */
function OneOf({
  setting,
  from,
  value,
  onChange,
}: Pick<FieldProps, "from" | "value" | "onChange"> & {
  setting: Extract<Setting, { kind: "one_of" }>;
}) {
  const t = useTexts();
  const say = useSay();
  const [before, keep] = useKept<Block>();
  const block = isBlock(value) ? value : {};
  const keys = setting.options.map(({ key }) => key ?? "");
  // One that has nothing written yet is there too, unless another has something.
  const chosen =
    keys.find((key) => block[key] !== undefined) ?? keys.find((key) => Object.hasOwn(block, key));

  function choose(key: string | undefined) {
    const own = Object.fromEntries(keys.map((it) => [it, block[it]]));
    const others = Object.fromEntries(Object.entries(block).filter(([it]) => !keys.includes(it)));
    keep({ ...before, ...(chosen !== undefined && { [chosen]: own[chosen] }) });
    if (key === undefined) {
      onChange(others);
      return;
    }
    const option = setting.options.find((it) => it.key === key);
    // To choose a block is to write it.
    const blank = option?.kind === "block" ? {} : undefined;
    onChange({ ...others, [key]: before?.[key] ?? blank });
  }

  return (
    <RadioGroup
      label={say.words(setting).name}
      hint={say.words(setting).rest}
      required={setting.required}
      // A block has no control of its own: this one is what the server finds wrong in it, and where one goes to it.
      path={
        setting.options.find(({ key }) => key === chosen)?.kind === "block"
          ? join(from, chosen ?? "")
          : undefined
      }
      value={chosen}
      onChange={choose}
      actions={
        chosen !== undefined && !setting.required ? (
          <Button
            size="small"
            tone="quiet"
            label={t.leaveOut(chosen)}
            onPress={() => {
              choose(undefined);
            }}
          />
        ) : undefined
      }
      options={setting.options.map((option) => {
        const key = option.key ?? "";
        const inside = {
          from,
          value: block[key],
          onChange: (next: Value | undefined) => {
            onChange({ ...block, [key]: next });
          },
        };
        const { name, rest } = say.words(option);
        return {
          value: key,
          label: name,
          hint: [key, rest].filter(Boolean).join(" · "),
          children:
            option.kind === "block" ? (
              <>
                <Facts
                  setting={option}
                  path={join(from, key)}
                  value={block[key]}
                  page={setting.page}
                />
                <BlockFields
                  settings={option.settings}
                  from={join(from, key)}
                  value={isBlock(inside.value) ? inside.value : {}}
                  onChange={inside.onChange}
                  page={option.page}
                />
              </>
            ) : (
              // The one that is chosen has to have something.
              <SettingField
                {...inside}
                setting={{ ...option, required: true }}
                page={setting.page}
                named
              />
            ),
        };
      })}
    />
  );
}

interface ControlProps {
  setting: Exclude<Known, { kind: "block" | "one_of" }>;
  label: string;
  labelHidden?: boolean;
  hint?: string | undefined;
  required?: boolean;
  /** For what the server says of it. There is none if what is around has it. */
  path: string | undefined;
  /** Where it is, for the blocks that it has. */
  at: string;
  value: Value | undefined;
  onChange: (value: Value | undefined) => void;
  actions?: ReactNode;
}

/** The control of each kind, as the table of README.md says. */
function Control({ setting, at, value, onChange, ...field }: ControlProps) {
  const t = useTexts();
  const say = useSay();
  // To be required is, for the browser, to be marked; and a list says it by its `minimum_items`.
  const optional = { ...field, required: undefined };
  const text = typeof value === "string" ? value : "";
  // A setting that nobody wrote is not in the file.
  const write = (next: string) => {
    onChange(next === "" ? undefined : next);
  };
  const known = (all: { value: string; summary?: string }[] | undefined) =>
    all?.map((it) => ({ value: it.value, label: say.meaning(setting, it) }));

  switch (setting.kind) {
    case "boolean":
      return (
        <Checkbox {...optional} checked={(value ?? setting.default) === true} onChange={onChange} />
      );
    case "integer":
    case "duration":
    case "size":
      return (
        <NumberInput
          {...field}
          kind={setting.kind}
          minimum={setting.minimum}
          maximum={setting.maximum}
          otherwise={setting.default}
          unit={setting.unit}
          plain={isCalledBy(setting)}
          value={typeof value === "number" ? value : undefined}
          onChange={onChange}
        />
      );
    case "text":
      return (
        <TextInput
          {...field}
          pattern={setting.pattern}
          maxBytes={setting.max_bytes}
          known={known(setting.known)}
          value={text}
          onChange={write}
        />
      );
    case "address":
      return (
        <TextInput
          {...field}
          kind={setting.names ? "address" : "ip-address"}
          value={text}
          onChange={write}
        />
      );
    case "file":
      return (
        <TextInput
          {...field}
          code
          // What is not a path is not held to begin at the root.
          kind={
            setting.whole_path && !setting.known?.some((it) => it.value === text)
              ? "whole-path"
              : undefined
          }
          known={known(setting.known)}
          value={text}
          onChange={write}
        />
      );
    case "fingerprint":
      return <FingerprintInput {...field} value={text} onChange={write} />;
    case "secret":
      return (
        <SecretInput
          {...field}
          format={setting.format}
          value={isSecret(value) || typeof value === "string" ? value : undefined}
          onChange={(next: SecretValue | string) => {
            onChange(next as Value);
          }}
        />
      );
    case "free":
      return (
        <SecretInput
          {...field}
          format="free"
          value={isSecret(value) || isBlock(value) ? value : undefined}
          onChange={(next: SecretValue | FreeBlock) => {
            onChange(next as Value);
          }}
        />
      );
    case "choice": {
      const unknown = text !== "" && !setting.choices.some((it) => it.value === text);
      const choices = unknown ? [...setting.choices, { value: text }] : setting.choices;
      if (isExplained(setting))
        return (
          <RadioGroup
            {...field}
            options={choices.map((it) => ({
              value: it.value,
              label: it.value,
              hint: say.meaning(setting, it),
            }))}
            value={text === "" ? setting.default : text}
            onChange={write}
          />
        );
      return (
        <Select
          {...field}
          options={[
            {
              value: "",
              label:
                setting.default === undefined
                  ? t.values.unwritten
                  : t.default.holds(setting.default),
            },
            ...choices.map((it) => ({ value: it.value, label: it.value })),
          ]}
          value={text}
          onChange={write}
        />
      );
    }
    case "list":
      return (
        <List
          {...optional}
          setting={setting}
          at={at}
          value={(Array.isArray(value) ? value : defaultOf(setting)) as (Value | undefined)[]}
          onChange={(next) => {
            onChange(next.length === 0 && setting.default === undefined ? undefined : next);
          }}
        />
      );
    default:
      return <Unknown label={field.label} hint={field.hint} />;
  }
}

/** A kind that the server has and the page does not: what it is, and nothing to change it. */
function Unknown({ label, hint }: { label: string; hint: string | undefined }) {
  const t = useTexts();
  return (
    <Stack gap="tiny">
      <Text strong>{label}</Text>
      {hint !== undefined && <Text>{hint}</Text>}
      <Text muted>{t.unknownKind}</Text>
    </Stack>
  );
}

function List({
  setting,
  at,
  value,
  onChange,
  ...field
}: Omit<ControlProps, "setting" | "value" | "onChange" | "required"> & {
  setting: Extract<Setting, { kind: "list" }>;
  value: (Value | undefined)[];
  onChange: (value: (Value | undefined)[]) => void;
}) {
  const t = useTexts();
  const say = useSay();
  const blockName = useBlockName();
  const { items } = setting;
  const key = say.key(setting);
  const addLabel = t.list.add(key);

  if (items.kind === "block")
    return (
      <BlockList
        {...field}
        path={at}
        value={value.map((it) => (isBlock(it) ? it : {}))}
        onChange={onChange}
        title={(block) => blockName(setting, block)}
        // What is written in it, which says what it has.
        description={(block) =>
          Object.keys(block)
            .filter((key) => block[key] !== undefined && key !== setting.named_by)
            .join(", ")
        }
        addLabel={addLabel}
        blank={(): Block => ({})}
        removeLabel={t.list.remove(key)}
        removed={t.list.removed}
      >
        {(block) => (
          <>
            <About setting={items} />
            <BlockFields
              settings={items.settings}
              from={block.path ?? at}
              value={block.value}
              onChange={block.onChange}
              page={setting.page}
            />
          </>
        )}
      </BlockList>
    );

  if (items.kind === "choice") {
    const chosen = value.filter((it) => typeof it === "string");
    const options = items.choices.map((it) => ({
      value: it.value,
      label: it.value,
      hint: say.meaning(items, it),
    }));
    if (items.names_of_kmip !== undefined)
      return <CheckboxGroup {...field} options={options} value={chosen} onChange={onChange} />;
    const left = options
      .filter((it) => !chosen.includes(it.value))
      .map(({ value: own, hint }) => ({
        value: own,
        label: hint === undefined ? own : `${own}: ${hint}`,
      }));
    return (
      <ItemList
        {...field}
        ordered
        addLabel={addLabel}
        choices={left}
        blank={(choice) => choice}
        value={chosen}
        onChange={onChange}
      >
        {(item) => (
          <Select {...item} options={[{ value: item.value, label: item.value }, ...left]} />
        )}
      </ItemList>
    );
  }

  // The contract has no list of lists, and a `one_of` is of a block.
  if (items.kind === "one_of" || items.kind === "cases" || items.kind === "list")
    return <Unknown label={field.label} hint={field.hint} />;
  return (
    <ItemList
      {...field}
      addLabel={addLabel}
      blank={() => (items.kind === "boolean" ? items.default : undefined)}
      value={value}
      onChange={onChange}
    >
      {(item) => <Control {...item} setting={items} at={item.path ?? at} required />}
    </ItemList>
  );
}
