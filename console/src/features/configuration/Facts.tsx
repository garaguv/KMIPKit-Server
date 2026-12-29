import { Alert, Code, Inline, Prose, Stack, StatusBadge, Text } from "#ui";

import { useAround, useSay } from "./around";
import { beside, defaultOf, everySetting, isAsItComes, type Setting } from "./settings";
import { useTexts } from "./texts";
import { isIn, same, type Value, valueAt } from "./tree";

export interface FactsProps {
  setting: Setting;
  /** Where it is in this file. */
  path: string;
  value: Value | undefined;
  /** The page of what it is inside of: that of the setting is said when it is another. */
  page?: string | undefined;
}

/**
 * What there is to know of a setting besides its value: the rest of what it does, what can go wrong, what it needs,
 * where it is, its default, its limits and when a change of it takes effect.
 */
export function Facts({ setting, path, value, page }: FactsProps) {
  const t = useTexts();
  const say = useSay();
  const { whole, file, running, editable } = useAround();
  const lacking = (setting.needs ?? [])
    .map((it) => beside(it, path))
    .filter((it) => valueAt(whole.tree, it) === undefined);
  // The places of a list move when something is put or taken out: what is there now may be another.
  const alone = !path.includes("[") && setting.kind !== "block" && setting.kind !== "one_of";
  // What is the same in a whole group is said once, at its head, and in each only what is not.
  const group = whole.settings.find(({ key }) => key !== null && isIn(path, key));
  const isGroup = group?.key === path;
  const hasMarks =
    editable && isGroup && everySetting([group]).some((it) => it !== group && it.required);
  const [inFile, now] = [valueAt(file, path), valueAt(running, path)];
  return (
    <Stack gap="small">
      <Texts setting={setting} />
      {/* What each one is has no place of its own: they are all in one control. */}
      {setting.kind === "list" && setting.items.kind !== "block" && (
        <About setting={setting.items} />
      )}
      {lacking.map((it) => (
        <Said
          key={it}
          tone={value === undefined ? "info" : "warning"}
          label={t.needs.label}
          more={t.needs.what(it)}
        />
      ))}
      {alone && !same(inFile, now) && (
        <Said
          tone="info"
          label={t.waits.label}
          more={
            editable
              ? t.waits.now(say.value(setting, now))
              : t.waits.file(say.value(setting, inFile))
          }
        />
      )}
      {alone && editable && !same(value, inFile) && (
        <Said
          tone="info"
          label={t.changedHere.label}
          more={t.changedHere.file(say.value(setting, inFile))}
        />
      )}
      <Inline gap="medium">
        <Code quiet>{path}</Code>
        {/* Two settings may have one path: those of two plugins. */}
        {setting.id !== path.replace(/\[\d+\]/g, "[]") && <Code quiet>{setting.id}</Code>}
        <AboutDefault setting={setting} value={value} />
        {limitsOf(setting, editable, t, say).map((limit) => (
          <Text key={limit} size="small" muted inline>
            {limit}
          </Text>
        ))}
        {(isGroup || setting.takes_effect !== group?.takes_effect) && (
          <Text size="small" muted inline>
            {isGroup ? t.effect.ofAll[setting.takes_effect] : t.effect.ofOne[setting.takes_effect]}
          </Text>
        )}
        {hasMarks && (
          <Text size="small" muted inline>
            {t.default.marked}
          </Text>
        )}
        {setting.page !== page && (
          <Text size="small" muted inline>
            {t.page(setting.page)}
          </Text>
        )}
      </Inline>
    </Stack>
  );
}

/** How a setting is, in a word, and the rest beside it: a badge is one line. */
function Said({ tone, label, more }: { tone: "info" | "warning"; label: string; more: string }) {
  return (
    <Inline>
      <StatusBadge tone={tone} label={label} />
      <Text size="small" inline>
        {more}
      </Text>
    </Inline>
  );
}

/** What the server says of a setting that has no control of its own, or that is each one of a list. */
export function About({ setting }: Pick<FactsProps, "setting">) {
  const say = useSay();
  return (
    <Stack gap="small">
      <Text>{say.summary(setting)}</Text>
      <Texts setting={setting} />
    </Stack>
  );
}

function Texts({ setting }: Pick<FactsProps, "setting">) {
  const t = useTexts();
  const say = useSay();
  const description = say.text(setting, "description");
  const warning = say.text(setting, "warning");
  return (
    <>
      {description !== undefined && (
        <Prose muted fromServer={description.fromServer}>
          {description.text}
        </Prose>
      )}
      {warning !== undefined && (
        <Alert tone="warning" title={t.warning}>
          <Prose fromServer={warning.fromServer}>{warning.text}</Prose>
        </Alert>
      )}
    </>
  );
}

/** Whether what it is worth is its default, and what holds if nobody writes it. */
function AboutDefault({ setting, value }: Pick<FactsProps, "setting" | "value">) {
  const t = useTexts();
  const say = useSay();
  const { editable } = useAround();
  const without = say.text(setting, "without")?.text;
  const other = "default" in setting ? defaultOf(setting) : undefined;

  function text() {
    if (other !== undefined) {
      if (value === undefined) return t.default.holds(say.value(setting, other));
      return same(value, other) ? t.default.same : t.default.other(say.value(setting, other));
    }
    if (value !== undefined) {
      // Its control is marked, and the head of the group says of what.
      if (setting.required) return editable ? undefined : t.default.required;
      return without === undefined ? undefined : t.default.without(without);
    }
    if (setting.required) return t.default.missing;
    return without === undefined ? t.default.none : t.default.unwritten(without);
  }

  const said = text();
  return said === undefined ? null : (
    // What is not at its default is what one looks for.
    <Text size="small" muted={isAsItComes(setting, value)} inline>
      {said}
    </Text>
  );
}

/** What may be written in it. What its control says already is only for who sees no control. */
function limitsOf(
  setting: Setting,
  hasControl: boolean,
  t: ReturnType<typeof useTexts>,
  say: ReturnType<typeof useSay>,
): string[] {
  const limits = t.limits;
  switch (setting.kind) {
    case "integer":
    case "duration":
    case "size": {
      if (hasControl) return [];
      const least = say.value(setting, setting.minimum);
      return [
        setting.maximum === null
          ? limits.atLeast(least)
          : limits.between(least, say.value(setting, setting.maximum)),
      ];
    }
    case "text":
      return [
        ...(setting.max_bytes === undefined ? [] : [limits.bytes(say.bytes(setting.max_bytes))]),
        ...(setting.pattern === undefined ? [] : [limits.pattern(setting.pattern)]),
      ];
    case "file":
      return [
        ...(setting.private ? [limits.private] : []),
        ...(setting.whole_path ? [limits.wholePath] : []),
      ];
    case "address":
      return setting.names ? [] : [limits.ipAddress];
    case "choice":
      // The names of KMIP are as many as its operations.
      if (hasControl || setting.names_of_kmip !== undefined) return [];
      return [limits.oneOf(setting.choices.map((it) => it.value).join(", "))];
    case "list":
      return setting.minimum_items === 0 ? [] : [limits.items(setting.minimum_items)];
    default:
      return [];
  }
}
