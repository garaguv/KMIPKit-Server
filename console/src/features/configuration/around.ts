import { createContext, use } from "react";

import { useFormats, useNamed } from "#i18n";

import { isCalledBy, type Known, nameOf, type Setting, type Whole } from "./settings";
import { useTexts } from "./texts";
import { type Block, isBlock, isSecret, type Value } from "./tree";

/** What every setting of the screen looks at besides itself. */
export interface Around {
  /** What is described, and what is on the screen: the file with what was changed here or, to look, what the server runs with. */
  whole: Whole;
  /** What the file says. */
  file: Block;
  /** What the server runs with. */
  running: Block;
  /** The reading of the file from which this comes. */
  version: string;
  /** It can be changed here. */
  editable: boolean;
}

export const AroundContext = createContext<Around | undefined>(undefined);

export function useAround(): Around {
  const around = use(AroundContext);
  if (around === undefined) throw new Error("There is no configuration around this setting.");
  return around;
}

/** The marks of code of the server, where only a text can go. */
const plain = (text: string) => text.replaceAll("`", "");

/** How a setting is said in the language of the page, and what it is worth, as the control that changes it writes it. */
export function useSay() {
  const t = useTexts();
  const named = useNamed();
  const { exact } = useFormats();

  function value(setting: Setting, worth: Value | undefined): string {
    if (worth === undefined) return t.values.unwritten;
    // The hash of a password that was given here is a text, and is no less a secret.
    if (isSecret(worth) || setting.kind === "secret" || setting.kind === "free") return t.secret;
    if (typeof worth === "boolean") return worth ? t.values.yes : t.values.no;
    if (typeof worth === "number") {
      if (setting.kind !== "duration" && setting.kind !== "size" && setting.kind !== "integer")
        return String(worth);
      const number = isCalledBy(setting) ? String(worth) : exact(worth, setting.kind);
      return setting.unit === undefined ? number : `${number} ${setting.unit}`;
    }
    if (typeof worth === "string") return worth;
    if (isBlock(worth)) return t.values.written;
    if (worth.length === 0) return t.values.empty;
    const items = setting.kind === "list" ? setting.items : setting;
    return worth.map((it) => nameOf(setting, it) ?? value(items, it)).join(", ");
  }

  /** One of the texts of a setting, and whether it is the server who says it: then it is in English. */
  function text(setting: Setting, part: "description" | "warning" | "without") {
    const said = setting[part];
    if (said === undefined) return undefined;
    const own = named("setting", setting.id, said, part);
    return { text: own, fromServer: own === said };
  }

  const summary = (setting: Setting) =>
    plain(named("setting", setting.id, setting.summary, "summary"));

  /**
   * What it is in plain words, and the rest that is said of it: its title and its summary or, as few have a title, the
   * first sentence of the summary and the others.
   */
  function words(setting: Setting): { name: string; rest: string | undefined } {
    const whole = summary(setting);
    const title = setting.title && plain(named("setting", setting.id, setting.title, "title"));
    if (title !== undefined && title !== "")
      return { name: title, rest: whole === `${title}.` ? undefined : whole };
    const [, first = whole, rest = ""] = /^(.+?)\.(?:\s+(.*))?$/s.exec(whole) ?? [];
    return { name: first, rest: rest === "" ? undefined : rest };
  }

  return {
    value,
    text,
    bytes: (size: number) => exact(size, "size"),
    words,
    summary,
    /** Its name in the file, for a button that is of it; or, if it is not written itself, as a `one_of`, in words. */
    key: (setting: Setting): string => setting.key ?? words(setting).name,
    /** What one of its values means, if the server says it. */
    meaning: (setting: Setting, known: { value: string; summary?: string }) =>
      known.summary === undefined
        ? undefined
        : plain(named("setting", setting.id, known.summary, { value: known.value })),
  };
}

/** What a block is called in a list: by what names it, or by the first things that it says. */
export function useBlockName() {
  const say = useSay();
  return (list: Known, block: Value | undefined): string => {
    const name = nameOf(list, block);
    if (name !== undefined || !isBlock(block)) return name ?? "";
    if (list.kind === "list" && list.named_by !== undefined) return "";
    const texts = (it: Value | undefined): string[] =>
      isBlock(it)
        ? Object.values(it).flatMap(texts)
        : it === undefined
          ? []
          : [say.value(list, it)];
    return texts(block).join(" ");
  };
}
