/*
 * What a list is filtered by, as the contract of the server takes it, and the language of the bar in which one writes it:
 * `state: Active, Deactivated and not owner: app payroll`. The page reads it, and the server never does.
 */

/** Each finds what the other does not, but the last four, of which one goes on where the other ends. */
export const denied = {
  is: "is_not",
  is_not: "is",
  contains: "does_not_contain",
  does_not_contain: "contains",
  exists: "does_not_exist",
  does_not_exist: "exists",
  less: "at_least",
  at_least: "less",
  before: "after",
  after: "before",
} as const;

export type FilterOp = keyof typeof denied;

/** One thing that is asked of a list. Of several values any will do. */
export interface ListFilter<Field extends string = string> {
  field: Field;
  op: FilterOp;
  values: string[];
}

/** What a list may be filtered by. */
export interface FilterField<Field extends string = string> {
  /** Its name in the contract. */
  field: Field;
  /** Its name in the bar, in every language, for what is written to be the same in another page: `type`. */
  word: string;
  /** How a person calls it. */
  label: string;
  /** `text` may be anything, `choice` is one of its `choices`, `number` is whole and `date` an instant. */
  kind: "text" | "choice" | "number" | "date";
  /** Those that make sense of it. */
  ops: readonly FilterOp[];
  choices?: readonly { value: string; label: string; hint?: string | undefined }[] | undefined;
}

/** So many at most, as the server takes them. */
export const mostFilters = 16;
export const mostValues = 32;
export const longestValue = 256;
export const isTooLong = (value: string) => Array.from(value).length > longestValue;

/** The same filters, each once: twice it asks for nothing more. */
export const eachOnce = <Filter extends ListFilter>(filters: readonly Filter[]): Filter[] => [
  ...new Map(filters.map((it) => [JSON.stringify(it), it])).values(),
];

/** What cannot be read in what was written, and where. */
export interface Unread {
  why:
    | "field"
    | "or"
    | "parenthesis"
    | "quote"
    | "sign"
    | "too_long"
    | "too_many"
    | "value"
    | "no_value";
  from: number;
  to: number;
  /** The piece itself. */
  text: string;
}

interface Piece {
  kind: "word" | "quoted" | "sign" | "comma" | "parenthesis" | "open";
  text: string;
  from: number;
  to: number;
}

/** The pieces of what was written. A quote inside of quotes has a `\` before it, and an instant has its colons. */
function piecesOf(written: string): Piece[] {
  const pieces: Piece[] = [];
  const pattern =
    /"((?:[^"\\]|\\.)*)("?)|(>=|<=|[:=<>])|(,)|([()])|\d{4}-\d\d-\d\dT[\d:.+Z-]+|[^\s"():=<>,]+/gs;
  for (const found of written.matchAll(pattern)) {
    const [whole, quoted, end, sign, comma, parenthesis] = found;
    const at = { from: found.index, to: found.index + whole.length };
    if (quoted !== undefined)
      pieces.push({
        ...at,
        kind: end === "" ? "open" : "quoted",
        text: quoted.replaceAll(/\\(.)/gs, "$1"),
      });
    else if (sign !== undefined) pieces.push({ ...at, kind: "sign", text: sign });
    else if (comma !== undefined) pieces.push({ ...at, kind: "comma", text: comma });
    else if (parenthesis !== undefined)
      pieces.push({ ...at, kind: "parenthesis", text: parenthesis });
    else pieces.push({ ...at, kind: "word", text: whole });
  }
  return pieces;
}

const plain = (text: string) => text.toLowerCase().replaceAll(/[^\p{L}\p{N}]/gu, "");

/** The value of a choice that was written in any way: `pre-active` is `PreActive`. */
const chosen = ({ choices = [] }: FilterField, text: string) =>
  choices.find(({ value, label }) => plain(value) === plain(text) || plain(label) === plain(text))
    ?.value;

/** The first instant of a day here, some days after, or that which was written whole. As the contract writes it. */
function instant(text: string, daysAfter = 0): string | undefined {
  const [, year, month, day] = /^(\d{4})-(\d\d)-(\d\d)$/.exec(text) ?? [];
  const date =
    year === undefined
      ? /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(text)
        ? new Date(text)
        : new Date(NaN)
      : new Date(Number(year), Number(month) - 1, Number(day) + daysAfter);
  // The 31 of February is no day, and not that of March.
  const isAnother = daysAfter === 0 && day !== undefined && date.getDate() !== Number(day);
  if (Number.isNaN(date.getTime()) || isAnother) return undefined;
  return `${date.toISOString().slice(0, 19)}Z`;
}

const isDay = (text: string) => /^\d{4}-\d\d-\d\d$/.test(text);

/**
 * What a sign asks of a field with these values, or why it cannot be. A text is looked for in any part of it with `:`, and
 * whole with `=`; the stars around it are as if they were not there, for who writes `pay*`.
 */
function meaning(
  field: FilterField,
  sign: string,
  values: readonly Piece[],
): ListFilter[] | { why: Unread["why"]; at?: Piece | undefined } {
  const { kind, ops } = field;
  const only = values[0];
  const make = (op: FilterOp, ...given: string[]): ListFilter[] => [
    { field: field.field, op, values: given },
  ];
  if (only?.kind === "word" && only.text === "*" && values.length === 1)
    return ops.includes("exists") && sign === ":" ? make("exists") : { why: "value", at: only };
  const isEven = sign === ":" || sign === "=";
  if (!isEven && (kind === "text" || kind === "choice")) return { why: "sign" };
  if (!isEven && values.length > 1) return { why: "value", at: values[1] };

  if (kind === "text") {
    const texts = values.map(({ kind: how, text }) =>
      how === "word" && sign === ":" ? text.replaceAll(/^\*+|\*+$/g, "") : text,
    );
    const empty = values[texts.indexOf("")];
    if (empty !== undefined) return { why: "value", at: empty };
    return make(sign === ":" && ops.includes("contains") ? "contains" : "is", ...texts);
  }
  if (kind === "choice") {
    const given = values.map(({ text }) => chosen(field, text));
    const wrong = values[given.indexOf(undefined)];
    if (wrong !== undefined) return { why: "value", at: wrong };
    return make("is", ...given.filter((it) => it !== undefined));
  }
  if (kind === "number") {
    const wrong = values.find(({ text }) => !/^\d{1,9}$/.test(text));
    if (wrong !== undefined) return { why: "value", at: wrong };
    if (isEven) return make("is", ...values.map(({ text }) => String(Number(text))));
    const number = Number(only?.text);
    // Of whole numbers, more than one is the next or more.
    if (sign === ">" || sign === "<=")
      return make(sign === ">" ? "at_least" : "less", String(number + 1));
    return make(sign === "<" ? "less" : "at_least", String(number));
  }
  const text = only?.text ?? "";
  const from = instant(text);
  if (from === undefined || values.length > 1) return { why: "value", at: values[1] ?? only };
  // A day is all of it.
  const after = isDay(text) ? (instant(text, 1) ?? from) : from;
  if (sign === "<") return make("before", from);
  if (sign === ">=") return make("after", from);
  if (sign === "<=") return make("before", after);
  if (sign === ">") return make("after", after);
  return isDay(text)
    ? [...make("after", from), ...make("before", after)]
    : { why: "value", at: only };
}

/**
 * Reads what was written: each thing has to be so, with `and` between them or with nothing. A word alone is looked for in
 * `text`, the field of a list that has several inside.
 */
export function readQuery(
  written: string,
  fields: readonly FilterField[],
  text: string,
): ListFilter[] | Unread {
  const pieces = piecesOf(written);
  const filters: ListFilter[] = [];
  const unread = (why: Unread["why"], first: Piece, last = first): Unread => ({
    why,
    from: first.from,
    to: last.to,
    text: written.slice(first.from, last.to),
  });
  const isWord = (piece: Piece | undefined, word: string) =>
    piece?.kind === "word" && piece.text.toLowerCase() === word;
  const isValue = (piece: Piece | undefined): piece is Piece =>
    piece?.kind === "word" || piece?.kind === "quoted";

  const strange = pieces.find(({ kind }) => kind === "open" || kind === "parenthesis");
  if (strange !== undefined)
    return unread(strange.kind === "open" ? "quote" : "parenthesis", strange);

  let at = 0;
  while (at < pieces.length) {
    if (filters.length > 0 && isWord(pieces[at], "and") && at + 1 < pieces.length) at += 1;
    const isDenied = isWord(pieces[at], "not") && at + 1 < pieces.length;
    if (isDenied) at += 1;
    const first = pieces[at];
    if (first === undefined) break;
    if (isWord(first, "or")) return unread("or", first);
    if (!isValue(first)) return unread("sign", first);
    const sign = pieces[at + 1];
    at += 1;
    let made: ListFilter[];
    if (sign?.kind === "sign" && first.kind === "word") {
      const field = fields.find(({ word }) => word === first.text.toLowerCase());
      if (field === undefined) return unread("field", first);
      const values: Piece[] = [];
      do {
        at += 1;
        const value = pieces[at];
        if (!isValue(value)) return unread("no_value", first, pieces[at - 1]);
        values.push(value);
        at += 1;
      } while (pieces[at]?.kind === "comma");
      const meant = meaning(field, sign.text, values);
      if (!Array.isArray(meant)) return unread(meant.why, meant.at ?? first, meant.at ?? sign);
      made = meant;
    } else {
      made = [{ field: text, op: "contains", values: [first.text] }];
    }
    if (isDenied) {
      // What is not of a day is before it or after, which are two that do not go together.
      if (made.length > 1) return unread("value", first, pieces[at - 1]);
      made = made.map((it) => ({ ...it, op: denied[it.op] }));
    }
    filters.push(...made);
    const isLong = filters.some(({ values }) => values.some(isTooLong));
    if (isLong) return unread("too_long", first, pieces[at - 1]);
    const count = filters.reduce((sum, { values }) => sum + values.length, 0);
    if (filters.length > mostFilters || count > mostValues) return unread("too_many", first);
  }
  return filters;
}

/** Something to write next. */
export interface Suggestion {
  /** What is written in the place of what there is between `from` and `to`. */
  insert: string;
  label: string;
  hint?: string | undefined;
}

export interface Suggestions {
  from: number;
  to: number;
  items: Suggestion[];
}

/** What each sign means, for who chooses one. The words are of the page. */
export type SignNames = Readonly<Record<":" | "=" | ">=" | "<=", string>>;

const signsOf = ({ kind }: FilterField): readonly (keyof SignNames)[] =>
  kind === "text" ? [":", "="] : kind === "choice" ? [":"] : [":", ">=", "<="];

/** A value as it is written in the bar: with quotes, if it has something that the bar reads. */
export const quoted = (value: string) =>
  /[\s"():=<>,*\\]/.test(value) ? `"${value.replaceAll(/["\\]/g, "\\$&")}"` : value;

/** What may be written where one is: a field, then its sign, then a value of it. */
export function suggest(
  written: string,
  caret: number,
  fields: readonly FilterField[],
  signs: SignNames,
): Suggestions {
  const before = written.slice(0, caret);
  const none = { from: caret, to: caret, items: [] };
  // Inside of quotes one writes what one wants.
  if ((before.replaceAll(/\\./g, "").match(/"/g)?.length ?? 0) % 2 === 1) return none;
  const fieldOf = (word = "") => fields.find((it) => it.word === word.toLowerCase());

  const value =
    /([\p{L}\p{N}_]+)\s*(?:>=|<=|[:=<>])\s*(?:[^\s,:=<>]+\s*,\s*)*([^\s,:=<>"]*)$/u.exec(before);
  if (value !== null) {
    const [, word, begun = ""] = value;
    const items = (fieldOf(word)?.choices ?? [])
      .filter(({ value: it, label }) =>
        [it, label].some((text) => plain(text).includes(plain(begun))),
      )
      .map(({ value: it, label, hint }) => ({ insert: `${quoted(it)} `, label, hint }));
    return { from: caret - begun.length, to: caret, items: items.slice(0, 12) };
  }

  const [begun = ""] = /[\p{L}\p{N}_]*$/u.exec(before) ?? [];
  const whole = fieldOf(begun) ?? fieldOf(/([\p{L}\p{N}_]+)\s+$/u.exec(before)?.[1]);
  if (whole !== undefined) {
    const from = before.trimEnd().length;
    const items = signsOf(whole).map((sign) => ({
      insert: sign === ":" ? ": " : ` ${sign} `,
      label: sign,
      hint: signs[sign],
    }));
    return { from, to: caret, items };
  }
  const items = fields
    .filter(({ word, label }) =>
      [word, label].some((text) => text.toLowerCase().startsWith(begun.toLowerCase())),
    )
    .map(({ word, label }) => ({ insert: word, label: word, hint: label }));
  return { from: caret - begun.length, to: caret, items };
}
