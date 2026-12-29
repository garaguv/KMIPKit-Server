import type { StableName } from "#lib/sentence";

import { type Help, onlyItsName, type Said, type SettingHelp } from "./help";
import { en as helpInEnglish } from "./help.en";
import { es as helpInSpanish } from "./help.es";
import { type Language, useLanguage } from "./language";
import { en } from "./names.en";
import { es } from "./names.es";

/** What has a name that does not change, and is translated by it. */
export interface Names {
  /** How the backend is, by its `state`. */
  backend: Readonly<Record<string, string>>;
  /**
   * What a plugin can do and what it means, by the field of its capabilities and what it says there: `storage.Resident`,
   * `call.CreateKey`. The class of a key is `class.Private`.
   */
  capability: Readonly<Record<string, string>>;
  /**
   * By the `code` of a problem, and the three of the console: `timeout`, `unexpected_answer`, `unreachable`. And by
   * the *Result Reason* of what KMIP refuses, as its JSON writes it: `PermissionDenied`.
   */
  error: Readonly<Record<string, string>>;
  /** What is half done, by the `kind` that the journal gives it (`JournalKind`). */
  journal: Readonly<Record<string, string>>;
  /**
   * What a metric counts, by its `name`; and what each value of a label of it means, if it does not say it itself:
   * `kmipkit_connections_refused_total{reason=tls}`.
   */
  metric: Readonly<Record<string, string>>;
  /** How a node is. The contract gives it in two fields of the status: README.md says which name each has. */
  node: Readonly<Record<string, string>>;
  /** How what a line of the audit trail tells ended, by its name in `outcomeOf`. */
  outcome: Readonly<Record<string, string>>;
  /** What is wrong with the server, by the `code` of a `Reason` of its status. */
  reason: Readonly<Record<string, string>>;
  /** How something that takes long is, by its `RunState`: a comparison, an adoption. */
  run: Readonly<Record<string, string>>;
  /** The kind of a secret datum, by its *Secret Data Type*. */
  secret_data: Readonly<Record<string, string>>;
  /** The state of an object, by its name in the contract: that of the standard, the same in every language. */
  state: Readonly<Record<string, string>>;
  /** What that state is, and what can still be done with the object. */
  state_means: Readonly<Record<string, string>>;
  /** What takes long and somebody asked for, by its name in the `under_way` of the status. */
  task: Readonly<Record<string, string>>;
  /** The type of an object, by its name in KMIP: `SymmetricKey`. */
  type: Readonly<Record<string, string>>;
  /** Whether the audit chain holds, by the `state` of its check. */
  verification: Readonly<Record<string, string>>;
}

/** Which of the texts of a setting, or the value that it says something of. */
type Part = Exclude<keyof SettingHelp, "values"> | { value: StableName };

/**
 * Says something by its name in the language of the page, or as the server says it if the page has no text:
 *
 *     named("state", object.state, object.state)
 *     named("kmip", "Create.request.Attributes", field.summary)
 *     named("setting", setting.id, setting.title, "title")
 *     named("setting", setting.id, value.summary, { value: value.value })
 *
 * What it says of `kmip` is empty if there is nothing to show: a help that has only the name of its field.
 */
export type Named = <Kind extends keyof Names | keyof Help>(
  kind: Kind,
  name: StableName,
  fromServer: string,
  ...part: Kind extends "setting" ? [Part] : []
) => string;

/** What a table has by a name, and not what every object has, as `constructor`. */
const own = <Value>(table: Readonly<Record<string, Value>> | undefined, name: string) =>
  table !== undefined && Object.hasOwn(table, name) ? table[name] : undefined;

function saidOf(help: Help, kind: keyof Help, name: string, part?: Part): Said | undefined {
  if (kind === "kmip") return own(help.kmip, name);
  const setting = own(help.setting, name);
  return typeof part === "object" ? own(setting?.values, part.value) : part && setting?.[part];
}

/** `helps` is the help in the language and, after it, that of the page in English. */
export function namedIn(names: Names, ...helps: Help[]): Named {
  return (kind: keyof Names | keyof Help, name, fromServer, ...[part]) => {
    if (kind !== "kmip" && kind !== "setting") return own(names[kind], name) ?? fromServer;
    if (kind === "kmip" && onlyItsName(name, fromServer)) return "";
    // A text that is of another English is of another server, and may say what is not so in this one.
    const said = helps
      .map((help) => saidOf(help, kind, name, part))
      .find((it) => it?.[0] === fromServer);
    return said === undefined ? fromServer : said[1];
  };
}

const named: Record<Language, Named> = {
  en: namedIn(en, helpInEnglish),
  es: namedIn(es, helpInSpanish, helpInEnglish),
};

/** Gives the one way of translating what the server names. */
export const useNamed = () => named[useLanguage()];
