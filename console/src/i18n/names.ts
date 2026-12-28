import type { StableName } from "#lib/sentence";

import { type Language, useLanguage } from "./language";
import { en } from "./names.en";
import { es } from "./names.es";

/** The texts of a setting. `values` has those of the values it may take. */
interface SettingNames {
  title?: string;
  summary?: string;
  description?: string;
  warning?: string;
  without?: string;
  values?: Readonly<Record<string, string>>;
}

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
  /** By its `id`, and not by its `path`: two settings may have the same path. */
  setting: Readonly<Record<string, SettingNames>>;
  /** The state of an object, by its name in the contract. */
  state: Readonly<Record<string, string>>;
  /** What takes long and somebody asked for, by its name in the `under_way` of the status. */
  task: Readonly<Record<string, string>>;
  /** Whether the audit chain holds, by the `state` of its check. */
  verification: Readonly<Record<string, string>>;
}

/** Which of the texts of a setting, or the value that it says something of. */
type Part = Exclude<keyof SettingNames, "values"> | { value: StableName };

/**
 * Says something by its name in the language of the page, or as the server says it if the page has no text:
 *
 *     named("state", object.state, object.state)
 *     named("setting", setting.id, setting.title, "title")
 *     named("setting", setting.id, value.summary, { value: value.value })
 */
export type Named = <Kind extends keyof Names>(
  kind: Kind,
  name: StableName,
  fromServer: string,
  ...part: Kind extends "setting" ? [Part] : []
) => string;

/** What a table has by a name, and not what every object has, as `constructor`. */
const own = <Value>(table: Readonly<Record<string, Value>> | undefined, name: string) =>
  table !== undefined && Object.hasOwn(table, name) ? table[name] : undefined;

export function namedIn(names: Names): Named {
  return (kind, name, fromServer, ...[part]) => {
    const found: string | SettingNames | undefined = own<string | SettingNames>(names[kind], name);
    if (found === undefined) return fromServer;
    if (typeof found === "string") return found;
    if (part === undefined) return fromServer;
    const text = typeof part === "string" ? found[part] : own(found.values, part.value);
    return text ?? fromServer;
  };
}

const named: Record<Language, Named> = { en: namedIn(en), es: namedIn(es) };

/** Gives the one way of translating what the server names. */
export const useNamed = () => named[useLanguage()];
