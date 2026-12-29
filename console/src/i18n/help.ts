/** A text of the server, in English, and what the page says in its place. If that is empty, nothing is shown. */
export type Said = readonly [server: string, page: string];

/** The help of a setting. `values` has that of the values it may take. */
export interface SettingHelp {
  title?: Said;
  summary?: Said;
  description?: Said;
  warning?: Said;
  without?: Said;
  values?: Readonly<Record<string, Said>>;
}

/** What the server says of what it describes, by a name that does not change. */
export interface Help {
  /**
   * An operation, `Create`; a field of its messages, `Create.request.Attributes`; one of a structure,
   * `KeyBlock.KeyValue`; an attribute, `@attributes.Name`.
   */
  kmip: Readonly<Record<string, Said>>;
  /** By its `id`, and not by its `path`: two settings may have the same path. */
  setting: Readonly<Record<string, SettingHelp>>;
}

const lettersOf = (text: string) => text.toLowerCase().replace(/[^a-z0-9]/g, "");

/**
 * Whether the help of a field has nothing but its name, which is its label: `Rotate Date.`, `Random. KMIP 3.0.`. Nor is
 * a length of time in seconds, `Lease Time, in seconds.`: its control has the units.
 */
export function onlyItsName(key: string, help: string): boolean {
  const said = help.replace(
    /(?:, in seconds|, once for each)?\.(?: KMIP [\d.]+(?: and [\d.]+)?\.)?$/,
    "",
  );
  return lettersOf(said) === lettersOf(key.slice(key.lastIndexOf(".") + 1));
}
