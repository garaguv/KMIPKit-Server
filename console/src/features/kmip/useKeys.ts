import { useState } from "react";

import { type List, type Schemas, useObject, useObjects } from "#api";
import type { Failure } from "#i18n";
import { identifierOf, isUuid } from "#lib/identifier";
import { defaultTenant } from "#lib/tenant";

import type { Kmip } from "./KmipPage";
import { asksOf, type UseName } from "./uses";

export type AnObject = Schemas["ObjectSummary"];

/** What is known of the keys that can do something. */
export interface Keys {
  /** The list of those of the client that let it be done, page after page. */
  list: List<"listObjects">;
  /** Those that came, by the list, by their name or because one was chosen: each once. */
  items: readonly AnObject[];
  /** Of them, those that can do it. `undefined` until some came. */
  known: readonly AnObject[] | undefined;
  /** The one that is chosen or written, whatever it is, if the server has it. */
  one: AnObject | undefined;
  /** Why a key of this client that the server has cannot do it, whatever its state is. */
  wrong: "notOurs" | "otherType" | "otherUse" | undefined;
  /** Why it is not known what is written. */
  failure: Failure | null;
  /** The name that was asked for whole, which the server looks for in all of them, and how it goes. */
  named: { name: string | undefined; look: (name: string) => void; busy: boolean; none: boolean };
}

/** Of some objects, the keys of a type that there still are. The first are those that are active. */
export const usable = (objects: readonly AnObject[], types: readonly string[] = []) =>
  objects
    .filter(
      ({ object_type: type, state, key_gone }) =>
        types.includes(type) && !state.startsWith("Destroyed") && !key_gone,
    )
    .sort((a, b) => Number(b.state === "Active") - Number(a.state === "Active"));

/**
 * The keys of the client for an operation. The list comes in pages, so what is not in those that came is asked for: by its
 * whole name, when somebody says so, and by its identifier, as soon as it is one.
 */
export function useKeys(
  { client }: Kmip,
  operation: UseName,
  id: string,
  /** The one that the address brings: it is asked for though its identifier is of another kind. */
  chosen: string,
): Keys {
  const { types, usage } = asksOf(operation).key ?? { types: [], usage: "" };
  const mine = { owner: client, usage };
  // Of an operation with no key there is nothing to ask.
  const isAsked = types.length > 0;
  const list = useObjects(isAsked ? mine : null);
  const [name, setName] = useState<string>();
  const byName = useObjects(name === undefined ? null : { ...mine, name });
  const came = [...(list.data?.items ?? []), ...(byName.data?.items ?? [])];
  const whole = identifierOf(id, came);
  const inList = came.find((it) => it.id === whole);
  const isSettled = list.data !== undefined || list.error !== null;
  const looksFor =
    isAsked && isSettled && inList === undefined && (isUuid(whole) || (id !== "" && id === chosen));
  const found = useObject(looksFor ? whole : undefined);

  const it = looksFor ? found.data : undefined;
  const mask = it?.attributes.find(({ tag }) => tag === "CryptographicUsageMask")?.value;
  const wrong =
    it === undefined
      ? undefined
      : it.owner !== client || it.tenant !== defaultTenant
        ? "notOurs"
        : !types.includes(it.object_type)
          ? "otherType"
          : typeof mask === "string" && mask.split("|").includes(usage)
            ? undefined
            : "otherUse";
  const items = [...came, ...(it !== undefined && wrong === undefined ? [it] : [])].filter(
    (one, at, all) => all.findIndex((other) => other.id === one.id) === at,
  );
  return {
    list,
    items,
    known: list.data === undefined && items.length === 0 ? undefined : usable(items, types),
    one: inList ?? it,
    wrong,
    failure: looksFor ? found.error : null,
    named: {
      name,
      look: setName,
      busy: byName.isFetching,
      none: byName.data !== undefined && usable(byName.data.items, types).length === 0,
    },
  };
}
