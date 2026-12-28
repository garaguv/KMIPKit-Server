import type { Schemas } from "#api";

export type Support = Schemas["Plugin"]["capabilities"]["supports"][number];

export interface OfCall {
  call: string;
  /** For each class of key, `null` if it is any: its algorithms with their sizes, "AES 128, 192, 256". Empty is any. */
  keys: { class: Support["class"]; kinds: string[] }[];
}

/** The calls in the order of the plugin, each once, with the keys that it takes: the contract has a row for each algorithm. */
export function byCall(supports: readonly Support[]): OfCall[] {
  const calls: OfCall[] = [];
  for (const { call, class: name, algorithm, lengths } of supports) {
    let of = calls.find((it) => it.call === call);
    if (of === undefined) calls.push((of = { call, keys: [] }));
    let keys = of.keys.find((it) => it.class === name);
    if (keys === undefined) of.keys.push((keys = { class: name, kinds: [] }));
    const kind = [algorithm ?? "", lengths.join(", ")].join(" ").trim();
    if (kind !== "" && !keys.kinds.includes(kind)) keys.kinds.push(kind);
  }
  return calls;
}
