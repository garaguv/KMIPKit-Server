import { formats } from "#i18n";

const { count, number } = formats.en;

/** What a comparison found, by the names of the contract. */
interface Found {
  objects: number;
  gone: number;
  back: number;
  different: number;
  unknown: number;
}

export const en = {
  answer: {
    besides: "What is wrong besides",
    notServing: "The server is not serving",
    serving: "The server is serving",
    servingWith: (things: number) =>
      `The server is serving, with ${count(things, { one: "thing", other: "things" })} to look at`,
    well: "Nothing is wrong, as far as the server knows.",
  },
  catalogue:
    "It is mended outside of the console: PostgreSQL, or the network to it. Until it answers nobody can sign in, and only this screen, the backend and the metrics can be seen.",
  mend: {
    audit: "See the audit trail",
    backend: "See the backend",
    comparison: "Compare them again",
    configuration: "See the configuration",
    gone: "See the objects whose key is gone",
    keys: "See the comparison",
    restored: "Compare it and accept it",
    settling: "See what was left half done",
  },
  now: {
    asked: "Last asked",
    backend: "The backend",
    comparison: "The last comparison",
    found: ({ objects, gone, back, different, unknown }: Found) =>
      gone + back + different + unknown === 0
        ? `The catalogue and the backend agree: ${count(objects, { one: "object", other: "objects" })} with a key.`
        : `Of ${count(objects, { one: "object", other: "objects" })} with a key: ${number(gone)} gone, ${number(different)} different and ${number(back)} back. Keys that no object has: ${number(unknown)}.`,
    neverCompared: "None has ended yet.",
    title: "Right now",
  },
  restored: {
    compared: "It was compared, and can be accepted.",
    notCompared: "Before it is accepted, a comparison has to get to its end.",
  },
  server: {
    builtOn: "Built on",
    console: "The console listens at",
    https: "KMIP over HTTPS listens at",
    inLab: "Its certificates and its master key are for tests",
    kmip: "KMIP listens at",
    lab: "It is a laboratory",
    metrics: "The metrics listen at",
    product: "Product",
    source: "Its source",
    started: "Started",
    title: "The server",
    vendor: "Vendor",
    versions: "Versions of KMIP",
    what: "what the server is",
  },
  status: "how the server is",
  title: "Overview",
  underWay: "Under way",
  use: {
    atMost: (most: number) => `of ${number(most)} at most`,
    byOperation: "Requests by operation",
    connections: "Connections open",
    metrics: "See the metrics",
    none: "None",
    nothing: "Nobody has asked for anything since it started.",
    objects: "Objects with a key",
    objectsHint: "In the last comparison",
    oldest: "Oldest open operation",
    oldestHint: "In the journal",
    others: "The others",
    perMinute: "Requests in a minute, since this screen was opened",
    requests: "Requests since it started",
    title: "How much it is used",
    unknown: "Not known now",
    what: "the numbers of the server",
    wrong: (some: number) =>
      some === 0 ? "None was refused or failed" : `${number(some)} refused or failed`,
  },
  /** While nobody knows how it is. */
  was: {
    notServing: "The last time that it answered it was not serving:",
    serving: (things: number) =>
      things === 0
        ? "The last time that it answered it was serving, with nothing wrong:"
        : `The last time that it answered it was serving, with ${count(things, { one: "thing", other: "things" })} to look at:`,
    title: "The server does not answer, and nobody knows whether it serves",
    wrong: "What was wrong then",
  },
};
