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
  catalogue:
    "It is mended outside of the console: PostgreSQL, or the network to it. Until it answers nobody can sign in, and only this screen, the backend and the metrics can be seen.",
  description: "Whether the server can serve, and what needs a look.",
  health: {
    asked: "Last asked",
    backend: "The backend",
    comparison: "The last comparison",
    found: ({ objects, gone, back, different, unknown }: Found) =>
      gone + back + different + unknown === 0
        ? `The catalogue and the backend agree: ${count(objects, { one: "object", other: "objects" })} with a key.`
        : `Of ${count(objects, { one: "object", other: "objects" })} with a key: ${number(gone)} gone, ${number(different)} different and ${number(back)} back. Keys that no object has: ${number(unknown)}.`,
    neverCompared: "None has ended yet.",
    seeBackend: "See the backend",
    seeComparison: "See the comparison",
    serves: "The server",
    underWay: "Under way",
  },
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
  restored: {
    compared: "It was compared, and can be accepted.",
    notCompared: "Before it is accepted, a comparison has to get to its end.",
  },
  server: {
    builtOn: "Built on",
    console: "The console listens at",
    https: "KMIP over HTTPS listens at",
    kmip: "KMIP listens at",
    metrics: "The metrics listen at",
    product: "Product",
    source: "Its source",
    started: "Started",
    title: "The server",
    vendor: "Vendor",
    version: "Version",
    versions: "Versions of KMIP",
    what: "what the server is",
  },
  status: "how the server is",
  title: "Overview",
  wrong: {
    besides: "What is wrong besides",
    cannotServe: "Why it cannot serve",
    degraded: "What is wrong, though it serves",
  },
};
