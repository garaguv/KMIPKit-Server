import { formats } from "#i18n";

const { count, duration, number } = formats.en;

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
    notServing: "Unavailable",
    serving: "Available",
    servingWith: "Available, with warnings",
    toLook: (things: number) =>
      `The server serves, and there ${things === 1 ? "is" : "are"} ${count(things, { one: "thing", other: "things" })} to look at.`,
    well: "The server serves, and nothing is wrong as far as it knows.",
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
  restored: {
    compared: "It was compared, and can be accepted.",
    notCompared: "Before it is accepted, a comparison has to get to its end.",
  },
  status: "how the server is",
  title: "Overview",
  /** While nobody knows how it is. */
  was: {
    notServing: "The last time that it answered it was not serving:",
    serving: (things: number) =>
      things === 0
        ? "The last time that it answered it was serving, with nothing wrong:"
        : `The last time that it answered it was serving, with ${count(things, { one: "thing", other: "things" })} to look at:`,
    title: "Unreachable: the server does not answer",
    wrong: "What was wrong then",
  },
  backend: {
    calls: "Calls in the last hour",
    failed: "Refused or failed",
    mean: "On average, one takes",
    plugin: "Plugin",
    running: "Calls in the backend",
    title: "Backend",
    waiting: (some: number) =>
      some === 0 ? "None waits for its turn" : `${number(some)} waiting for their turn`,
  },
  database: {
    answers: "Answers in",
    connections: "Connections",
    ofAll: "Of every program that uses it",
    silent: "It does not answer",
    size: "Size of the database",
    title: (version: string) => `PostgreSQL ${version}`,
  },
  last: {
    comparison: "The last comparison with the backend",
    found: ({ objects, gone, back, different, unknown }: Found) =>
      gone + back + different + unknown === 0
        ? `The catalogue and the backend agree: ${count(objects, { one: "object", other: "objects" })} with a key.`
        : `Of ${count(objects, { one: "object", other: "objects" })} with a key: ${number(gone)} gone, ${number(different)} different and ${number(back)} back. Keys that no object has: ${number(unknown)}.`,
    title: "Under way, and the last things",
    underWay: "Under way",
  },
  machine: {
    aDisk: "Disk",
    byServer: (some: string) => `This server: ${some}.`,
    cores: (cores: number) => `Processor, ${count(cores, { one: "core", other: "cores" })}`,
    disk: (what: string) => `Disk of ${what}`,
    disks: { audit_trail: "the audit trail", configuration: "the configuration" },
    files: "Open files",
    free: (size: string) => `${size} free`,
    limit: "What this server may use",
    load: (means: readonly string[]) =>
      `Load of the machine in 1, 5 and 15 minutes: ${means.join(" · ")}.`,
    machine: "The machine",
    memory: "Memory",
    nodes: "See the nodes",
    of: (some: string, all: string) => `${some} of ${all}`,
    processor: "Processor",
    title: "Infrastructure",
    up: (time: string) => `This node has been running for ${time}.`,
    what: "what the server runs on",
  },
  objects: {
    byState: "By state",
    byType: "By type",
    counted: "Counted:",
    notCounted: "They have not been counted yet: PostgreSQL did not answer, or is counting them.",
    see: "See the objects",
    title: "Objects",
    total: "In the catalogue",
    types: {
      Certificate: "Certificates",
      CertificateRequest: "Certificate requests",
      OpaqueObject: "Opaque objects",
      PGPKey: "PGP keys",
      PrivateKey: "Private keys",
      PublicKey: "Public keys",
      SecretData: "Secret data",
      SplitKey: "Split keys",
      SymmetricKey: "Symmetric keys",
    },
  },
  server: {
    builtOn: "Built on",
    inLab: "Its certificates and its master key are for tests",
    lab: "It is a laboratory",
    node: "This node",
    product: "Product",
    source: "Its source",
    started: "Started",
    title: "More about this server",
    vendor: "Vendor",
    versions: "Versions of KMIP",
    what: "what the server is",
  },
  services: {
    address: "Address",
    caption: "What listens and what the server uses",
    connections: "Connections",
    inTheFile: "In the configuration",
    inside: "Inside of the server",
    names: {
      console: "Web console",
      https: "KMIP over HTTPS",
      kmip: "KMIP over TLS",
      metrics: "Metrics",
      plugin: "Plugin",
      postgresql: "PostgreSQL",
      status_socket: "Status socket",
    },
    notCounted: "Not counted",
    nothing: "—",
    plain: (protocol: string) => `${protocol}, without TLS`,
    protocol: "Protocol",
    protocols: {
      console: "HTTPS",
      https: "HTTPS",
      kmip: "KMIP in TTLV",
      metrics: "HTTP",
      plugin: "gRPC, by a Unix socket",
      postgresql: "PostgreSQL",
      status_socket: "Unix socket",
    },
    service: "Service",
    state: "State",
    states: { active: "Active", failing: "Failing", off: "Off" },
    title: "Services",
    tls: (protocol: string, versions: string) => `${protocol}, TLS ${versions}`,
    turnOn: "Turn it on in the configuration",
    what: {
      console: "This page",
      https: "For the clients that send KMIP in JSON, XML or TTLV by HTTP",
      kmip: "The door of the clients",
      metrics: "The numbers that Prometheus reads",
      plugin: "What speaks with the backend, where the keys are",
      postgresql: "Where the catalogue is",
      status_socket: "For the commands status, compare and key adopt, in the same machine",
    },
    withKmip: "With KMIP over TLS",
  },
  unknown: "Not known here",
  use: {
    all: "All of them",
    atMost: (most: number) => `of ${number(most)} at most`,
    byOperation: "Requests by operation",
    connections: "Connections open",
    failed: "Refused or failed",
    failedShort: "Failed",
    failedOf: (failed: number, all: number) =>
      `${number(failed)} of ${count(all, { one: "request", other: "requests" })}`,
    failures: "Why they were refused or failed",
    lessThanOne: "< 1%",
    line: "Requests per second, on average in each minute",
    longer: "> 30 s",
    mean: "On average",
    meanOf: (time: string) => `On average: ${time}`,
    metrics: "See the metrics",
    nearlyAll: "95% take",
    none: "None yet",
    nothing: "Nobody has asked for anything in this time.",
    now: "Requests per second",
    of: "Operation",
    operation: "Operation",
    others: (some: number) =>
      `See ${count(some, { one: "other", other: "others" })} in the metrics`,
    p95: "95% take",
    peak: (most: number) => `Peak: ${number(most)}`,
    requests: "Requests",
    since: (seconds: number, node: string) =>
      seconds >= 3600
        ? `In the last hour, in the node ${node}.`
        : `In ${duration(seconds)}, since the node ${node} started.`,
    soon: "The line begins with the second minute",
    title: "KMIP",
    upTo: (time: string) => `≤ ${time}`,
    what: "how much the server is used",
  },
};
