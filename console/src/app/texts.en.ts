import { formats } from "#i18n";

const { duration } = formats.en;

export const en = {
  about: {
    open: "Licence and source",
    source: "Source code:",
    title: "What this server is",
  },
  account: {
    leave: {
      lost: "What was changed in this screen has not been saved, and is lost.",
      title: "Sign out without saving?",
    },
    client: "Client",
    ends: "The session ends",
    endsIn: (idle: number, longest: number) =>
      idle < longest
        ? `In ${duration(idle)} if you do nothing here, and in ${duration(longest)} in any case`
        : `In ${duration(longest)}`,
    may: "May",
    mayDo: (what: readonly string[]) =>
      [
        what.includes("change") ? "Look and change things" : "Look, and change nothing",
        ...(what.includes("kmip") ? ["use KMIP"] : []),
      ].join("; "),
    signOut: "Sign out",
    signOutFailed: (why: string) => `Could not sign out: ${why}`,
    user: "User",
  },
  /** The gallery, in the development build. It is in English. */
  components: "Components",
  broken: { page: "Could not draw the page: load it again", title: "The console broke" },
  environment: { notForProduction: "Not for production", notices: "Notices of the server" },
  gate: {
    asking: "Asking the server who is here",
    failed: "Could not ask the server who is here",
    title: "Console",
  },
  /** The titles of the navigation, each over some screens. */
  groups: {
    access: "Access",
    backend: "Backend",
    keys: "Keys",
    server: "Server",
  },
  jump: {
    byId: (id: string) => `The object with the identifier ${id}`,
    byIdIn: (id: string, tenant: string) =>
      `The object with the identifier ${id} in the tenant ${tenant}`,
    byName: (name: string) => `The objects whose name has ${name}`,
    hintOfTenants:
      "A screen or something to do by its name, or an object by its identifier or by a part of one of its names. An identifier is looked for in the tenant default, and there is a line for each other tenant.",
    hint: "A screen or something to do by its name, or an object by its identifier or by a part of one of its names.",
  },
  mayNot: {
    title: "You may not use the console",
    why: (client: string) =>
      `The server knows the client ${client}, and its configuration does not give it the console.`,
  },
  notFound: {
    address: "Address:",
    back: "Go to the overview",
    description: "The address may be of another version of the console, or have a letter wrong.",
    nothing: "There is no screen here",
    title: "Not found",
  },
  screenBroken: {
    title: "This screen broke",
    why: "Could not draw this screen: load the page again, or go to another",
  },
  /** The navigation. Each is the title of its screen too. */
  screens: {
    audit: "Audit trail",
    backend: "Backend",
    clients: "Clients",
    comparison: "Comparison",
    configuration: "Configuration",
    journal: "Journal",
    kmip: "KMIP",
    metrics: "Metrics",
    nodes: "Nodes",
    objects: "Objects",
    overview: "Overview",
  },
  server: {
    available: { label: "Available", means: "It serves, and nothing is wrong as far as it knows." },
    unavailable: {
      label: "Unavailable",
      means: "It answers, and cannot serve its clients now: the overview says why.",
    },
    unreachable: {
      label: "Unreachable",
      means: "It does not say how it is: it may be stopped, or the network may not reach it.",
    },
    withWarnings: {
      label: "Available, with warnings",
      means: "It serves, and something is wrong: the overview says what.",
    },
  },
  sessionEnds: {
    idle: (seconds: number) => `Your session ends in ${duration(seconds)} if you do nothing here.`,
    longest: (seconds: number) =>
      `Your session ends in ${duration(seconds)}: it has lasted the longest it may. Then, sign in again.`,
  },
  version: (version: string) => `Version ${version}`,
};
