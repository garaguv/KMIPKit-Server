import { formats } from "#i18n";

const { duration } = formats.en;

export const en = {
  about: {
    open: "Licence and source",
    source: "Source code:",
    title: "What this server is",
  },
  account: {
    signOut: "Sign out",
    signOutFailed: (why: string) => `Could not sign out: ${why}`,
    who: (user: string, client: string) => `${user}, of ${client}`,
  },
  /** The gallery, in the development build. It is in English. */
  components: "Components",
  broken: { page: "Could not draw the page: load it again", title: "The console broke" },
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
    noAnswer: "No answer",
    notServing: "Not serving",
    serving: "Serving",
    withProblems: "Serving, with problems",
  },
  sessionEnds: {
    idle: (seconds: number) => `Your session ends in ${duration(seconds)} if you do nothing here.`,
    longest: (seconds: number) =>
      `Your session ends in ${duration(seconds)}: it has lasted the longest it may. Then, sign in again.`,
  },
  version: (version: string) => `Version ${version}`,
};
