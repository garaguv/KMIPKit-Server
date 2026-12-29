import { formats } from "#i18n";

const { number } = formats.en;

export const en = {
  calls: {
    atOnce: (most: number) => `of ${number(most)} at once`,
    description: "What the server asks of the plugin, when this was asked for.",
    metrics: "See how many there were, and how long they took",
    running: "Being answered",
    timeout: "The longest each may take",
    timeoutHint: "Then it fails, with no answer",
    title: "The calls",
    turn: "Until another ends",
    waiting: "Waiting for their turn",
  },
  can: {
    description: "What the plugin says of itself, with the limits of the server applied.",
    destroy: "Destroying",
    finding: "What the backend knows of them",
    keeps: "Attributes it keeps",
    keepsMeans:
      "The backend applies them by itself: the server tells it of each change before it writes it.",
    keys: "The keys",
    labels: "Labels",
    largest: "The largest message",
    listing: "Listing",
    none: "None",
    protection: "Protection",
    protectionMeans: "How the keys are protected, as the Protection Storage Mask of KMIP says it.",
    storage: "Where the keys are",
    talking: "How the server speaks with it",
    title: "What it can do",
    understands: "Features it understands",
    understandsMeans:
      "What was added to the contract and cannot be ignored safely. The server does not send what is not here.",
  },
  description: "The plugin through which the server reaches the keys.",
  health: {
    degraded: "The backend works, and says that something is wrong",
    down: "The backend does not answer",
    ok: "The backend works",
    settling: "The backend is back, and is not used yet",
  },
  journal: "See the journal",
  kmip: {
    description:
      "With this plugin and this configuration. What a client may ask for of it is in its permissions.",
    each: "Each operation, and in which versions of KMIP",
    objects: "Types of object",
    operation: "Operation",
    operations: "Operations that the server does, whoever asks",
    title: "What the server does in KMIP",
    versions: "Versions of KMIP",
  },
  loaded: {
    caption: "Each library, with the SHA-256 of its file",
    description: "The ones the plugin says it has loaded.",
    path: "File",
    sha256: "SHA-256",
    title: "Libraries of others",
  },
  means: {
    down: "What needs a key fails, and the server answers what the catalogue knows.",
    settling: "The server first settles what was left half done.",
  },
  plugin: {
    apart: (user: number) => `In a process of its own, of the user ${user}`,
    contract: "Versions of the contract",
    inside: "Inside the server",
    name: "Name",
    title: "The plugin",
    vendor: "Vendor",
    version: "Version",
    what: "the plugin",
    where: "Where it runs",
  },
  profiles: {
    caption: "Each profile, with its version",
    description:
      "Those of OASIS that Query says, with this plugin and this configuration. The server finds it of itself: it is no certification.",
    name: "Profile",
    none: {
      description:
        "Each of them asks for TLS 1.3 alone, with two cipher suites, and for operations that not every plugin has. That TLS is not the default, because a client that speaks only TLS 1.2 could not come in.",
      setting: "See the version of TLS",
      title: "The server announces no profile",
    },
    title: "Profiles of KMIP",
    version: "Version of KMIP",
    what: "the profiles",
  },
  supports: {
    any: "Any, or it is not about a key",
    call: "What it does",
    caption: "Each call, with the keys that it takes",
    description:
      "The calls of the contract that it answers, and with which keys. The sizes are in bits, and none written is any.",
    keys: "With which keys",
    none: "None but those that every plugin answers.",
    title: "Its calls",
  },
  through: (name: string, version: string) =>
    `The server uses it through the plugin ${name} ${version}.`,
  title: "Backend",
};
