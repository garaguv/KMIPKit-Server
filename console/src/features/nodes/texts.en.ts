import { formats } from "#i18n";

const { count } = formats.en;

export const en = {
  address: "Connects to PostgreSQL from",
  alone: "PostgreSQL sees no other.",
  counted:
    "These are the ones PostgreSQL sees connected. A machine that vanished is here for 40 seconds more, and so is kmipkit-server audit verify while it runs.",
  description: "The servers that work as one, over the same catalogue.",
  here: "This one",
  how: {
    degraded: "This node is serving, and something is wrong",
    not_serving: "This node is not serving",
    serving: "This node is serving",
    unknown: "How this node is, is not known now",
  },
  node: "Node",
  nodes: "the nodes",
  none: {
    description:
      "This one at least should be here. If it connects to PostgreSQL through a pooler, the nodes cannot know of each other: each needs a connection of its own.",
    title: "PostgreSQL sees no node",
  },
  others: (more: number) =>
    `PostgreSQL sees ${count(more, { one: "other", other: "others" })}. How each is, only its own console says.`,
  several: {
    description:
      "A client that is taken out of the file, or a certificate that is denied, still gets in through every node that has not read it again. Look at the console of each.",
    title: "Each node reads its configuration file by itself",
  },
  since: "Connected since",
  socket: "A Unix socket, in the same machine",
  title: "Nodes",
  why: "See what is wrong",
};
