export const en = {
  address: "Connects to PostgreSQL from",
  counted:
    "These are the ones PostgreSQL sees connected. A machine that vanished is here for 40 seconds more, and so is kmipkit-server audit verify while it runs.",
  description: "The servers that are one, and how each of them is.",
  here: "This one",
  how: "How it is",
  itsConsole: "Only its own console says it",
  node: "Node",
  nodes: "the nodes",
  none: {
    description:
      "This one at least should be here. If it connects to PostgreSQL through a pooler, the nodes cannot know of each other: each needs a connection of its own.",
    title: "PostgreSQL sees no node",
  },
  several: {
    description:
      "A client that is taken out of the file, or a certificate that is denied, still gets in through every node that has not read it again. Look at the console of each.",
    title: "Each node reads its configuration file by itself",
  },
  since: "Connected since",
  socket: "A Unix socket, in the same machine",
  title: "Nodes",
  unknown: "Not known now",
};
