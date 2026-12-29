import { formats } from "#i18n";

const { count, dateTime, number } = formats.en;

export const en = {
  any: "Any",
  chain: "The chain",
  check: {
    began: "Began",
    begin: "Check the whole chain",
    broken: {
      title: "The chain is broken",
      what: "It stopped at the first line that does not fit. That line was changed, taken out, put in or moved, or the server did not write it. A broken chain is not repaired: the server goes on after it, and the check finds the same line again. Before anything else, keep a copy of the database and of the files where the lines are sent.",
    },
    by: "Asked for by",
    description:
      "Each line has in its hash that of the one before, so one that is changed, taken out, put in or moved does not fit. The check reads them all and changes nothing.",
    ended: "Ended",
    fits: "The whole chain fits",
    goes: "Checking the chain",
    last: "This check",
    limits: {
      description:
        "The server says this of itself. A chain whose end was cut may fit here, and the command audit verify sees it from outside.",
      title: "What this check does not see",
      why: "It does not compare the chain with what was sent out: if somebody cut the end and corrected where it ends, what is left fits here. Whoever has to know it from outside runs the command `audit verify` of the server, with the files where the lines were sent.\n\nNothing shows a line that was taken out of the database before it got its place, in about its first second.",
    },
    lines: "Lines read",
    never: {
      description: '"Check the whole chain" reads all of it, and says whether it fits.',
      title: "Nobody has checked it here since the server started",
    },
    notBegun: "The check did not begin",
    place: "Place where the chain ended when it began",
    soFar: (lines: number, all: number | null) =>
      all === null
        ? `${count(lines, { one: "line", other: "lines" })} read when it was last asked. "Refresh" asks again.`
        : `${number(lines)} of ${count(all, { one: "line", other: "lines" })} when it was last asked. "Refresh" asks again.`,
    title: "Is the chain whole?",
    unread: {
      title: "It could not be read to the end",
      what: "Nobody knows whether the chain fits. Check it again when what stopped it is mended.",
    },
    wait: 'How it went will be here when it ends. "Refresh" says how far it is, and leaves a line in the trail.',
    what: "the last check of the chain",
    who: (client: string, user: string) => `${user}, of ${client}`,
  },
  cost: 'The newest first. A filter is the whole text, letter by letter. The server looks through 100,000 lines at most each time: for something rare press "Show more", or give a date in "Since", where it stops.',
  description: "Who asked for what, when, and how it ended.",
  end: {
    description: "The last line that has its place in the chain, and where the lines are sent.",
    failing: "The lines wait in the catalogue",
    goesOn: "The server goes on",
    ifNotTaken: "If they cannot be sent",
    key: "Key of the hashes",
    lines: (lines: number) => count(lines, { one: "line", other: "lines" }),
    none: {
      description: "Each line gets its place about a second after it is written.",
      title: "No line has its place in the chain yet",
    },
    place: "Last place",
    refuses: (time: string) =>
      `After ${time}, the server performs nothing until they are sent again`,
    sent: "They are sent to",
    sentUpTo: (upTo: number, last: number) =>
      upTo >= last ? "All of them" : `Up to place ${number(upTo)}, of ${number(last)}`,
    stops: "The server performs nothing, because of the audit trail",
    title: "Where it ends",
    upTo: "Sent so far",
    waiting: "Waiting for their place",
    what: "the end of the chain",
    writeDown:
      "Write the last place and its hash down somewhere else. The next time, the line at that place has to have that hash. It is the least that shows whether the chain was cut or made again.",
  },
  filters: {
    client: "Client",
    from: "Since",
    object: "Object",
    operation: "Operation",
    request: "Request",
    tenant: "Tenant",
    result: "How it ended",
    to: "Before",
    user: "User",
  },
  hash: "Hash of the chain there",
  line: {
    at: "When",
    client: "Client",
    door: "Door it came by",
    hash: "Hash of the chain at its place",
    intention:
      "Nothing: it was written before the backend was called. How it ended is in another line of the same request.",
    lineHash: "Hash of the line",
    nobody: "It is not a user of the client. The name that was sent is not written.",
    number: "Number in the catalogue",
    object: "Object",
    ofRequest: "All the lines of this request",
    operation: "Operation",
    outcome: "What it says of how it ended",
    place: "Place in the chain",
    request: "Request",
    server: "None: the server did it by itself",
    tenant: "Tenant",
    user: "User",
    waits: "It waits for it, about a second",
  },
  lines: {
    lookedAt: (lines: number, backTo: string | null) => {
      const looked = `Looked at ${count(lines, { one: "line", other: "lines" })}`;
      return backTo === null ? `${looked}.` : `${looked}, back to ${dateTime(backTo)}.`;
    },
    none: {
      description:
        'The server looked at the whole trail, or as far back as the date in "Since". A filter has to be the whole text, letter by letter.',
      title: "There is no line like that",
    },
    noneYet: 'None yet among the lines that were looked at. "Show more" goes on further back.',
    title: "Lines",
    what: "the audit trail",
    who: (client: string | null, user: string | null, door: string | null) => {
      if (client === null) return "The server by itself";
      const somebody = user === null ? client : `${user}, of ${client}`;
      return door === null ? somebody : `${somebody}, by ${door}`;
    },
  },
  operationHint: "As the trail writes it: Get Attributes, journal: Create, console: getObject.",
  parts: "Parts of the audit trail",
  title: "Audit trail",
  withKey:
    "The hashes have a key, which is in a file of the server: with the database alone nobody can make the chain again.",
  withoutKey:
    "The hashes have no key: whoever can write in the database can make the whole chain again, and it would fit.",
};
