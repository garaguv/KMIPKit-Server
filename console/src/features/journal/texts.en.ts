import { formats } from "#i18n";

const { count, duration } = formats.en;

const operations = (open: number) => count(open, { one: "operation is", other: "operations are" });

export const en = {
  backend: "Go to the backend",
  comparison: "Go to the comparison",
  description:
    "What changes in the backend and in the catalogue at once, from when it begins until both say the same.",
  ended:
    "What ended is not kept here. How it ended is in the audit trail, as `journal: Create` and the like. What the server could not settle is an error in its log, and a key that it left shows in the comparison, if the backend lists its keys.",
  entry: {
    attempts: "Attempts that did not settle it",
    due: "Nobody else looks at it until",
    label: "Label of its key in the backend",
    notYet:
      "The server has not had to look at it. A request may be at it now, or it was cut a moment ago.",
    number: "Number in the journal",
    object: "Object",
    opened: "Began",
    operator: "What to do",
    server: "What the server does with it",
    tenant: "Tenant",
    trail: "What the audit trail says of this object: who asked for it, among others",
    why: "Why it is not settled",
  },
  first: "Not looked at yet",
  how: "How it ends",
  kinds: {
    Attributes: {
      operator:
        "Wait. If it ends as failed nothing changed, and the client asks for the change again.",
      server: "It asks the backend what the key has now, and writes that in the catalogue.",
    },
    Create: {
      operator:
        "Wait. The client that was told that it failed asks again, and gets another object. If it goes on for long with the same reason, look at the backend.",
      server:
        "It looks for the key in the backend by its label and destroys it: a creation that was not answered is undone, and never repeated. If the key is not there it goes on looking for some time (`journal.look_for_seconds`), and then ends it as failed.",
    },
    Destroy: {
      operator:
        "Wait. If the backend refuses for good, it ends as failed and the object keeps its key: destroy it again when the backend lets it.",
      server: "It finishes it: the client asked to destroy the key, whatever it was told.",
    },
    Import: {
      operator:
        "Wait. The client that was told that it failed has the key, and brings it again. If it goes on for long with the same reason, look at the backend.",
      server:
        "It looks for the key in the backend by its label and destroys it, as with one that was being created: it is never repeated. An object that was going to be replaced is as it was.",
    },
    Replace: {
      operator:
        "Wait. The new object is whole and can be used. If the backend keeps no labels, the old key may stay there: the comparison shows it as unknown.",
      server: "It destroys the old key in the backend, by its label.",
    },
    State: {
      operator:
        "Wait. If it ends as failed, compare the catalogue with the backend: it says whether the two have another state.",
      server:
        "It asks the backend for the state of the key, and writes that one in the catalogue. A compromise is the other way: the catalogue has it already, nobody uses the key, and the server tells the backend until it hears.",
    },
  },
  late: {
    title: (open: number, seconds: number) =>
      `${operations(open)} half done, and that is too long: ${duration(seconds)}`,
    what: "Something keeps the server from settling it. Each line says why when it is opened.",
  },
  none: {
    description:
      "Here is an operation while it changes the backend and the catalogue, and one that was cut in between until the server settles it. There is nothing to do.",
    title: "Nothing is half done",
  },
  normal: {
    title: (open: number, seconds: number) =>
      `${operations(open)} half done, for ${duration(seconds)} at most`,
    what: "That is normal: the server settles it by itself, and there is nothing to do.",
  },
  rule: "The server settles all this by itself, every few seconds, and nobody can do it by hand: an operation that was not answered as done is undone if it made a key, and finished if it destroyed one. Meanwhile another operation on the same object waits, and fails if it waits too long.",
  settled: {
    title: "Nothing was half done the last time the server counted",
    what: "The list is of when it was asked for. “Refresh” asks for it again.",
  },
  stopped: {
    down: {
      title: "The backend is down, and nothing here is settled until it answers",
      what: "What there is to do is to bring the backend back. The server settles this by itself then, before it uses the backend for anything else.",
    },
    restored: {
      title: "The catalogue was restored from a copy, and nothing here is settled",
      what: "This is what the copy had half done. It ended long ago, and the catalogue does not know how. When the catalogue is accepted, all of it is closed as failed and the backend is told nothing.",
    },
    settling: {
      title: "The backend is back, and the server is settling this now",
      what: "Requests wait until it is done.",
    },
  },
  title: "Journal",
  tried: (times: number) => `Tried ${count(times, { one: "time", other: "times" })}`,
  what: "the journal",
};
