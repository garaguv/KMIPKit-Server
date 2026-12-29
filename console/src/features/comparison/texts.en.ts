import { formats } from "#i18n";

const { count, number } = formats.en;

const keys = (some: number) => count(some, { one: "key", other: "keys" });

export const en = {
  accepted: {
    halfDone: "What the copy had half done, closed as failed",
    kind: "What it was",
    look: "What to look at",
    lookAt: {
      Attributes: "If the two do not say the same, it is different in the comparison.",
      Create: "If the backend made the key, it is unknown in the comparison.",
      Destroy:
        "The object is there. If its key is too, destroy it again if it was to be destroyed.",
      Import: "If the backend took the key, it is unknown in the comparison.",
      Replace:
        "The object is the new one, and it is whole. The old key, if it is there, is unknown in the comparison, with this label: destroy it with the tools of the backend.",
      State:
        "If the two do not say the same, it is different in the comparison. A compromise stops the key here in any case.",
    },
    next: "Now do again what was done since the copy and matters, above all each `Revoke` and each `Destroy`, and only then let the other clients in. The keys that were made since the copy are unknown in the comparison, and can be adopted.",
    serves: "The server performs what it is asked",
    title: "The catalogue was accepted",
  },
  adopt: {
    addKey: "Add a key",
    after:
      "From now on that client sees them and uses them. The dates that you know can be added to each object: how long a key was in use before is not known here.",
    all: "Every key of the backend that no object has",
    allHint:
      "Those of other programs too, if the backend is shared: the client could use them, and destroy them.",
    apply: "Adopt these keys",
    backend: "what the backend can do",
    choose: "Choose a client",
    cannot: "The backend does not list its keys now, so these cannot be adopted.",
    chosen: (some: number) => `${keys(some)}, chosen one by one`,
    clients: "the clients",
    description:
      "To adopt a key is to make an object of it in the catalogue: from then on a client uses it through KMIP. The key does not move, and nothing of it changes in the backend. First it says what it would do, and changes nothing.",
    did: (some: number, owner: string) => `${keys(some)} adopted, for ${owner}`,
    goes: "Adopting keys",
    held: {
      title: "Nothing is adopted until the catalogue is accepted",
      what: "It was restored from a copy. After it is accepted, this is how the keys that were made since the copy come back.",
    },
    keys: "Keys",
    keysHint: "By what the backend calls each, or by its label. The comparison says both.",
    known: "Of an object already",
    last: "The last adoption that was asked for here",
    lastDescription: "What was done, or what would be done, with why for each key.",
    leftOut: "Left out",
    line: "What the server says",
    lines: "Key by key",
    linesLeftOut: (some: number) =>
      `${number(some)} more are not here: the server keeps the first 1,000.`,
    listed: "Keys of the backend",
    means: (some: number, owner: string, chosen: boolean) =>
      [
        `${keys(some)} will be objects of ${owner} from then on, in every node. That client can use them, and can destroy them in the backend too.`,
        chosen
          ? "Only the keys that were asked for are adopted."
          : "No key was chosen: it is every one that no object has at that moment, those of other programs too, and those that came after this was tried.",
        "It can be stopped, and what was adopted by then stays adopted. Nothing here undoes it.",
      ].join("\n\n"),
    none: {
      description: "What it would do, and what it did, is here key by key.",
      title: "Nobody has asked for one here since the server started",
    },
    notListed: {
      description: "So nobody knows which keys it has that no object has.",
      title: "The backend does not list its keys: there is nothing to adopt",
    },
    noKey: "Add a key first: with none, it would be every key.",
    nothingChanged: "Nothing was changed.",
    ofTenant: (client: string, tenant: string) => `${client}, of the tenant ${tenant}`,
    owner: "Whose they will be",
    ownerHint: "Only that client sees them, and it can destroy them.",
    partly: "What has its line as adopted is done, and stays so.",
    question: (owner: string) => `Adopt these keys for ${owner}?`,
    soFar: (some: number) =>
      `${keys(some)} looked at when it was last asked. "Refresh" asks again.`,
    some: "Only these",
    someHint: "What a shared backend needs.",
    state: "State they will have",
    stateHint:
      "The same for all of them. The backend does not know it: say the one they really have. Those of another state go in another adoption.",
    stateOfBackend: "The backend keeps the state of its keys: each one has that.",
    states: {
      Active: "They can be used at once.",
      Deactivated: "They protect nothing new.",
      PreActive: "They are not used until somebody activates them.",
    },
    stop: "Stop",
    stopMeans: "If it is stopped, what was adopted by then stays adopted.",
    title: "Adopt keys that the backend had",
    toObjects: "The objects of that client",
    toTrail: "What the audit trail says",
    tries: "Looking at what would be adopted",
    try: "See what it would do",
    what: "the last adoption",
    which: "Which keys",
    would: (some: number) => `${keys(some)} would be adopted`,
  },
  adoption: "Keys to adopt",
  adoptsNot: "This server does not adopt yet the keys that no object has.",
  afterRestore: {
    title: "The catalogue is that of a copy, so this means something else",
    what: "Unknown is a key that was made since the copy. Gone, one that was destroyed since. Different, one whose state changed since. If the backend keeps no states, nothing shows a key that was revoked since, and once the catalogue is accepted it can be used as before.",
  },
  back: "It was gone, and the backend has its key again.",
  began: "Began",
  by: "Asked for by",
  counted: (objects: number, listed: number | null) =>
    listed === null
      ? `${count(objects, { one: "object", other: "objects" })} with a key. The backend does not list its keys.`
      : `${count(objects, { one: "object", other: "objects" })} with a key, and ${keys(listed)} in the backend.`,
  description: "Where the catalogue and the backend do not agree.",
  different: {
    names: { algorithm: "Algorithm", class: "Class", length: "Length" },
    says: (name: string, here: string | null, there: string | null) =>
      `${name}: ${here ?? "not said"} in the catalogue, ${there ?? "not said"} in the backend.`,
  },
  each: (title: string) => `${title}: the list`,
  ended: "Ended",
  gone: {
    isNot:
      "The backend does not have its key. The object does not say so yet: the server asks again before it notes it.",
    isNoted: "The backend does not have its key, and the object says so already.",
  },
  kinds: {
    back: {
      short: "They were gone, and are there again",
      title: "Back",
      todo: "Nothing: the next comparison of the server takes the mark away.",
    },
    changing: { short: "An operation was changing them", title: "Not compared" },
    different: {
      short: "They are not what the catalogue says",
      title: "Different",
      todo: "Find out who changed it in the backend.",
    },
    gone: {
      short: "The backend does not have them",
      title: "Gone",
      todo: "Look for the key in the backend. If it is lost for good, destroy the object.",
    },
    unknown: {
      short: "The backend has them, and no object does",
      title: "Unknown",
    },
  },
  label: "Label",
  last: {
    byItself: "Compared by the server itself.",
    description:
      "It does it when it starts, and then from time to time. Here it only says how many there are: which ones, in its log.",
    every: "Time between one and the next",
    failed: "The last comparison of the server did not get to its end",
    none: {
      description: "It does it when it starts, so it may be at it now.",
      title: "The server has not compared them yet",
    },
    title: "The server compares by itself",
    what: "the last comparison of the server",
  },
  leftOut: {
    title: (some: number) =>
      `${number(some)} more were found and are not here: the server keeps the first 1,000`,
    what: "The command `compare` of the server says every one.",
  },
  meanwhile: {
    different: {
      what: "The server changes nothing, because it does not know which of the two is right, and the stricter one holds: a key is used only if both allow it.",
      while: "While one is different",
    },
    gone: {
      what: "The object keeps its state, and says that its key is not there: Key Value Present, false.",
      while: "While one is gone",
    },
  },
  notStopped: "It was not stopped",
  nowThereIs: (task: string) => `${task} is under way. This can begin when it ends.`,
  object: "Object",
  objects: {
    copy: (id: string) => `Copy ${id}`,
    title: "Objects that do not agree with the backend",
    todo: "What to do",
    wrong: "What is wrong",
  },
  oneAtATime: "The server does one of the two at a time",
  parts: "Parts of the comparison",
  restored: {
    accept: "Accept this catalogue",
    compared:
      "It was compared with the backend since then. Look at what is different before you accept it.",
    mayNot:
      "To accept it takes a client that may change things in the console (`console: change`, and `console.allow_changes` in the server), or the command `restored accept` of the server.",
    means:
      "The server will perform what it is asked with this catalogue, in every node. It cannot be undone.\n\nWhat the copy had half done is closed as failed, and the backend is told nothing. The tickets of `Login` that the copy had end.\n\nWhat was done since the copy is not in it: a key that was revoked since may be used again, and a user made by KMIP that was destroyed gets in again. So before you let the clients in, do each `Revoke` and each `Destroy` again. The audit trail that was sent out has them.\n\nThe server of the catalogue that was lost has to be stopped, or without its way into the backend: with the two alive, what a client destroys in one is destroyed for both.",
    notCompared:
      "First compare it with the backend, to the end. Without that it cannot be accepted.",
    question: "Accept the catalogue of the copy?",
    title:
      "The catalogue was restored from a copy, and the server performs nothing until it is accepted",
  },
  run: {
    asked: "The one that was asked for here",
    begin: "Compare now",
    by: (who: string) => `Asked for here by ${who}.`,
    description:
      "To see which they are, ask for a comparison here: it asks the backend about each key, one at a time, and changes nothing. With many keys it takes long.",
    does: "It asks the backend about each key, one at a time, and changes nothing.",
    failed: "It did not get to its end",
    goes: "Comparing",
    none: {
      description: "With one, each difference is here, with what it means and what to do.",
      title: "Nobody has asked for one here since the server started",
    },
    notBegun: "The comparison did not begin",
    nothing: "It found no difference.",
    nothingBut: (some: number) =>
      `It found no difference in what it compared. ${count(some, { one: "object was", other: "objects were" })} not compared, because an operation was changing them.`,
    notWhole: "What it had found until then is below, and there may be more.",
    others:
      "The last comparison that somebody asked for in this console, with each difference. To look at it leaves a line in the audit trail.",
    soFar: (some: number) =>
      `${count(some, { one: "difference", other: "differences" })} when it was last asked. "Refresh" asks again.`,
    stop: "Stop",
    stopped: "It was stopped before its end",
    title: "Each difference",
    what: "the last comparison that was asked for here",
  },
  title: "Comparison",
  unknown: {
    adopt: "Adopt",
    id: "What the backend calls it",
    key: (name: string, algorithm: string | null, length: number, curve: string | null) =>
      [name, algorithm, curve, count(length, { one: "bit", other: "bits" })]
        .filter((it) => it !== null)
        .join(", "),
    mayLeave: "It may leave",
    means:
      "The backend has them and no object does: they are of somebody else, or were left there. A backend that other programs use always has some.",
    neverLeaves: "It never leaves",
    notKnown: "Not known",
    notListed: "The backend does not list its keys",
    state: (name: string) => `${name} in the backend`,
    one: "Key",
    title: "Keys that no object has",
    todo: "If nobody uses one, destroy it with the tools of the backend. If a client of this server is to use it, adopt it.",
    what: "What it is",
    whose: {
      object_with_another_key: "An object with another key has its label",
      object_without_key: "An object with no key has its label",
    },
  },
  verdict: {
    agree: "The catalogue and the backend agree",
    differ: "The catalogue and the backend do not agree",
    onlyUnknown: "Every key of the catalogue is right, and the backend has others",
  },
  wait: 'How it went will be here when it ends. "Refresh" says what there is so far, and leaves a line in the audit trail.',
  who: (client: string, user: string) => `${user}, of ${client}`,
};
