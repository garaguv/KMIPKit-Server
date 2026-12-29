import { formats } from "#i18n";

const { count, number } = formats.en;

const settings = { one: "setting", other: "settings" };

export const en = {
  byHand: {
    close: "Close",
    diff: "What changes in the file",
    secret:
      "Where it says `<secret>` goes the new one, which is not shown here. That of a password is what `kmipkit-server hash-password` writes.",
    then: "Make this change in that file, or commit it where the file is kept if it is kept in Git and brought from there. When the file has it, “Read the file again” takes it.",
    title: "The server may not write its file",
    where: "The file",
  },
  changedHere: {
    file: (value: string) => `The file says: ${value}`,
    label: "Not saved",
  },
  changes: (things: number) =>
    `${count(Math.max(things, 1), { one: "change", other: "changes" })} not saved`,
  check: {
    begin: "Check what the file says",
    notChecked: "It was not checked",
    notValid: "What the file says is not valid",
    valid: (isPart: boolean): string =>
      isPart ? "What was checked of the file is valid" : "What the file says is valid",
  },
  confirm: {
    apply: "Write it in the file",
    dangers: "It can shut somebody out, or stop the server from starting",
    diff: "What changes in the file",
    fine: "The change is valid. This is what it does.",
    how: { added: "is put in", changed: "is changed", removed: "is taken out" },
    nothing: "Nothing changes in the file: it says this already.",
    notApplied: "The server did not write the file.",
    stays: "The file there was stays beside it, with `.before` at the end of its name.",
    title: "Write this change in the file?",
    unchecked: "Not checked, because this client may only look",
    warnings: (things: number) =>
      `${count(things, { one: "thing", other: "things" })} the server warns of`,
    whenReadAgain: "At once, because the server reads the file again when it writes it",
    whenRestart: "When the server starts again",
  },
  dangers: {
    address:
      "Whoever comes in by the address there was has to be told the new one, and the server does not start if it cannot listen there.",
    another:
      "What tells it from the rest is another: a certificate that was good for this stops being it.",
    file: "If the new file is not there, or is not the right one, the server does not start or refuses who should get in.",
    gone: (name: string) => (name === "" ? "It is taken out." : `“${name}” is taken out.`),
    off: "It is turned off: whoever used it no longer can.",
    yourself: (name: string) =>
      `“${name}” is the client you are signed in with: you may lose the console with this change.`,
  },
  default: {
    holds: (value: string) => `Not written: its default holds, ${value}.`,
    missing: "Not written, and the file is not valid without it.",
    none: "Not written.",
    other: (value: string) => `Its default is ${value}.`,
    marked: "* The file is not valid without it.",
    required: "The file is not valid without it.",
    same: "It is the default.",
    unwritten: (what: string) => `Not written: ${what}`,
    without: (what: string) => `Without it: ${what}`,
  },
  description: "Every setting of the server: what it does, its value and its default.",
  difference: {
    here: "Here",
    newSecret: "another one, which is not shown",
    open: "See the difference",
    title: "What is changed here and not saved",
  },
  discard: {
    confirm: "Discard",
    label: "Discard the changes",
    lost: "What was changed here and not saved is lost. The file stays as it is.",
    title: "Discard the changes?",
  },
  effect: {
    ofAll: {
      read_again: "What is changed here needs no restart.",
      restart: "What is changed here needs a restart.",
    },
    ofOne: { read_again: "It needs no restart.", restart: "It needs a restart." },
  },
  file: {
    changed: {
      does: "The server goes on with what it read. To change something here the file has to be read again first: what was written here is kept where it still fits.",
      title: "Somebody has written in the file since it was read",
    },
    lab: {
      does: "It makes a part of its configuration by itself and does not read it again, so nothing can be changed from here.",
      title: "This server is a lab, and has no file of its own",
    },
    readAt: "Read",
    refused: {
      another: "The file is another now than the one that was refused.",
      still: "The file is still the one that was refused.",
      title: "The file was refused when it was read again, and the server goes on with what it had",
    },
    same: "The server runs with what its file says",
    waits: {
      caption: "What waits for a restart",
      does: "The file says one thing and the server runs with another until it starts again.",
      file: "The file says",
      now: "The server runs with",
      setting: "Setting",
      title: (things: number) =>
        count(things, {
          one: "setting of the file waits for a restart",
          other: "settings of the file wait for a restart",
        }),
    },
  },
  groups: "Groups of settings",
  leaveOut: (name: string) => `Take out ${name}`,
  limits: {
    atLeast: (least: string) => `At least ${least}.`,
    between: (least: string, most: string) => `From ${least} to ${most}.`,
    bytes: (most: string) => `${most} at most.`,
    ipAddress: "An IP address, and not a name.",
    items: (least: number) =>
      `It needs ${count(least, { one: "item", other: "items" })} or more if it is written.`,
    oneOf: (values: string) => `One of ${values}.`,
    pattern: (pattern: string) => `Written as ${pattern}`,
    private: "The server refuses the file if others than its owner can open it.",
    wholePath: "A path that starts at the root.",
  },
  fromHere: "To change the file from here:",
  list: {
    add: (name: string) => `Add to ${name}`,
    remove: (name: string) => `Take out of ${name}`,
    removed:
      "It goes with all that it has inside, once the change is written. Until then it can be discarded.",
  },
  look: "To change something, the client needs `console: change` and the server `console.allow_changes: true`.",
  marks: {
    changed: (things: number) => `${number(things)} changed`,
    has: (things: number) => count(things, { one: "entry", other: "entries" }),
    set: (things: number) => `${number(things)} not default`,
    waits: (things: number) => count(things, { one: "waits", other: "wait" }),
  },
  moved: {
    kept: "The file changed while this was being written. What was changed here is kept, on what the file says now: look at it before it is checked again.",
    lost: "The file changed in the same places, and there it has what the file says now:",
    title: "This starts again from what the file is now",
  },
  needs: {
    label: "Something is missing",
    what: (what: string) => `It needs ${what}, which is not written.`,
  },
  noSetting: {
    description: "The settings of the server would be here.",
    title: "The server describes no setting",
  },
  nothingChanged: "Nothing is changed.",
  nowhere: {
    does: "It may have been taken out of the file, or be of another plugin.",
    title: (place: string) => `There is no ${place} in this configuration`,
  },
  off: "Off",
  ofAnother:
    "This was set for something else, such as another plugin, and it is not shown: take it out to write what goes here.",
  on: "On",
  page: (page: string) => `Explained in ${page}`,
  readAgain: {
    confirm: "Read it again",
    does: "The server takes from the file the clients, what each may do, their users and the denied certificates, and what else does not wait for a restart. The connections of a certificate that is no longer of the same client are closed.",
    done: "The file was read again",
    label: "Read the file again",
    node: "It is of this node alone: with several, each reads its own file. If the file is not valid nothing changes.",
    title: "Read the file again?",
  },
  search: {
    caption: (found: number, shown: number) =>
      found === shown
        ? count(found, { one: "setting has it", other: "settings have it" })
        : `${count(found, { one: "setting has it", other: "settings have it" })}: these are the first ${shown}`,
    captionSet: (found: number) => `${count(found, settings)} not at the default`,
    label: "Find a setting",
    none: {
      description: "Every word has to be in the setting. Fewer words find more.",
      title: "No setting has that",
    },
    of: "Of",
    onlySet: "Only what is not the default",
    otherwise: "Its default",
    setting: "Setting",
    value: "Its value",
  },
  secret: "a secret, which is not shown",
  settings: "the description of the settings",
  stray: "The server does not describe this setting: it stays in the file as it is.",
  submit: "Check the change",
  title: "Configuration",
  unknownKind: "This console does not know this kind of setting: it is changed in the file.",
  unwritten: {
    defaults: "It is not in the file, and this is what holds:",
    off: "It is off: nothing of it is in the file. Turned on with nothing else, this is what would hold:",
  },
  values: {
    empty: "none",
    no: "No",
    unwritten: "Not written",
    written: "Written",
    yes: "Yes",
  },
  waits: {
    file: (value: string) => `The file says: ${value}`,
    label: "Waits for a restart",
    now: (value: string) => `The server runs with: ${value}`,
  },
  warning: "Before changing it",
  what: "the configuration",
  written: {
    done: "The change is in the file",
    waits: (things: number) => `${count(things, settings)} of it waiting for a restart.`,
  },
};
