import { formats } from "#i18n";

const { count, duration, exact, number } = formats.en;

/** The few texts that the components have of their own, by component. The rest comes in their properties. */
export const en = {
  appShell: {
    menu: "Menu",
    screens: "Screens",
    skip: "Skip to the content",
  },
  blockList: {
    noName: (at: number) => `With no name (${number(at)})`,
    /** `what` is the button that was pressed: "Remove the client". */
    remove: (what: string, name: string) => (name === "" ? `${what}?` : `${what} ${name}?`),
  },
  breadcrumbs: "Where this page is",
  bytesInput: {
    form: "Written as",
    forms: { base64: "Base64", hexadecimal: "Hexadecimal", text: "Text" },
    wrong: {
      base64: "It is not Base64.",
      hexadecimal: "Only hexadecimal digits, two for each byte.",
      text: "It is not a text.",
    },
    written: (form: string) => `The bytes: ${form}`,
  },
  cellFilter: {
    /** `what` is a column and its value: "State: Active". */
    only: (what: string) => `Only ${what}`,
    without: (what: string) => `Without ${what}`,
  },
  checkboxGroup: {
    chosen: (chosen: number, all: number) => `${number(chosen)} chosen of ${number(all)}`,
  },
  close: "Close",
  code: "Text",
  confirmDialog: {
    cancel: "Cancel",
    /** After it was closed. `title` is the question that was asked. */
    failed: (title: string, why: string) => `${title} It was not done: ${why}`,
    type: (name: string) => `Type ${name} to go on`,
    typeEnd: (end: string) => `Type ${end}, the end of its identifier, to go on`,
  },
  copyButton: {
    copied: "Copied",
    refused: "It was not copied: the browser does not let the page. Select it and copy it by hand.",
  },
  /** `what` has its article: "the objects". */
  dataView: {
    failed: (what: string) => `Could not load ${what}`,
    loading: (what: string) => `Loading ${what}`,
    old: (what: string) => `Could not load ${what} again: this is what there was before`,
  },
  dateTimeInput: {
    before: "It is before the other end: nothing is between them.",
    is: (when: string) => `It is ${when}.`,
  },
  diff: {
    added: (line: number) => `Line ${number(line)} is put in: `,
    copy: "Copy the change",
    removed: (line: number) => `Line ${number(line)} is taken out: `,
  },
  disclosure: {
    wrong: (things: number) =>
      count(things, { one: "thing to mend inside", other: "things to mend inside" }),
  },
  errorState: { code: "Code:", tryAgain: "Try again" },
  filterBar: {
    add: "Add a filter",
    applied: (by: readonly string[]) => (by.length === 0 ? "" : `Filtered by ${by.join("; ")}.`),
    apply: "Apply",
    cannotBe: (most: number, longest: number) =>
      `There may be ${number(most)} at most, each of ${number(longest)} characters or fewer, and a number has only digits.`,
    choose: "Choose one",
    clear: "Take all away",
    edit: "Change the filter",
    empty: "Empty the search",
    exclude: "Exclude it",
    field: "What is looked at",
    /** The words are those of the language of the bar, which are the same in every language. */
    how: 'All of it has to be so, with no parentheses nor "or". Several values, with a comma: state: Active, Deactivated. Also: not owner: app, length >= 256.',
    include: "Include it",
    isOff: (filter: string) => `${filter} (off)`,
    label: "Filters",
    missing: "Something has to be chosen.",
    next: "What may come next",
    oneInEach: "One in each line. Any of them will do.",
    placeholder: (what: string) =>
      `Look for a part of ${what}, or: state: Active and type: SymmetricKey`,
    query: "Search",
    /** How something is written that is not a word of the language. */
    quoted: '"…"',
    remove: "Take it away",
    says: {
      after: (field: string, [value]: readonly string[]) => `${field}: from ${value ?? ""} on`,
      at_least: (field: string, [value]: readonly string[]) => `${field}: ${value ?? ""} or more`,
      before: (field: string, [value]: readonly string[]) => `${field}: before ${value ?? ""}`,
      contains: (field: string, values: readonly string[]) => `${field} has ${values.join(" or ")}`,
      does_not_contain: (field: string, values: readonly string[]) =>
        `${field} does not have ${values.join(" or ")}`,
      does_not_exist: (field: string) => `${field}: there is none`,
      exists: (field: string) => `${field}: there is one`,
      is: (field: string, values: readonly string[]) => `${field}: ${values.join(" or ")}`,
      is_not: (field: string, values: readonly string[]) => `${field}: not ${values.join(" or ")}`,
      less: (field: string, [value]: readonly string[]) => `${field}: less than ${value ?? ""}`,
    },
    signs: {
      ":": "It is this, or has it in any part",
      "<=": "This or less",
      "=": "It is this, whole",
      ">=": "This or more",
    },
    turnOff: "Leave it without effect",
    turnOn: "Make it count again",
    unread: {
      field: (what: string, quoted: string) =>
        `There is no field ${what}. If it is a part of a name, write it as ${quoted}.`,
      no_value: (what: string) => `After ${what} a value is missing.`,
      or: () =>
        'There is no "or" between two fields. Several values of one go with a comma: state: Active, Deactivated.',
      parenthesis: (_: string, quoted: string) =>
        `There are no parentheses. If it is a part of a name, write it as ${quoted}.`,
      quote: (what: string) => `The quotes of ${what} are not closed.`,
      sign: (what: string, quoted: string) =>
        `${what} makes no sense there. If it is a part of a name, write it as ${quoted}.`,
      too_long: () => "It is too long: 256 characters at most.",
      too_many: () => "There are too many things: 16 filters at most, with 32 values.",
      value: (what: string) => `${what} is no value of that field.`,
    },
    value: "Value",
    values: "Values",
    way: "How it is compared",
    ways: {
      after: "is from then on",
      at_least: "is this or more",
      before: "is before",
      contains: "contains",
      does_not_contain: "does not contain",
      does_not_exist: "does not exist",
      exists: "exists",
      is: "is",
      is_none_of: "is none of",
      is_not: "is not",
      is_one_of: "is one of",
      less: "is less than",
    },
  },
  filters: {
    applied: (by: string[]) => `Filtered by ${by.join(", ")}.`,
    clear: "Clear the filters",
    label: "Filters",
    more: (inUse: number) =>
      inUse === 0 ? "More filters" : `More filters: ${number(inUse)} in use`,
    remove: (filter: string) => `Take away ${filter}`,
    submit: "Search",
  },
  fingerprintInput: { open: "Take it from a file" },
  form: {
    errors: (things: number) => count(things, { one: "thing to mend", other: "things to mend" }),
    leave: {
      confirm: "Leave",
      lost: "What was changed here has not been saved, and is lost.",
      title: "Leave without saving?",
    },
    missing: "It is needed, and there is nothing.",
    warnings: (things: number) => count(things, { one: "warning", other: "warnings" }),
  },
  identifier: { copy: (text: string) => `Copy ${text}` },
  itemList: {
    down: (item: string) => `Move down: ${item}`,
    item: (list: string, at: number) => `${list}, ${number(at)}`,
    remove: (item: string) => `Remove: ${item}`,
    up: (item: string) => `Move up: ${item}`,
  },
  jsonTree: {
    copy: (label: string) => `Copy: ${label}`,
    cut: (letters: number) =>
      `… cut: it has ${count(letters, { one: "letter", other: "letters" })}`,
    empty: "empty",
    inside: (parts: number) => `${number(parts)} inside`,
    secret: "not shown nor copied: it may be a key, or what a key protects",
  },
  jump: {
    first: (label: string) => `Enter goes to: ${label}`,
    keys: "Ctrl K",
    label: "Go to",
    none: "Nothing has that.",
  },
  kmipFields: {
    add: (tag: string) => `Add: ${tag}`,
    addAttribute: "Add an attribute",
    attribute: "Which attribute",
    choose: "Choose one",
    form: "Given as",
    leftOut: "Left out",
    no: "No",
    number: "Its number in hexadecimal: 0x80000001.",
    object: (types: string[]) =>
      `What goes here depends on the ObjectType, which has to be one of these: ${types.join(", ")}.`,
    pem: "From a file or a text in PEM",
    pemFills: "What it has goes to the fields under it, and can be changed there.",
    remove: (tag: string) => `Remove: ${tag}`,
    removed: "What is written in it is lost.",
    yes: "Yes",
  },
  language: "Language",
  languageNow: (name: string) => `Language: ${name}`,
  lineChart: {
    value: "Value",
    values: "The values",
    waiting: "The line begins with the second value.",
    when: "When",
  },
  /** How full something is, where the colour says it. */
  meter: { danger: "Nearly full", warning: "Filling up" },
  listFoot: {
    all: (shown: number) => `${number(shown)} in all.`,
    failed: "The next ones did not come",
    more: "Show more",
    shown: (shown: number, found?: { count: number; or_more: boolean }) =>
      found === undefined
        ? `${number(shown)} shown.`
        : `${number(shown)} shown, of ${number(found.count)}${found.or_more ? " or more" : ""}.`,
  },
  live: {
    goOn: "Update it by itself again",
    pause: "Stop updating it by itself",
    states: {
      failing: "The server does not answer: it is asked less often.",
      long: "With more than 200 on the page it is not updated by itself.",
      paused: "Stopped.",
    },
    updated: (seconds: number) => `Updated ${duration(seconds)} ago`,
  },
  messages: "Messages",
  /** In the place of what there is none of. */
  nothing: "None",
  notTaken: (what: string) =>
    `The address asks for something that this page does not take, and it is left out: ${what}`,
  noWayBack: {
    activates: "The object is activated at once, and does not go back to not being active.",
    deactivates:
      "The object is deactivated at once: it neither encrypts nor signs any more, and does not become active again.",
    fixed: "Once it is written nobody changes it nor takes it out.",
    limits:
      "When the limit is spent the key protects nothing more. Its total is not changed once the key is used.",
    notExtractable: "From then on the server gives the key to nobody, and it does not go back.",
    sensitive:
      "From then on the key does not leave the server in the clear, and it does not go back.",
    stops:
      "From now on the key neither encrypts nor signs, and in KMIP 3.0 it is deactivated. It does not go back.",
  },
  numberInput: {
    atLeast: (least: string) => `At least ${least}.`,
    atMost: (most: string) => `At most ${most}.`,
    between: (least: string, most: string) => `From ${least} to ${most}.`,
    digits: "Only digits: it is a whole number.",
    otherwise: (value: string) => `If it is empty, ${value}.`,
    tooLarge: "It is too large a number.",
    unitOf: (label: string) => `Unit of: ${label}`,
    units: {
      byte: "bytes",
      day: "days",
      gibibyte: "GiB",
      hour: "hours",
      kibibyte: "KiB",
      mebibyte: "MiB",
      minute: "minutes",
      one: "",
      second: "seconds",
    },
  },
  objectTable: {
    elsewhere: "Not in the list of objects",
    keyGone: "Without its key",
    made: "Made",
    name: "Name",
    owner: "Owner",
    state: "State",
    type: "Type",
    unknown: "Not known yet",
  },
  panes: { choose: "Choose one" },
  pemInput: {
    another: "Choose another",
    failed: "The browser could not read the file.",
    none: "There is no certificate and no key in it. A PEM goes whole, from BEGIN to END.",
    notCertificate: "It says that it is a certificate, and it is not.",
    open: "Open a file",
    /** The names are those of a PEM: `PRIVATE KEY`. */
    other: (label: string, wanted: string) =>
      `It is a ${label}, and what goes here is a ${wanted}.`,
    serialNumber: "Serial number",
    several: (things: number) => `It has ${number(things)}, and only one goes here.`,
    sha256: "SHA-256",
    size: "Size",
    text: "Its text, in PEM",
    what: "What it is",
  },
  profile: "Profile",
  refresh: "Refresh",
  searchInput: { clear: (label: string) => `Empty: ${label}` },
  secret: { notSet: "Not set", set: "Set, and not shown" },
  secretInput: {
    again: "The same password again",
    another: "Give another",
    block: "The settings, in JSON",
    different: "The two are not the same.",
    keep: "Keep the one there was",
    password: "New password",
    shortest: (characters: number) => `At least ${number(characters)} characters.`,
    take: "Use this one",
    taken: "A new one, not saved yet",
    /** `take` is the text of the button. */
    unfinished: (take: string) => `Press "${take}" first, or empty it.`,
  },
  states: {
    danger: "Error",
    info: "Information",
    neutral: "Note",
    success: "Success",
    warning: "Warning",
  },
  table: { actions: "Actions" },
  tenant: (name: string) => `Tenant: ${name}`,
  textArea: { json: "It is not a JSON object: { … }." },
  textInput: {
    address: "It has to be an address and a port: 192.0.2.7:5696, [2001:db8::7]:5696.",
    hexadecimal: "Only hexadecimal digits, with or without a colon between them.",
    ipAddress: "It has to be an IP address, and not a name.",
    pattern: "It is not written as it has to be.",
    port: "The port is 65535 at most.",
    sha256: (digits: number) =>
      `It has ${count(digits, { one: "digit", other: "digits" })}, and a SHA-256 has 64.`,
    tooLong: (most: number, bytes: number) =>
      `It has ${exact(bytes, "size")}, and there is room for ${exact(most, "size")}.`,
    wholePath: "The path has to begin at the root: /",
  },
  themes: {
    change: { dark: "Change to the light theme", light: "Change to the dark theme" },
    dark: "Dark",
    light: "Light",
    system: "System",
    theme: "Theme",
  },
};
