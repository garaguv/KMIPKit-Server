import { formats } from "#i18n";

const { count, number } = formats.en;

/** The few texts that the components have of their own, by component. The rest comes in their properties. */
export const en = {
  appShell: {
    menu: "Menu",
    notices: "Notices of the server",
    screens: "Screens",
    skip: "Skip to the content",
  },
  breadcrumbs: "Where this page is",
  close: "Close",
  code: "Text",
  confirmDialog: {
    cancel: "Cancel",
    /** After it was closed. `title` is the question that was asked. */
    failed: (title: string, why: string) => `${title} It was not done: ${why}`,
    type: (name: string) => `Type ${name} to go on`,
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
  diff: {
    added: (line: number) => `Line ${number(line)} is put in: `,
    copy: "Copy the change",
    removed: (line: number) => `Line ${number(line)} is taken out: `,
  },
  errorState: { code: "Code:", tryAgain: "Try again" },
  identifier: { copy: (text: string) => `Copy ${text}` },
  jsonTree: {
    copy: (label: string) => `Copy: ${label}`,
    cut: (letters: number) =>
      `… cut: it has ${count(letters, { one: "letter", other: "letters" })}`,
    empty: "empty",
    inside: (parts: number) => `${number(parts)} inside`,
    secret: "a secret, not shown",
  },
  language: "Language",
  lineChart: {
    value: "Value",
    values: "The values",
    waiting: "The line begins with the second value.",
    when: "When",
  },
  listFoot: {
    all: (shown: number) => `${number(shown)} in all.`,
    failed: "The next ones did not come",
    more: "Show more",
    shown: (shown: number, found?: { count: number; or_more: boolean }) =>
      found === undefined
        ? `${number(shown)} shown.`
        : `${number(shown)} shown, of ${number(found.count)}${found.or_more ? " or more" : ""}.`,
  },
  messages: "Messages",
  /** In the place of what there is none of. */
  nothing: "None",
  refresh: "Refresh",
  secret: { notSet: "Not set", set: "Set, and not shown" },
  states: {
    danger: "Error",
    info: "Information",
    neutral: "Note",
    success: "Success",
    warning: "Warning",
  },
  table: { actions: "Actions" },
  themes: { dark: "Dark", light: "Light", system: "System", theme: "Theme" },
};
