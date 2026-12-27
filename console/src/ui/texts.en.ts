/** The few texts that the components have of their own, by component. The rest comes in their properties. */
export const en = {
  appShell: {
    menu: "Menu",
    notices: "Notices of the server",
    screens: "Screens",
    skip: "Skip to the content",
  },
  close: "Close",
  code: "Text",
  confirmDialog: {
    cancel: "Cancel",
    /** After it was closed. `title` is the question that was asked. */
    failed: (title: string, why: string) => `${title} It was not done: ${why}`,
    type: (name: string) => `Type ${name} to go on`,
  },
  /** `what` has its article: "the objects". */
  dataView: {
    failed: (what: string) => `Could not load ${what}`,
    loading: (what: string) => `Loading ${what}`,
    old: (what: string) => `Could not load ${what} again: this is what there was before`,
  },
  errorState: { code: "Code:", tryAgain: "Try again" },
  language: "Language",
  messages: "Messages",
  refresh: "Refresh",
  states: {
    danger: "Error",
    info: "Information",
    neutral: "Note",
    success: "Success",
    warning: "Warning",
  },
  themes: { dark: "Dark", light: "Light", system: "System", theme: "Theme" },
};
