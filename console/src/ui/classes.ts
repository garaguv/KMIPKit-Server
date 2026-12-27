/** Joins the names of the classes that apply. */
export const classes = (...names: (string | false | undefined)[]) =>
  names.filter((name) => name !== undefined && name !== false).join(" ");
