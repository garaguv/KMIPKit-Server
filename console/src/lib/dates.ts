/** Whether a text is an instant, as an address or a value of KMIP has it. */
export const isInstant = (text: string) => !Number.isNaN(Date.parse(text));

/** Whether a range ends before it begins. With one end alone it does not. */
export const isBackwards = (from: string | undefined, to: string | undefined) =>
  from !== undefined && to !== undefined && Date.parse(from) > Date.parse(to);
