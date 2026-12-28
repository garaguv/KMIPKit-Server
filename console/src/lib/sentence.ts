/**
 * A text of the server for a person, in English: `Sentence` in the contract. It is shown as it comes, with
 * `<Text fromServer>`. It is a string, and the mark is only of the types: no value has it.
 */
export type Sentence = string & { readonly saidByServer: true };

/** A name that does not change, by which the page translates: a string that is not a Sentence. */
export type StableName = string & { readonly saidByServer?: never };
