// The words every component uses for the same thing. A component takes some of these values, never
// others with the same meaning. README.md has the whole vocabulary.

/** What something says by its colour. `accent` is for what can be pressed; the rest, but `neutral`, are states. */
export type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info";

/** The tones that are a state of the server or the result of something: always with an icon and a word. */
export type StateTone = Exclude<Tone, "accent">;

/** The space between things. */
export type Gap = "none" | "tiny" | "small" | "medium" | "large" | "huge" | "vast";

/** How deep a heading is. The 1 is that of the page, and PageHeader has it. */
export type HeadingLevel = 1 | 2 | 3 | 4;
