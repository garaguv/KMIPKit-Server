import type { StableName } from "#lib/sentence";
import { useNamed } from "#i18n";

import { classes } from "../classes";
import { Icon } from "../Icon/Icon";
import { stateIcons } from "../states";
import type { StateTone } from "../vocabulary";
import { type NamedState, tones } from "./named";
import styles from "./StatusBadge.module.css";

export type StatusBadgeProps =
  | {
      /** How it is, in a word or two: "Expires soon". */
      label: string;
      tone: StateTone;
      kind?: undefined;
      name?: undefined;
    }
  | {
      /** Of what it is a state that has a name: `state` is that of an object, and `run` that of what takes long. */
      kind: NamedState;
      /** Its name, as the server gives it: "Active". The word and the tone are here. */
      name: StableName;
      label?: undefined;
      tone?: undefined;
    };

/** How something is: an icon, a word and a colour, always the three. */
export function StatusBadge({ kind, name, label, tone }: StatusBadgeProps) {
  const named = useNamed();
  // One that the server has since this was written is said by its name.
  const shown = kind === undefined ? tone : (tones(kind)[name] ?? "neutral");
  return (
    <span className={classes(styles.badge, styles[shown])}>
      <Icon name={stateIcons[shown]} />
      <span className={styles.word}>{kind === undefined ? label : named(kind, name, name)}</span>
    </span>
  );
}
