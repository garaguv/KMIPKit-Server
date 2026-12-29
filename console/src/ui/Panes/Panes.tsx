import { Fragment, type ReactNode, useId, useState } from "react";

import { classes } from "../classes";
import { useUnder } from "../Field/under";
import { useErrorsIn } from "../Form/findings";
import { Select } from "../Select/Select";
import { StatusBadge } from "../StatusBadge/StatusBadge";
import { moveInTabs } from "../Tabs/Tabs";
import { useTexts } from "../texts";
import { wrongIn } from "../wrongIn";
import styles from "./Panes.module.css";

export interface Pane {
  /** What tells it from the others. */
  value: string;
  label: string;
  /** What a program calls it, quiet under its name: `limits`. */
  note?: string | undefined;
  /** What there is to see in it, each in two or three words: "1 waits", "2 changed". */
  marks?: readonly string[] | undefined;
  /** Its place in what is sent, as the server writes it, for `GoTo` and for what is wrong inside. */
  path?: string | undefined;
  /** It is drawn when it is chosen for the first time, and kept: what is half written in it is not lost. */
  content: ReactNode;
}

export interface PanesProps {
  /** What the parts are of: "The groups of the configuration". */
  label: string;
  panes: readonly Pane[];
  /** The one that is seen, which a screen keeps in the address. `undefined`: none, and `instead` is. */
  value: string | undefined;
  /** One was chosen, by whoever uses the page or because something in it was gone to. */
  onChange: (value: string) => void;
  /** Over the list: what looks in all of them. */
  above?: ReactNode;
  /** In the place of the parts, while none is chosen: what was found in all of them. */
  instead?: ReactNode;
}

/**
 * Many parts of one thing: their list stays at the side, and the chosen one is beside it. In a narrow place the list is
 * a Select. A few are Tabs. The keyboard is that of Tabs, with the arrows that go up and down.
 */
export function Panes({ label, panes, value, onChange, above, instead }: PanesProps) {
  const id = useId();
  const t = useTexts();
  // One of the list has to be a stop of the keyboard, though none is chosen.
  const stop = panes.some((it) => it.value === value) ? value : panes[0]?.value;
  /** What the browser finds wrong in each that was left. */
  const [left, setLeft] = useState<Readonly<Record<string, number>>>({});
  return (
    <div className={styles.around}>
      <div className={styles.panes}>
        <div className={styles.side}>
          {above}
          <div
            role="tablist"
            aria-label={label}
            aria-orientation="vertical"
            className={styles.list}
          >
            {panes.map((pane) => (
              <Head
                key={pane.value}
                {...pane}
                id={id}
                chosen={pane.value === value}
                stop={pane.value === stop}
                wrong={left[pane.value] ?? 0}
                onChoose={() => {
                  onChange(pane.value);
                }}
              />
            ))}
          </div>
          <div className={styles.choice}>
            <Select
              label={label}
              value={value ?? ""}
              onChange={onChange}
              options={[
                ...(value === undefined ? [{ value: "", label: t.panes.choose }] : []),
                ...panes.map((it) => ({
                  value: it.value,
                  label: [it.label, ...(it.marks ?? [])].join(" · "),
                })),
              ]}
            />
          </div>
        </div>
        <div className={styles.shown}>
          {value === undefined && instead}
          {panes.map((pane) => (
            <Part
              key={pane.value}
              {...pane}
              id={id}
              chosen={pane.value === value}
              onShown={() => {
                onChange(pane.value);
              }}
              onLeft={(wrong) => {
                setLeft((before) => ({ ...before, [pane.value]: wrong }));
              }}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

function Head({
  id,
  value,
  label,
  note,
  marks = [],
  path,
  chosen,
  stop,
  wrong,
  onChoose,
}: Pane & { id: string; chosen: boolean; stop: boolean; wrong: number; onChoose: () => void }) {
  const t = useTexts();
  const things = useErrorsIn(path).length + (chosen ? 0 : wrong);
  return (
    <button
      id={`${id}${value}`}
      type="button"
      role="tab"
      aria-selected={chosen}
      aria-controls={chosen ? `${id}panel` : undefined}
      tabIndex={stop ? 0 : -1}
      className={classes(styles.tab, chosen && styles.chosen)}
      onClick={onChoose}
      onKeyDown={(event) => {
        moveInTabs(event, "ArrowDown");
      }}
    >
      <span>{label}</span>{" "}
      <span className={styles.more}>
        {note !== undefined && <span className={styles.note}>{note}</span>}{" "}
        {marks.map((mark) => (
          <Fragment key={mark}>
            <span className={styles.mark}>{mark}</span>{" "}
          </Fragment>
        ))}
      </span>
      {things > 0 && <StatusBadge tone="danger" label={t.disclosure.wrong(things)} />}
    </button>
  );
}

/**
 * It is a <details> whose head is not seen: so what goes to a place that is inside, or the browser when it finds
 * something wrong in it, opens it as any other closed part, and the list follows.
 */
function Part({
  id,
  value,
  label,
  path,
  content,
  chosen,
  onShown,
  onLeft,
}: Pane & {
  id: string;
  chosen: boolean;
  onShown: () => void;
  onLeft: (wrong: number) => void;
}) {
  const [opened, setOpened] = useState(false);
  const hasErrors = useErrorsIn(path).length > 0;
  const { under } = useUnder({ hint: undefined, error: undefined, path, onlyHere: true });
  return (
    <details
      open={chosen}
      aria-label={label}
      data-path={path}
      tabIndex={-1}
      className={styles.part}
      onToggle={(event) => {
        if (event.target !== event.currentTarget) return;
        if (!event.currentTarget.open) {
          onLeft(wrongIn(event.currentTarget));
          return;
        }
        setOpened(true);
        if (!chosen) onShown();
      }}
    >
      <summary hidden />
      {(chosen || opened || hasErrors) && (
        <div
          role="tabpanel"
          id={chosen ? `${id}panel` : undefined}
          aria-labelledby={`${id}${value}`}
          tabIndex={0}
          className={styles.panel}
        >
          {under}
          {content}
        </div>
      )}
    </details>
  );
}
