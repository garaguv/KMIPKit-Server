import { type KeyboardEvent, useEffect, useId, useLayoutEffect, useRef, useState } from "react";

import { type FilterField, readQuery, suggest, type Suggestion } from "#lib/filters";
import { cut, visible } from "#lib/visible";

import { classes } from "../classes";
import field from "../Field/Field.module.css";
import { Icon } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { useTexts } from "../texts";
import styles from "./FilterBar.module.css";

interface QueryInputProps {
  fields: readonly FilterField[];
  text: { field: string; label: string };
  /** What the list was asked for. */
  value: string;
  onChange: (value: string) => void;
}

/**
 * The bar in which one writes what is looked for. What may come next is under it: the arrows go through it, Enter or Tab
 * takes the one that is marked, and Enter with none marked asks.
 */
export function QueryInput({ fields, text, value, onChange }: QueryInputProps) {
  const t = useTexts();
  const id = useId();
  const box = useRef<HTMLInputElement>(null);
  const [written, setWritten] = useState(value);
  const [caret, setCaret] = useState(value.length);
  const [open, setOpen] = useState(false);
  const [marked, setMarked] = useState(-1);
  /** Where to go on writing after the last suggestion that was taken. */
  const [taken, setTaken] = useState<{ at: number }>();
  // What cannot be read is said when it is asked for, and not while it is half written.
  const [asked, setAsked] = useState(value);
  const read = readQuery(asked, fields, text.field);
  const unread = Array.isArray(read) || asked !== written ? undefined : read;
  const { from, to, items } = suggest(written, caret, fields, t.filterBar.signs);
  const isOpen = open && items.length > 0;
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (isOpen) list.current?.children[marked]?.scrollIntoView({ block: "nearest" });
  }, [isOpen, marked]);

  // Before the next key, which would find the place moved under it if this waited for a frame.
  useLayoutEffect(() => {
    if (taken === undefined) return;
    box.current?.focus();
    box.current?.setSelectionRange(taken.at, taken.at);
  }, [taken]);

  const write = (next: string, at: number) => {
    setWritten(next);
    setCaret(at);
    setMarked(-1);
    setOpen(true);
  };
  const take = ({ insert }: Suggestion) => {
    const at = from + insert.length;
    write(written.slice(0, from) + insert + written.slice(to), at);
    setTaken({ at });
  };
  const ask = (query: string) => {
    setOpen(false);
    setMarked(-1);
    setAsked(query);
    // What cannot be read is not asked for: the list stays as it is.
    if (Array.isArray(readQuery(query, fields, text.field))) onChange(query);
  };

  function onKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    const { key } = event;
    const suggestion = isOpen ? items[marked] : undefined;
    if (key === "ArrowDown" || key === "ArrowUp") {
      if (items.length === 0) return;
      event.preventDefault();
      if (!isOpen) {
        setOpen(true);
        setMarked(key === "ArrowDown" ? 0 : items.length - 1);
        return;
      }
      // One more than there are: that of what is written.
      const places = items.length + 1;
      const step = key === "ArrowDown" ? 1 : -1;
      setMarked(((marked + 1 + step + places) % places) - 1);
    } else if (key === "Escape" && isOpen) {
      event.preventDefault();
      setOpen(false);
      setMarked(-1);
    } else if (suggestion !== undefined && (key === "Enter" || key === "Tab")) {
      event.preventDefault();
      take(suggestion);
    } else if (key === "Enter") {
      event.preventDefault();
      ask(written.trim());
      setWritten(written.trim());
    }
  }

  const said =
    unread && t.filterBar.unread[unread.why](cut(visible(unread.text)), t.filterBar.quoted);
  return (
    <div className={styles.query}>
      <div className={styles.box}>
        <span className={styles.lens}>
          <Icon name="search" />
        </span>
        <input
          ref={box}
          type="text"
          role="combobox"
          aria-label={t.filterBar.query}
          aria-autocomplete="list"
          aria-expanded={isOpen}
          aria-controls={`${id}list`}
          aria-activedescendant={isOpen && marked >= 0 ? `${id}item${marked}` : undefined}
          aria-describedby={`${id}hint`}
          aria-invalid={unread !== undefined || undefined}
          aria-errormessage={unread === undefined ? undefined : `${id}wrong`}
          placeholder={t.filterBar.placeholder(text.label)}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          className={classes(field.box, styles.input)}
          value={written}
          onFocus={() => {
            setOpen(true);
          }}
          onClick={() => {
            setOpen(true);
          }}
          onSelect={({ currentTarget }) => {
            setCaret(currentTarget.selectionStart ?? currentTarget.value.length);
          }}
          onChange={({ target }) => {
            write(target.value, target.selectionStart ?? target.value.length);
          }}
          onBlur={() => {
            setOpen(false);
          }}
          onKeyDown={onKeyDown}
        />
        {written !== "" && (
          <span className={styles.empty}>
            <IconButton
              icon="close"
              size="small"
              label={t.filterBar.empty}
              onPress={() => {
                setWritten("");
                setCaret(0);
                ask("");
                box.current?.focus();
              }}
            />
          </span>
        )}
        <div
          ref={list}
          id={`${id}list`}
          role="listbox"
          aria-label={t.filterBar.next}
          hidden={!isOpen}
          className={styles.list}
        >
          {items.map((item, at) => (
            <div
              key={item.label}
              id={`${id}item${at}`}
              role="option"
              tabIndex={-1}
              aria-selected={at === marked}
              className={classes(styles.item, at === marked && styles.marked)}
              // The focus stays in the bar, whose keys go through them.
              onMouseDown={(event) => {
                event.preventDefault();
                take(item);
              }}
            >
              <span className={styles.word}>{item.label}</span>
              {item.hint !== undefined && <span className={styles.hint}>{item.hint}</span>}
            </div>
          ))}
        </div>
      </div>
      {unread !== undefined && (
        <p id={`${id}wrong`} role="alert" className={styles.wrong}>
          <Icon name="danger" />
          <span>{said}</span>
        </p>
      )}
      <p id={`${id}hint`} className={field.hint}>
        {t.filterBar.how}
      </p>
    </div>
  );
}
