import { useEffect, useMemo, useRef, useState } from "react";

import { denied, eachOnce, type FilterField, type ListFilter, readQuery } from "#lib/filters";
import { cut, visible } from "#lib/visible";
import { useFormats } from "#i18n";

import { Button } from "../Button/Button";
import { errorsOf } from "../Form/findings";
import { Menu, type MenuItem } from "../Menu/Menu";
import { useTexts } from "../texts";
import { VisuallyHidden } from "../VisuallyHidden";
import styles from "./FilterBar.module.css";
import { FilterEditor } from "./FilterEditor";
import { QueryInput } from "./QueryInput";

/** One of the filters under the bar. */
export interface PinnedFilter extends ListFilter {
  /** It stays there and does not count. */
  off?: true | undefined;
}

/** What a list is filtered by: what was written in the bar, and the filters under it. */
export interface Filtered {
  query: string;
  filters: readonly PinnedFilter[];
}

export interface FilterBarProps {
  /** What the list may be filtered by. */
  fields: readonly FilterField[];
  /** The field in which a word alone is looked for, and which those are, in a few words: "names and identifiers". */
  text: { field: string; label: string };
  value: Filtered;
  /** What the list is to be filtered by from now on: it is asked for at once. */
  onChange: (value: Filtered) => void;
  /** Why the list did not come. What the server finds wrong is said here. */
  error?: Error | null | undefined;
}

/** What is asked of the server: what is written, if it can be read, and the filters that count. */
export function filtersOf(
  { query, filters }: Filtered,
  fields: readonly FilterField[],
  text: string,
): ListFilter[] {
  const written = readQuery(query, fields, text);
  const counting = filters.filter(({ off }) => off !== true);
  return [
    ...(Array.isArray(written) ? written : []),
    ...counting.map(({ field, op, values }) => ({ field, op, values })),
  ];
}

/**
 * By what a list is filtered, for any that the server filters: a bar in which one writes, with what may come next, and the
 * filters that were chosen, each with what can be done with it. All of them have to be so.
 */
export function FilterBar({ fields, text, value, onChange, error }: FilterBarProps) {
  const t = useTexts();
  const { dateTime } = useFormats();
  const { query, filters } = value;
  const pins = useRef<HTMLDivElement>(null);
  const pressed = useRef(false);
  /** The filter that is being written, and its place: that of a new one is after the last. */
  const [editing, setEditing] = useState<number>();
  const wrong = useMemo(() => errorsOf(error).filter(({ path }) => path !== null), [error]);
  useEffect(() => {
    // What was pressed goes away with its filter, and takes the focus of who pressed it.
    if (pressed.current && document.activeElement === document.body)
      pins.current?.querySelector("button")?.focus();
    pressed.current = false;
  }, [filters.length]);

  const say = ({ field, op, values }: ListFilter) => {
    const it = fields.find((one) => one.field === field);
    const said = values.map((one) => {
      const choice = it?.choices?.find((other) => other.value === one)?.label;
      return cut(visible(choice ?? (it?.kind === "date" ? dateTime(one) : one)));
    });
    return t.filterBar.says[op](it?.label ?? visible(field), said);
  };
  const put = (at: number, ...these: PinnedFilter[]) => {
    onChange({ query, filters: eachOnce(filters.toSpliced(at, 1, ...these)) });
  };
  const doing = (filter: PinnedFilter, at: number): MenuItem[] => {
    const { off, ...rest } = filter;
    const isDenied = filter.op.includes("not") || filter.op === "at_least" || filter.op === "after";
    return [
      {
        label: t.filterBar.edit,
        onPress: () => {
          setEditing(at);
        },
      },
      {
        label: isDenied ? t.filterBar.include : t.filterBar.exclude,
        hint: say({ ...filter, op: denied[filter.op] }),
        onPress: () => {
          put(at, { ...filter, op: denied[filter.op] });
        },
      },
      {
        label: off === true ? t.filterBar.turnOn : t.filterBar.turnOff,
        onPress: () => {
          put(at, off === true ? rest : { ...rest, off: true });
        },
      },
      {
        label: t.filterBar.remove,
        icon: "close",
        onPress: () => {
          pressed.current = true;
          put(at);
        },
      },
    ];
  };

  return (
    <div role="search" aria-label={t.filterBar.label} className={styles.bar}>
      <QueryInput
        // Another address, as when one goes back, is another question: the bar says what it asks.
        key={query}
        fields={fields}
        text={text}
        value={query}
        onChange={(written) => {
          onChange({ query: written, filters });
        }}
      />
      <div ref={pins} className={styles.pins}>
        {filters.map((filter, at) => {
          const said = say(filter);
          return (
            <Menu
              key={JSON.stringify(filter)}
              label={filter.off === true ? t.filterBar.isOff(said) : said}
              chip={filter.off === true ? "off" : "on"}
              items={doing(filter, at)}
            />
          );
        })}
        <Button
          icon="plus"
          size="small"
          tone="quiet"
          label={t.filterBar.add}
          onPress={() => {
            setEditing(filters.length);
          }}
        />
        {(filters.length > 0 || query !== "") && (
          <Button
            size="small"
            tone="quiet"
            label={t.filterBar.clear}
            onPress={() => {
              pressed.current = true;
              onChange({ query: "", filters: [] });
            }}
          />
        )}
      </div>
      {/* What the server finds wrong, that the page did not. */}
      {wrong.length > 0 && (
        <ul role="alert" className={styles.wrong}>
          {wrong.map(({ path, why }) => (
            <li key={path}>{`${path ?? ""}: ${why}`}</li>
          ))}
        </ul>
      )}
      <VisuallyHidden>
        <span role="status">
          {filters.length > 0 &&
            t.filterBar.applied(filters.filter(({ off }) => off !== true).map(say))}
        </span>
      </VisuallyHidden>
      {editing !== undefined && (
        <FilterEditor
          fields={fields}
          value={filters[editing]}
          onClose={() => {
            setEditing(undefined);
          }}
          onChange={(filter) => {
            setEditing(undefined);
            put(editing, filter);
          }}
        />
      )}
    </div>
  );
}
