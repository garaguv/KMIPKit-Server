import { type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import {
  NavigationType,
  NavLink as RouterLink,
  useLocation,
  useNavigationType,
} from "react-router";

import type { ConsolePath } from "#lib/path";

import { Modal } from "../Dialog/Modal";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { hasJumped } from "../Jump/Jump";
import { LanguageSwitch } from "../LanguageSwitch/LanguageSwitch";
import { ProductContext } from "../product";
import { useTexts } from "../texts";
import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import styles from "./AppShell.module.css";

export interface NavItem {
  label: string;
  icon: IconName;
  to: ConsolePath;
  /** The title that is over it, and over those beside it with the same. One without it goes by itself, with none. */
  group?: string | undefined;
}

/** The screens that are one beside another and have the same title over them. */
function groupsOf(items: readonly NavItem[]) {
  const groups: { title: string | undefined; items: NavItem[] }[] = [];
  for (const item of items) {
    const last = groups.at(-1);
    if (last !== undefined && last.title === item.group) last.items.push(item);
    else groups.push({ title: item.group, items: [item] });
  }
  return groups;
}

export interface AppShellProps {
  /** The name the server gives itself. */
  product: string;
  /** The screens, in the order they are looked for. */
  items: readonly NavItem[];
  /** How the server is, always in sight in the bar. */
  status?: ReactNode;
  /** The way to any place by its name, in the bar whatever the window is: a Jump. */
  jump?: ReactNode;
  /** Who is here, and how to leave. In a narrow window it is in the menu, and so are the language and the theme. */
  account?: ReactNode;
  /** Under the navigation: the version, and the way to the licence. In a narrow window it is in the menu. */
  foot?: ReactNode;
  /**
   * What the server is built on, with its licence and its source, as it says it. Its licence asks for it to be always in
   * sight: it is under the navigation and, in a narrow window, at the foot of the page.
   */
  builtOn?: string | undefined;
  /** What the server says at each start, over every screen: a line of the first, and all of them when it is pressed. */
  notices?: readonly string[] | undefined;
  /** The screen. */
  children: ReactNode;
}

/** What whoever uses the page does to move by themselves: the page does not move under them after that. */
const moves = ["wheel", "touchmove", "keydown", "pointerdown"] as const;

/**
 * Goes to a place of the page now, and again each time that the page grows until it gets there: the rows of a list are
 * drawn after its screen. Gives what stops it.
 */
function scrollOnceItReaches(height: number, grows: Element | null) {
  const page = document.documentElement;
  const stop = () => {
    watcher.disconnect();
    for (const it of moves) window.removeEventListener(it, stop);
  };
  const go = () => {
    if (page.scrollTop !== height) page.scrollTop = height;
    // Where it stays is some part of a pixel away.
    return page.scrollTop >= height - 1;
  };
  const watcher = new ResizeObserver(() => {
    if (go()) stop();
  });
  go();
  if (grows !== null) watcher.observe(grows);
  for (const it of moves) window.addEventListener(it, stop, { passive: true });
  return stop;
}

/** What is around every screen: the navigation, the bar, and the link that skips them. */
export function AppShell({
  product,
  items,
  status,
  jump,
  account,
  foot,
  builtOn,
  notices = [],
  children,
}: AppShellProps) {
  const t = useTexts();
  const mainId = useId();
  const main = useRef<HTMLElement>(null);
  const [menu, setMenu] = useState(false);
  const closeMenu = () => {
    setMenu(false);
  };

  // A page that changes without being loaded says nothing to a screen reader: the focus does.
  // Who goes back finds it where it was: at that height, once what is there reaches it.
  const { pathname, key, ...location } = useLocation();
  const state: unknown = location.state;
  const isBack = useNavigationType() === NavigationType.Pop;
  const shown = useRef({ pathname, key });
  const heights = useRef(new Map<string, number>());
  // A screen that is shorter than the one before moves the page as soon as it is drawn, which is before the effect that
  // follows: that move is not of the address that was left.
  const drawn = useRef(key);
  useLayoutEffect(() => {
    drawn.current = key;
  }, [key]);
  // The browser would move the screen that is still drawn to the place of the one that comes. It does it for a page that is
  // loaded again.
  useEffect(() => {
    const leaveTo = (whom: ScrollRestoration) => () => {
      history.scrollRestoration = whom;
    };
    const toBrowser = leaveTo("auto");
    leaveTo("manual")();
    window.addEventListener("pagehide", toBrowser);
    return () => {
      toBrowser();
      window.removeEventListener("pagehide", toBrowser);
    };
  }, []);
  useEffect(() => {
    const before = shown.current;
    let stop: (() => void) | undefined;
    shown.current = { pathname, key };
    if (before.key !== key && (before.pathname !== pathname || hasJumped(state))) {
      const height = isBack ? heights.current.get(key) : undefined;
      (main.current?.querySelector("h1") ?? main.current)?.focus({
        preventScroll: height !== undefined,
      });
      if (height !== undefined) stop = scrollOnceItReaches(height, main.current);
    }
    const keep = () => {
      if (drawn.current === key) heights.current.set(key, document.documentElement.scrollTop);
    };
    window.addEventListener("scroll", keep, { passive: true });
    return () => {
      stop?.();
      window.removeEventListener("scroll", keep);
    };
  }, [pathname, key, state, isBack]);

  const navigation = (onFollow?: () => void) => (
    <>
      <nav aria-label={t.appShell.screens} className={styles.nav}>
        {groupsOf(items).map(({ title, items: some }) => (
          <div key={some[0]?.to}>
            {title !== undefined && (
              <p aria-hidden className={styles.group}>
                {title}
              </p>
            )}
            {/* The title is the name of the list. */}
            <ul aria-label={title}>
              {some.map(({ label, icon, to }) => (
                <li key={to}>
                  <RouterLink
                    to={to}
                    end={to === "/"}
                    title={label}
                    className={styles.item ?? ""}
                    onClick={onFollow}
                  >
                    <Icon name={icon} />
                    <span className={styles.label}>{label}</span>
                  </RouterLink>
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>
      {foot !== undefined && <div className={styles.foot}>{foot}</div>}
    </>
  );

  const choices = (
    <div className={styles.choices}>
      <LanguageSwitch />
      <ThemeSwitch />
    </div>
  );

  return (
    <ProductContext value={product}>
      <div className={styles.shell}>
        <a
          href={`#${mainId}`}
          className={styles.skip}
          onClick={(event) => {
            event.preventDefault();
            main.current?.focus();
          }}
        >
          {t.appShell.skip}
        </a>
        <header className={styles.bar}>
          <div className={styles.menu}>
            <IconButton
              icon="menu"
              label={t.appShell.menu}
              onPress={() => {
                setMenu(true);
              }}
            />
          </div>
          <p className={styles.product}>{product}</p>
          {status}
          {jump !== undefined && <div className={styles.jump}>{jump}</div>}
          <div className={styles.end}>
            {account}
            {choices}
          </div>
        </header>
        <div className={styles.side}>
          {navigation()}
          {builtOn !== undefined && (
            <p lang="en" className={styles.built}>
              {builtOn}
            </p>
          )}
        </div>
        <div className={styles.content}>
          {notices.length > 0 && (
            <aside aria-label={t.appShell.notices} className={styles.notices}>
              {/* As the server says them. */}
              <details lang="en">
                <summary className={styles.notice}>
                  <Icon name="warning" label={t.states.warning} />
                  <span className={styles.first}>{notices[0]}</span>
                  <Icon name="chevron-down" />
                </summary>
                {notices.slice(1).map((notice) => (
                  <p key={notice} className={styles.other}>
                    {notice}
                  </p>
                ))}
              </details>
            </aside>
          )}
          <main id={mainId} ref={main} tabIndex={-1} className={styles.main}>
            {children}
          </main>
        </div>
        {/* The same line in its other place: one of the two is seen. */}
        {builtOn !== undefined && (
          <footer lang="en" className={styles.page}>
            {builtOn}
          </footer>
        )}
        <Modal open={menu} onClose={closeMenu} place="side" aria-label={t.appShell.menu}>
          <div className={styles.inside}>
            <IconButton icon="close" label={t.close} onPress={closeMenu} />
            {navigation(closeMenu)}
            {account}
            {choices}
          </div>
        </Modal>
      </div>
    </ProductContext>
  );
}
