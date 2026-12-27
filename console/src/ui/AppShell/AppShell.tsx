import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { NavLink as RouterLink, useLocation } from "react-router";

import type { ConsolePath } from "#lib/path";

import { Modal } from "../Dialog/Modal";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { LanguageSwitch } from "../LanguageSwitch/LanguageSwitch";
import { ProductContext } from "../product";
import { useTexts } from "../texts";
import { ThemeSwitch } from "../ThemeSwitch/ThemeSwitch";
import styles from "./AppShell.module.css";

export interface NavItem {
  label: string;
  icon: IconName;
  to: ConsolePath;
}

export interface AppShellProps {
  /** The name the server gives itself. */
  product: string;
  /** The screens, in the order they are looked for. */
  items: readonly NavItem[];
  /** How the server is, always in sight in the bar. */
  status?: ReactNode;
  /** Who is here, and how to leave. On a phone it is with the navigation, and so are the language and the theme. */
  account?: ReactNode;
  /** Under the navigation: the version. */
  foot?: ReactNode;
  /** What the server says at each start, over every screen: a line of the first, and all of them when it is pressed. */
  notices?: readonly string[] | undefined;
  /** The screen. */
  children: ReactNode;
}

/** What is around every screen: the navigation, the bar, and the link that skips them. */
export function AppShell({
  product,
  items,
  status,
  account,
  foot,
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
  const { pathname } = useLocation();
  const shown = useRef(pathname);
  useEffect(() => {
    if (shown.current === pathname) return;
    shown.current = pathname;
    (main.current?.querySelector("h1") ?? main.current)?.focus();
  }, [pathname]);

  const navigation = (onFollow?: () => void) => (
    <>
      <nav aria-label={t.appShell.screens} className={styles.nav}>
        <ul>
          {items.map(({ label, icon, to }) => (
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
          <div className={styles.end}>
            {account}
            {choices}
          </div>
        </header>
        <div className={styles.side}>{navigation()}</div>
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
