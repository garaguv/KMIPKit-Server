import { type ReactNode, useEffect, useId, useRef, useState } from "react";
import { NavLink as RouterLink, useLocation } from "react-router";

import type { ConsolePath } from "#lib/path";

import { Modal } from "../Dialog/Modal";
import { Icon, type IconName } from "../Icon/Icon";
import { IconButton } from "../IconButton/IconButton";
import { ProductContext } from "../product";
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
  /** Who is here, and how to leave. On a phone it is with the navigation. */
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
      <nav aria-label="Screens" className={styles.nav}>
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
          Skip to the content
        </a>
        <header className={styles.bar}>
          <div className={styles.menu}>
            <IconButton
              icon="menu"
              label="Menu"
              onPress={() => {
                setMenu(true);
              }}
            />
          </div>
          <p className={styles.product}>{product}</p>
          {status}
          <div className={styles.end}>
            <div className={styles.account}>{account}</div>
            <ThemeSwitch />
          </div>
        </header>
        <div className={styles.side}>{navigation()}</div>
        <div className={styles.content}>
          {notices.length > 0 && (
            <aside aria-label="Notices of the server" className={styles.notices}>
              <details>
                <summary className={styles.notice}>
                  <Icon name="warning" label="Warning" />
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
        <Modal open={menu} onClose={closeMenu} place="side" aria-label="Menu">
          <div className={styles.inside}>
            <IconButton icon="close" label="Close" onPress={closeMenu} />
            {navigation(closeMenu)}
            {account}
          </div>
        </Modal>
      </div>
    </ProductContext>
  );
}
