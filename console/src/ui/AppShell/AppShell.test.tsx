import { type ReactNode, useLayoutEffect } from "react";
import { useLocation, useNavigate } from "react-router";
import { expect, test, vi } from "vitest";

import {
  expectAccessible,
  fireEvent,
  render,
  screen,
  userEvent,
  waitFor,
  where,
  within,
} from "#test";

import { Button } from "../Button/Button";
import { PageHeader } from "../PageHeader/PageHeader";
import { AppShell, type NavItem } from "./AppShell";

const items: NavItem[] = [
  { label: "Overview", icon: "overview", to: "/" },
  { label: "Objects", icon: "objects", to: "/objects", group: "Keys" },
  { label: "KMIP", icon: "kmip", to: "/kmip", group: "Keys" },
  { label: "Nodes", icon: "nodes", to: "/nodes", group: "Server" },
];

function Sample() {
  const navigate = useNavigate();
  return (
    <AppShell
      product="Example KMS"
      items={items}
      status={<p>Serving</p>}
      account={<p>ana</p>}
      foot={<p>1.0.0</p>}
      builtOn="It is built on a core (AGPL-3.0-only)."
      notices={["Not for production.", "It has one maintainer."]}
    >
      <PageHeader title="A screen" />
      <Button
        label="Go"
        onPress={() => {
          void navigate("/objects");
        }}
      />
    </AppShell>
  );
}

test("it has its landmarks, and the screen that is shown is marked", async () => {
  const { container } = render(<Sample />, { at: "/objects/12" });
  expect(screen.getByRole("banner")).toHaveTextContent("Example KMS");
  expect(screen.getByRole("complementary")).toHaveTextContent("Not for production.");
  expect(screen.getByRole("main")).toHaveTextContent("A screen");
  const nav = screen.getByRole("navigation", { name: "Screens" });
  expect(within(nav).getByRole("link", { name: "Objects" })).toHaveAttribute(
    "aria-current",
    "page",
  );
  expect(within(nav).getByRole("link", { name: "Overview" })).not.toHaveAttribute("aria-current");
  await expectAccessible(container);
});

test("the screens are in groups, each with its title, and one may have none", () => {
  render(<Sample />);
  const nav = screen.getByRole("navigation", { name: "Screens" });
  const lists = within(nav).getAllByRole("list");
  expect(lists.map((it) => it.getAttribute("aria-label"))).toEqual([null, "Keys", "Server"]);
  expect(
    lists.map((it) =>
      within(it)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ),
  ).toEqual([["Overview"], ["Objects", "KMIP"], ["Nodes"]]);
  expect(within(nav).getByText("Keys")).toBeInTheDocument();
});

test("what it is built on is in sight without pressing anything, in each of its two places", () => {
  render(<Sample />);
  const built = "It is built on a core (AGPL-3.0-only).";
  expect(screen.getAllByText(built)).toHaveLength(2);
  expect(screen.getByRole("contentinfo")).toHaveTextContent(built);
  expect(screen.getByRole("contentinfo")).toHaveAttribute("lang", "en");
});

test("the notices of the server are a line that opens", async () => {
  render(<Sample />);
  const notices = screen.getByRole("complementary", { name: "Notices of the server" });
  const [all] = within(notices).getAllByRole("group");
  expect(all).not.toHaveAttribute("open");
  await userEvent.click(within(notices).getByText("Not for production."));
  expect(all).toHaveAttribute("open");
  expect(within(notices).getByText("It has one maintainer.")).toBeVisible();
});

test("the first Tab is the link that skips to the content", async () => {
  render(<Sample />);
  await userEvent.tab();
  expect(screen.getByRole("link", { name: "Skip to the content" })).toHaveFocus();
  await userEvent.keyboard("{Enter}");
  expect(screen.getByRole("main")).toHaveFocus();
  await userEvent.tab();
  expect(screen.getByRole("button", { name: "Go" })).toHaveFocus();
});

test("the focus goes to the heading when the route changes, and not when the page is loaded", async () => {
  render(<Sample />);
  expect(document.body).toHaveFocus();
  await userEvent.click(screen.getByRole("button", { name: "Go" }));
  expect(where()).toBe("/objects");
  expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();
});

test("the menu has the navigation, who is here and the two choices, and closes when a screen is chosen", async () => {
  render(<Sample />);
  await userEvent.click(screen.getByRole("button", { name: "Menu" }));
  const drawer = screen.getByRole("dialog", { name: "Menu" });
  expect(drawer).toHaveTextContent("ana");
  expect(within(drawer).getByRole("combobox", { name: "Language" })).toBeInTheDocument();
  expect(within(drawer).getByRole("combobox", { name: "Theme" })).toBeInTheDocument();
  await userEvent.click(within(drawer).getByRole("link", { name: "Objects" }));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(where()).toBe("/objects");
  expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();
});

test("who goes back finds the screen at the height where it was left, once its rows are drawn again", async () => {
  const page = document.documentElement;
  let grow: () => void = () => undefined;
  const disconnect = vi.fn();
  vi.stubGlobal(
    "ResizeObserver",
    class {
      constructor(onGrown: () => void) {
        grow = onGrown;
      }
      observe = () => undefined;
      disconnect = disconnect;
    },
  );
  let [highest, at] = [1000, 0];
  Object.defineProperty(page, "scrollTop", {
    configurable: true,
    get: () => at,
    set: (height: number) => {
      at = Math.min(height, highest);
    },
  });
  function Screens() {
    const navigate = useNavigate();
    return (
      <>
        <Sample />
        <Button
          label="Back"
          onPress={() => {
            void navigate(-1);
          }}
        />
      </>
    );
  }
  render(<Screens />);
  document.documentElement.scrollTop = 400;
  fireEvent.scroll(window);
  await userEvent.click(screen.getByRole("button", { name: "Go" }));
  expect(where()).toBe("/objects");
  document.documentElement.scrollTop = 0;
  fireEvent.scroll(window);
  highest = 100;
  await userEvent.click(screen.getByRole("button", { name: "Back" }));
  await waitFor(() => {
    expect(page.scrollTop).toBe(100);
  });
  expect(disconnect).not.toHaveBeenCalled();
  highest = 900;
  grow();
  expect(page.scrollTop).toBe(400);
  expect(disconnect).toHaveBeenCalled();
  Reflect.deleteProperty(page, "scrollTop");
  expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();
});

test("a shorter screen that moves the page as it comes does not take the place of the one that is left", async () => {
  const page = document.documentElement;
  /** What a browser does once the screen is drawn, and before the effects that wait for it. */
  function Shorter({ children }: { children: ReactNode }) {
    const { pathname } = useLocation();
    useLayoutEffect(() => {
      if (pathname !== "/objects") return;
      page.scrollTop = 0;
      fireEvent.scroll(window);
    }, [pathname]);
    return children;
  }
  function Screens() {
    const navigate = useNavigate();
    return (
      <Shorter>
        <Sample />
        <Button
          label="Back"
          onPress={() => {
            void navigate(-1);
          }}
        />
      </Shorter>
    );
  }
  render(<Screens />);
  page.scrollTop = 400;
  fireEvent.scroll(window);
  await userEvent.click(screen.getByRole("button", { name: "Go" }));
  expect(page.scrollTop).toBe(0);
  await userEvent.click(screen.getByRole("button", { name: "Back" }));
  await waitFor(() => {
    expect(page.scrollTop).toBe(400);
  });
  page.scrollTop = 0;
});
