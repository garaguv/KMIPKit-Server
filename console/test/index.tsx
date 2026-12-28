// What the tests use besides vitest.
import { render as renderWith, type RenderOptions } from "@testing-library/react";
import axe from "axe-core";
import { type ReactNode, useEffect } from "react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router";
import { expect } from "vitest";

import type { Sentence } from "#lib/sentence";
import { ApiProvider, type Session, SessionContext } from "#api";
import { ToastProvider } from "#ui";

export { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
export { default as userEvent } from "@testing-library/user-event";
export { certificate } from "./certificate";
export { example, exampleKmip, exampleOf, refusedKmip } from "./example";
export { drawHook, pass } from "./hook";
export { oasis } from "./oasis";
export { type Asked, type Said, serve } from "./serve";
/** Draws something with nothing around: for what #test puts around by itself. */
export { render as renderAlone } from "@testing-library/react";

/** Who is here in a test that says nothing else: may look, and change nothing. */
export const session: Session = {
  product: { name: "Example KMS", version: "1.2.3", built_on: "an example" as Sentence },
  client: { name: "operations" },
  user: { name: "ana" },
  may: ["look"],
  notices: [],
  ends_in: { idle_seconds: 900, longest_seconds: 28800 },
};

let location = "";

/** The path and the query where the page is now. */
export const where = () => location;

function Where() {
  const { pathname, search } = useLocation();
  useEffect(() => {
    location = pathname + search;
  });
  return null;
}

export interface Around {
  /** The path where the page begins. */
  at?: string;
  /** The route of a screen that reads a name in its address: "/nodes/:id". */
  route?: string;
  /** What is different in the session. */
  as?: Partial<Session>;
}

/** Draws something with what src/app/ puts around a screen: the router, the API, the toasts and a session. */
export function render(ui: ReactNode, { at = "/", route = "*", as = {} }: Around = {}) {
  const wrapper: RenderOptions["wrapper"] = ({ children }) => (
    <MemoryRouter initialEntries={[at]}>
      <Where />
      <ApiProvider>
        <ToastProvider>
          <SessionContext value={{ ...session, ...as }}>
            <Routes>
              <Route path={route} element={children} />
            </Routes>
          </SessionContext>
        </ToastProvider>
      </ApiProvider>
    </MemoryRouter>
  );
  return renderWith(ui, { wrapper });
}

/** Fails if axe finds something wrong. It cannot see colours here: tokens.test.ts measures the contrast. */
export async function expectAccessible(container: Element) {
  const { violations } = await axe.run(container, {
    rules: {
      "color-contrast": { enabled: false },
      // A component by itself is not a page.
      region: { enabled: false },
    },
  });
  expect(
    violations.map(({ id, help, nodes }) => ({ id, help, html: nodes.map((it) => it.html) })),
  ).toEqual([]);
}
