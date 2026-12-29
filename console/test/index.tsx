// What the tests use besides vitest.
import { render as renderWith } from "@testing-library/react";
import axe from "axe-core";
import { createContext, type ReactNode, use, useEffect, useState } from "react";
import { createMemoryRouter, RouterProvider, useLocation } from "react-router";
import { expect } from "vitest";

import type { Sentence } from "#lib/sentence";
import { ApiProvider, type Session, SessionContext } from "#api";
import { ToastProvider } from "#ui";

export { act, cleanup, fireEvent, screen, waitFor, within } from "@testing-library/react";
export { default as userEvent } from "@testing-library/user-event";
/** The headers that the page sends with each method, which the tests of the server send too. */
export { default as headersOfTheContract } from "../api/headers.json";
export { certificate } from "./certificate";
export { example, exampleKmip, exampleOf, refusedKmip, serveExamples } from "./example";
export { drawHook, pass } from "./hook";
export { lastKmip, misfitsOfKmip } from "./kmip";
export { oasis } from "./oasis";
export { type Asked, notYet, type Said, serve } from "./serve";
/** Draws something with nothing around: for what #test puts around by itself. */
export { render as renderAlone } from "@testing-library/react";

/** Who is here in a test that says nothing else: may look, and change nothing. */
export const session: Session = {
  product: {
    name: "Example KMS",
    version: "1.2.3",
    source: null,
    built_on: "an example" as Sentence,
  },
  client: { name: "operations" },
  user: { name: "ana" },
  may: ["look"],
  tenants: ["default"],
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

const Drawn = createContext<ReactNode>(null);

/** What is drawn now: the router keeps its routes, and a test may draw another thing. */
function Page() {
  return (
    <>
      <Where />
      {use(Drawn)}
    </>
  );
}

/** Draws something with what src/app/ puts around a screen: the router, the API, the toasts and a session. */
export function render(ui: ReactNode, { at = "/", route = "*", as = {} }: Around = {}) {
  function Everything({ children }: { children: ReactNode }) {
    // The one of the console, that can ask before a form with something written is left.
    const [router] = useState(() =>
      createMemoryRouter([{ path: route, element: <Page /> }], { initialEntries: [at] }),
    );
    return (
      <ApiProvider>
        <ToastProvider>
          <SessionContext value={{ ...session, ...as }}>
            <Drawn value={children}>
              <RouterProvider router={router} />
            </Drawn>
          </SessionContext>
        </ToastProvider>
      </ApiProvider>
    );
  }
  return renderWith(ui, { wrapper: Everything });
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
