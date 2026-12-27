// What the tests use besides vitest.
import { render as renderWith, type RenderOptions } from "@testing-library/react";
import axe from "axe-core";
import { type ReactNode, useEffect } from "react";
import { MemoryRouter, useLocation } from "react-router";
import { expect, vi } from "vitest";

import { ApiProvider, type Session, SessionContext } from "#api";
import { ToastProvider } from "#ui";

export { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
export { default as userEvent } from "@testing-library/user-event";
/** Draws something with nothing around: for what #test puts around by itself. */
export { render as renderAlone } from "@testing-library/react";

/** Who is here in a test that says nothing else: may look, and change nothing. */
export const session: Session = {
  product: { name: "Example KMS", version: "1.2.3", built_on: "an example" },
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
  /** What is different in the session. */
  as?: Partial<Session>;
}

/** Draws something with what src/app/ puts around a screen: the router, the API, the toasts and a session. */
export function render(ui: ReactNode, { at = "/", as = {} }: Around = {}) {
  const wrapper: RenderOptions["wrapper"] = ({ children }) => (
    <MemoryRouter initialEntries={[at]}>
      <Where />
      <ApiProvider>
        <ToastProvider>
          <SessionContext value={{ ...session, ...as }}>{children}</SessionContext>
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

/** What the server answers in a test: a JSON, or a status with its problem. */
export type Said =
  | { json: unknown }
  | {
      status: number;
      code?: string;
      detail?: string;
      retryAfter?: number;
      product?: { name: string };
    };

export interface Asked {
  method: string;
  path: string;
  headers: Headers;
  body: unknown;
}

/**
 * Stands for the server: `{ "GET /api/v1/nodes": { json: [] } }`. An answer may be a function, to say
 * another thing each time. What nobody foresaw fails the test. Gives the list of what was asked.
 */
export function serve(answers: Record<string, Said | ((asked: Asked) => Said)>): Asked[] {
  const all: Asked[] = [];
  vi.stubGlobal("fetch", (path: string, init: RequestInit) => {
    const asked: Asked = {
      method: init.method ?? "GET",
      path,
      headers: new Headers(init.headers),
      body: typeof init.body === "string" ? JSON.parse(init.body) : undefined,
    };
    all.push(asked);
    const answer = answers[`${asked.method} ${path}`];
    if (answer === undefined)
      throw new Error(`The test does not say what ${asked.method} ${path} answers.`);
    const said = typeof answer === "function" ? answer(asked) : answer;
    if ("json" in said) {
      return Promise.resolve(Response.json(said.json));
    }
    const { status, retryAfter, ...problem } = said;
    if (status === 204) return Promise.resolve(new Response(null, { status }));
    return Promise.resolve(
      new Response(JSON.stringify({ type: "about:blank", status, ...problem }), {
        status,
        headers: {
          "Content-Type": "application/problem+json",
          ...(retryAfter === undefined ? {} : { "Retry-After": String(retryAfter) }),
        },
      }),
    );
  });
  return all;
}
