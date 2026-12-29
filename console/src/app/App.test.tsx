import { afterEach, expect, test, vi } from "vitest";
import { createMemoryRouter } from "react-router";

import {
  act,
  example,
  exampleOf,
  expectAccessible,
  renderAlone,
  type Said,
  screen,
  serveExamples as serve,
  session,
  userEvent,
  waitFor,
  within,
} from "#test";
import { language } from "#i18n";

import type { Session } from "#api";

import { App } from "./App";
import { routes } from "./routes";
import { screens } from "./screens";
import { en } from "./texts.en";
import { es } from "./texts.es";

test("a look has its example, whatever the name in its path and its query", () => {
  expect(exampleOf("GET /api/v1/objects")).toEqual(example("listObjects"));
  expect(exampleOf("GET /api/v1/objects?state=Active&limit=50")).toEqual(example("listObjects"));
  expect(exampleOf("GET /api/v1/objects/a%2Fb")).toEqual(example("getObject"));
  expect(exampleOf("GET /api/v1/clients/a%20b/tickets?limit=50")).toEqual(example("listTickets"));
  expect(exampleOf("GET /api/v1/clients/a/keys")).toBeUndefined();
  expect(exampleOf("POST /api/v1/comparison/run")).toBeUndefined();
});

const signedOut: Said = { status: 401, code: "not_signed_in", product: { name: "Example KMS" } };

function open(path = "/") {
  const router = createMemoryRouter(routes, { initialEntries: [path] });
  return { router, ...renderAlone(<App router={router} />) };
}

async function signIn(user = "ana") {
  await userEvent.type(await screen.findByRole("textbox", { name: "User" }), user);
  await userEvent.type(screen.getByLabelText(/^Password/), "a password{Enter}");
}

const profile = () => screen.getByRole("button", { name: /^ana/ });

/** Opens the profile, and presses what signs out. */
async function signOut() {
  await userEvent.click(await screen.findByRole("button", { name: /^ana/ }));
  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
}

afterEach(() => {
  vi.useRealTimers();
});

test("the page waits for the server to say who is here, and says so", async () => {
  vi.stubGlobal("fetch", () => new Promise(() => undefined));
  const { container } = open();
  expect(screen.getByRole("status")).toHaveTextContent("Asking the server who is here");
  await expectAccessible(container);
});

test("if the server does not answer it says so, and tries again", async () => {
  let said: Said = { status: 503, code: "overloaded", detail: "Too many connections." };
  serve({ "GET /api/v1/session": () => said });
  const { container } = open();
  expect(await screen.findByRole("alert")).toHaveTextContent("Too many connections.");
  await expectAccessible(container);
  said = { json: session };
  await userEvent.click(screen.getByRole("button", { name: "Try again" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
});

test("whoever may not look is told, and sees nothing else", async () => {
  serve({ "GET /api/v1/session": { json: { ...session, may: [] } } });
  open();
  expect(
    await screen.findByRole("heading", { name: "You may not use the console" }),
  ).toBeInTheDocument();
  expect(screen.queryByRole("navigation")).toBeNull();
});

test("signing in with the keyboard opens the screen that was asked for", async () => {
  const asked = serve({
    "GET /api/v1/session": signedOut,
    "POST /api/v1/session": { json: { ...session, notices: ["Not for production."] } },
  });
  const { container } = open("/objects");
  const user = await screen.findByRole("textbox", { name: "User" });
  expect(screen.getByText("Example KMS")).toBeInTheDocument();
  expect(screen.queryByText(/session ended/)).toBeNull();
  await expectAccessible(container);
  // The flag and the sun are first, beside the title.
  await userEvent.keyboard("{Tab}{Tab}{Tab}");
  expect(user).toHaveFocus();
  await userEvent.keyboard("ana{Tab}a password{Enter}");
  expect(await screen.findByRole("heading", { level: 1, name: "Objects" })).toHaveFocus();
  expect(asked.find(({ method }) => method === "POST")?.body).toEqual({
    user: "ana",
    password: "a password",
  });
  expect(screen.getByRole("banner")).toHaveTextContent("Example KMS");
  expect(profile()).toHaveTextContent("operations");
  await expectAccessible(container);
});

test.each<[string, Said, string]>([
  [
    "a wrong user or password",
    { status: 401, code: "wrong_user_or_password", detail: "The user or the password is wrong." },
    "The user or the password is wrong.",
  ],
  [
    "too many attempts",
    { status: 429, code: "too_many_attempts", detail: "too many wrong passwords", retryAfter: 30 },
    "Too many attempts. Try again in 30 seconds.",
  ],
  [
    "no catalogue",
    { status: 503, code: "catalogue_unavailable", detail: "The catalogue does not answer." },
    "The catalogue does not answer.",
  ],
])("who does not get in is told why, and the password is not kept: %s", async (_, said, text) => {
  serve({ "GET /api/v1/session": signedOut, "POST /api/v1/session": said });
  const { container } = open();
  await signIn();
  expect(await screen.findByRole("alert")).toHaveTextContent(text);
  expect(screen.getByLabelText(/^Password/)).toHaveValue("");
  expect(screen.getByRole("textbox", { name: "User" })).toHaveValue("ana");
  expect(screen.queryByText(/session ended/)).toBeNull();
  await expectAccessible(container);
});

test("when the session ends the screens go away, and the page says it", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let said: Said = { json: session };
  serve({ "GET /api/v1/session": () => said });
  open("/objects");
  await screen.findByRole("heading", { level: 1, name: "Objects" });
  said = signedOut;
  await act(() => vi.advanceTimersByTimeAsync(60_000));
  expect(screen.getByRole("heading", { level: 1, name: "Sign in" })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent("Your session ended.");
  expect(screen.queryByRole("navigation")).toBeNull();
});

test("signing out goes back to signing in, and does not say that the session ended", async () => {
  serve({ "GET /api/v1/session": { json: session }, "DELETE /api/v1/session": { status: 204 } });
  open();
  await signOut();
  expect(await screen.findByRole("heading", { level: 1, name: "Sign in" })).toHaveFocus();
  expect(screen.queryByRole("alert")).toBeNull();
});

test("signing out of a session that is over already is no failure", async () => {
  serve({ "GET /api/v1/session": { json: session }, "DELETE /api/v1/session": signedOut });
  open();
  await signOut();
  expect(await screen.findByRole("heading", { level: 1, name: "Sign in" })).toBeInTheDocument();
  expect(screen.queryByText(/Could not sign out/)).toBeNull();
});

test("if signing out fails it says so, and who was here still is", async () => {
  serve({
    "GET /api/v1/session": { json: session },
    "DELETE /api/v1/session": { status: 503, code: "overloaded", detail: "Too many connections." },
  });
  open();
  await signOut();
  expect(await screen.findByText("Could not sign out: Too many connections.")).toBeInTheDocument();
  expect(screen.getByRole("navigation")).toBeInTheDocument();
});

test("when little is left of the session it is said once, without taking the focus", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let idle = 180;
  serve({
    "GET /api/v1/session": () => ({
      json: { ...session, ends_in: { idle_seconds: idle, longest_seconds: 28800 } },
    }),
  });
  open();
  await screen.findByRole("heading", { level: 1 });
  const messages = screen.getByRole("log");
  expect(messages).toBeEmptyDOMElement();
  const minute = async (left: number) => {
    idle = left;
    await act(() => vi.advanceTimersByTimeAsync(60_000));
  };
  await minute(120);
  expect(messages).toHaveTextContent("Your session ends in 2 minutes if you do nothing here.");
  expect(document.body).toHaveFocus();
  await minute(60);
  expect(within(messages).getAllByRole("button")).toHaveLength(1);
  // The page was used, and then left again.
  await minute(900);
  await minute(100);
  expect(within(messages).getAllByRole("button")).toHaveLength(2);
});

test.each([
  ["en", en],
  ["es", es],
] as const)("every screen opens, with its name as its heading: %s", async (chosen, t) => {
  language.choose(chosen);
  serve({ "GET /api/v1/session": { json: session } });
  open();
  const navigation = await screen.findByRole("navigation", { name: /Screens|Pantallas/ });
  for (const { name } of screens) {
    const label = t.screens[name];
    await userEvent.click(within(navigation).getByRole("link", { name: label }));
    const heading = await screen.findByRole("heading", { level: 1, name: label });
    if (name !== "overview") expect(heading).toHaveFocus();
    await waitFor(() => {
      expect(document.title).toBe(`${label} · Example KMS`);
    });
  }
});

test("in Spanish, from the sign-in to the screens, and what the server says stays as it is", async () => {
  language.choose("es");
  let said: Said = { status: 503, code: "catalogue_unavailable", detail: "connection refused" };
  serve({
    "GET /api/v1/session": signedOut,
    "POST /api/v1/session": () => said,
  });
  const { container } = open();
  await userEvent.type(await screen.findByRole("textbox", { name: "Usuario" }), "ana");
  const password = screen.getByLabelText(/^Contraseña/);
  await userEvent.type(password, "a password{Enter}");
  const alert = await screen.findByRole("alert");
  expect(alert).toHaveTextContent("El catálogo del servidor no responde.");
  expect(within(alert).getByText("connection refused")).toHaveAttribute("lang", "en");
  await expectAccessible(container);

  said = { json: { ...session, notices: ["Not for production."] } };
  await userEvent.type(password, "a password{Enter}");
  expect(await screen.findByRole("heading", { level: 1, name: "Resumen" })).toHaveFocus();
  expect(document.documentElement).toHaveAttribute("lang", "es");
  expect(screen.getByRole("link", { name: "Saltar al contenido" })).toBeInTheDocument();
  await userEvent.click(profile());
  expect(screen.getByRole("dialog", { name: "Perfil" })).toHaveTextContent(
    "Mirar, sin cambiar nada",
  );
  expect(screen.getByRole("button", { name: "Cerrar sesión" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "No apto para producción" }));
  expect(screen.getByRole("dialog", { name: "Avisos del servidor" })).toBeInTheDocument();
  expect(screen.getByText("Not for production.")).toHaveAttribute("lang", "en");
  await expectAccessible(container);
});

test("the language is chosen before signing in, and what is drawn already changes", async () => {
  serve({
    "GET /api/v1/session": signedOut,
    "POST /api/v1/session": { status: 401, code: "wrong_user_or_password" },
  });
  open();
  await signIn();
  expect(await screen.findByRole("alert")).toHaveTextContent("The user or the password is wrong.");
  await userEvent.click(screen.getByRole("button", { name: "Language: English" }));
  await userEvent.click(screen.getByRole("menuitemradio", { name: "Español" }));
  expect(screen.getByRole("heading", { level: 1, name: "Iniciar sesión" })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent(
    "El usuario o la contraseña no son correctos.",
  );
  expect(screen.getByRole("textbox", { name: "Usuario" })).toHaveValue("ana");
});

test("what the server is built on is always in sight, and its source is a press away", async () => {
  serve({ "GET /api/v1/session": { json: session } });
  open();
  expect(await screen.findByRole("contentinfo")).toHaveTextContent("an example");
  await userEvent.click(profile());
  expect(screen.getByText("Version 1.2.3")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Licence and source" }));
  expect(screen.getByRole("dialog", { name: "What this server is" })).toHaveTextContent(
    "an example",
  );
});

test("a path of no screen says so", async () => {
  serve({ "GET /api/v1/session": { json: session } });
  open("/nothing/here");
  expect(await screen.findByRole("heading", { level: 1, name: "Not found" })).toBeInTheDocument();
  expect(screen.getByText("/nothing/here")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("link", { name: "Go to the overview" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Overview" })).toBeInTheDocument();
});

test("a screen that breaks leaves the navigation standing", async () => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  serve({ "GET /api/v1/session": { json: session } });
  const broken = routes.map((shell) => ({
    ...shell,
    children: shell.children?.map((inside) => ({
      ...inside,
      children: [
        {
          path: "/",
          Component: () => {
            throw new Error("Something is wrong.");
          },
        },
      ],
    })),
  }));
  renderAlone(<App router={createMemoryRouter(broken as typeof routes)} />);
  expect(await screen.findByRole("alert")).toHaveTextContent("Something is wrong.");
  expect(screen.getByRole("navigation")).toBeInTheDocument();
});

test("the gallery opens in the development build", async () => {
  serve({ "GET /api/v1/session": { json: session } });
  open("/components");
  // Every component is brought here, and only here: it takes longer than what a screen has to appear.
  const title = { level: 1, name: "Components" };
  expect(await screen.findByRole("heading", title, { timeout: 20_000 })).toBeInTheDocument();
  // Some of the examples are whole pages, and the window still has the name of this one.
  expect(screen.getByRole("heading", { level: 2, name: "PlainPage" })).toBeInTheDocument();
  expect(Array.from(document.head.querySelectorAll("title"), (it) => it.textContent)).toEqual([
    "Components · Example KMS",
  ]);
  await userEvent.selectOptions(screen.getByRole("combobox", { name: "Component" }), "Button");
  expect(screen.getAllByRole("heading", { level: 2 }).map((it) => it.textContent)).toEqual([
    "Button",
  ]);
}, 30_000);

test("signing out with something that is not saved asks first", async () => {
  const asked = serve({
    "GET /api/v1/session": { json: { ...session, may: ["look", "change"] } },
    "DELETE /api/v1/session": { status: 204 },
  });
  open("/configuration?setting=limits.max_depth");
  const depth = await screen.findByRole("textbox", {
    name: "The deepest nesting of structures in a request",
  });
  await userEvent.clear(depth);
  await userEvent.type(depth, "8");
  await signOut();
  const dialog = await screen.findByRole("dialog", { name: "Sign out without saving?" });
  await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(depth).toHaveValue("8");
  expect(asked.some(({ method }) => method === "DELETE")).toBe(false);
  await signOut();
  await userEvent.click(
    within(await screen.findByRole("dialog")).getByRole("button", { name: "Sign out" }),
  );
  expect(await screen.findByRole("heading", { level: 1, name: "Sign in" })).toBeInTheDocument();
});

test("the box to go to asks the server for nothing until one goes somewhere", async () => {
  const asked = serve({ "GET /api/v1/session": { json: session } });
  const { router } = open("/metrics");
  await screen.findByRole("heading", { level: 1, name: "Metrics" });
  const before = asked.length;
  const goTo = async (text: string) => {
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.type(screen.getByRole("searchbox", { name: "Go to" }), text);
  };
  // A UUID is one though it was pasted without its dashes.
  await goTo("6F0C3A52 9D1E4C7B8A250BE3F1D4C960");
  expect(asked).toHaveLength(before);
  await userEvent.keyboard("{Enter}");
  expect(router.state.location.pathname).toBe("/objects/6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960");
  await goTo("payroll 2026{Enter}");
  expect(router.state.location.search).toBe("?query=%22payroll%202026%22");
  // The screen is the same, and one goes on from its beginning.
  await goTo("payroll 2027{Enter}");
  await waitFor(() => {
    expect(router.state.location.search).toBe("?query=%22payroll%202027%22");
  });
  expect(screen.getByRole("heading", { level: 1, name: "Objects" })).toHaveFocus();
  await goTo("audit{Enter}");
  expect(await screen.findByRole("heading", { level: 1, name: "Audit trail" })).toHaveFocus();
});

test("the box to go to finds what is begun from a screen and the operations of KMIP, those that the client may", async () => {
  const mine: Session = { ...session, may: ["look", "kmip"] };
  const operations = ["Create", "Encrypt", "ReKey"];
  serve({
    "GET /api/v1/session": { json: mine },
    "GET /api/v1/kmip": { json: { ...example("getKmip"), operations } },
  });
  const { router } = open("/metrics");
  await screen.findByRole("heading", { level: 1, name: "Metrics" });
  await userEvent.keyboard("{Control>}k{/Control}");
  const box = screen.getByRole("searchbox", { name: "Go to" });
  const dialog = within(screen.getByRole("dialog", { name: "Go to" }));
  const found = async (text: string) => {
    await userEvent.clear(box);
    await userEvent.type(box, text);
    return dialog.queryAllByRole("link").map((it) => it.getAttribute("href"));
  };
  await waitFor(async () => {
    expect(await found("re-key")).toContain("/kmip/operations/ReKey");
  });
  expect(await found("key pair")).not.toContain("/kmip/create-pair");
  expect(await found("encrypt")).toEqual(
    expect.arrayContaining(["/kmip/use/Encrypt", "/kmip/operations/Encrypt"]),
  );
  // As KMIP says it, though the page has another word.
  expect((await found("create a key"))[0]).toBe("/kmip/create");
  await userEvent.keyboard("{Enter}");
  expect(router.state.location.pathname).toBe("/kmip/create");
});

test("an identifier is looked for in the tenant of every server, and in each other that was seen", async () => {
  serve({ "GET /api/v1/session": { json: session } });
  const { router } = open("/");
  await screen.findByRole("heading", { level: 1, name: "Overview" });
  const text = "6f0c3a52-9d1e-4c7b-8a25-0be3f1d4c960";
  const look = async () => {
    await userEvent.keyboard("{Control>}k{/Control}");
    await userEvent.type(screen.getByRole("searchbox", { name: "Go to" }), text);
  };
  await look();
  expect(screen.queryByText(/tenant/i)).toBeNull();
  await userEvent.keyboard("{Escape}");
  // The list names another: no call was made to know it.
  await userEvent.click(screen.getByRole("link", { name: "Objects" }));
  await screen.findAllByText("Tenant: acme");
  await look();
  expect(screen.getByText(/looked for in the tenant default/)).toBeInTheDocument();
  await userEvent.click(
    screen.getByRole("link", { name: `The object with the identifier ${text} in the tenant acme` }),
  );
  expect(router.state.location.pathname + router.state.location.search).toBe(
    `/objects/${text}?tenant=acme`,
  );
});

test("a form that was being written when the session ended is as it was for who signs in again, but for its secrets", async () => {
  let isHere = true;
  const mine: Session = { ...session, may: ["look", "kmip"] };
  serve({
    "GET /api/v1/session": () => (isHere ? { json: mine } : signedOut),
    "GET /api/v1/status": () => (isHere ? { json: example("getStatus") } : signedOut),
    "POST /api/v1/kmip/operations/*": signedOut,
    "POST /api/v1/session": () => {
      isHere = true;
      return { json: mine };
    },
  });
  open("/kmip/register");
  await userEvent.click(await screen.findByRole("radio", { name: "A secret, such as a password" }));
  await userEvent.type(screen.getByRole("textbox", { name: "Name" }), "door");
  await userEvent.type(screen.getByLabelText(/^The bytes: Text/), "open sesame");
  isHere = false;
  await userEvent.click(screen.getByRole("button", { name: "Register it" }));
  expect(await screen.findByRole("heading", { level: 1, name: "Sign in" })).toBeInTheDocument();
  expect(screen.getByRole("alert")).toHaveTextContent(/What ana was writing is still there/);
  expect(document.body.innerHTML).not.toContain("open sesame");
  await signIn();
  expect(await screen.findByRole("textbox", { name: "Name" })).toHaveValue("door");
  expect(screen.getByLabelText(/^The bytes: Text/)).toHaveValue("");
  expect(screen.queryByRole("heading", { name: "Sign in" })).toBeNull();
});

test("whoever else signs in finds nothing of what was being written", async () => {
  let who = "ana";
  const of = (name: string) => ({ json: { ...session, may: ["look", "kmip"], user: { name } } });
  serve({
    "GET /api/v1/session": () => (who === "" ? signedOut : of(who)),
    "POST /api/v1/kmip/operations/*": signedOut,
    "POST /api/v1/session": () => {
      who = "eve";
      return of(who);
    },
  });
  open("/kmip/create");
  await userEvent.type(await screen.findByRole("textbox", { name: "Name" }), "mine");
  who = "";
  await userEvent.click(screen.getByRole("button", { name: "Make the key" }));
  await signIn("eve");
  expect(await screen.findByRole("textbox", { name: "Name" })).toHaveValue("");
});

test("the notices of the server are whole behind a label of the bar, and without any there is none", async () => {
  const notices = ["Not for production.", "It has one maintainer."];
  serve({ "GET /api/v1/session": { json: { ...session, notices } } });
  const { unmount } = open();
  const label = await screen.findByRole("button", { name: "Not for production" });
  expect(screen.getByRole("banner")).toContainElement(label);
  await userEvent.click(label);
  const dialog = screen.getByRole("dialog", { name: "Notices of the server" });
  for (const notice of notices) expect(within(dialog).getByText(notice)).toBeVisible();
  unmount();
  serve({ "GET /api/v1/session": { json: session } });
  open();
  await screen.findByRole("banner");
  expect(screen.queryByRole("button", { name: "Not for production" })).toBeNull();
});

test("the profile says who is here, what they may do and when the session ends, and has the two choices", async () => {
  serve({ "GET /api/v1/session": { json: { ...session, may: ["look", "change", "kmip"] } } });
  const { container } = open();
  await userEvent.click(await screen.findByRole("button", { name: /^ana/ }));
  const panel = screen.getByRole("dialog", { name: "Profile" });
  expect(panel).toHaveTextContent("Look and change things; use KMIP");
  expect(panel).toHaveTextContent(
    "In 15 minutes if you do nothing here, and in 8 hours in any case",
  );
  await expectAccessible(container);
  await userEvent.click(within(panel).getByRole("radio", { name: "Dark" }));
  expect(document.documentElement.dataset.theme).toBe("dark");
  await userEvent.click(within(panel).getByRole("radio", { name: "Español" }));
  expect(within(panel).getByRole("button", { name: "Cerrar sesión" })).toBeVisible();
});
