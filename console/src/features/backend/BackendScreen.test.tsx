import { expect, test } from "vitest";

import type { Schemas } from "#api";
import type { Sentence } from "#lib/sentence";
import { language } from "#i18n";
import {
  example,
  expectAccessible,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  within,
} from "#test";

import { BackendScreen } from "./BackendScreen";

const plugin = example("getPlugin");
const server = example("getServer");

function open(is: Said = { json: plugin }, has: Said = { json: server }) {
  const asked = serve({ "GET /api/v1/plugin": is, "GET /api/v1/server": has });
  return { asked, ...render(<BackendScreen />) };
}

test("the plugin, its calls and what it can do, each with what it means", async () => {
  const { container, asked } = open();
  expect(await screen.findByText("The backend works")).toBeInTheDocument();
  expect(screen.getByText("Inside the server")).toBeInTheDocument();
  expect(screen.getByText("of 64 at once")).toBeInTheDocument();
  expect(screen.getByText("30 seconds")).toBeInTheDocument();
  expect(
    screen.getByText("The keys are sealed inside the catalogue, and the backend keeps nothing."),
  ).toBeInTheDocument();
  expect(screen.getByText("16 MiB")).toBeInTheDocument();
  expect(screen.getByText("Software")).toBeInTheDocument();
  const calls = screen.getByRole("table", { name: "Each call, with the keys that it takes" });
  const making = within(calls).getByRole("row", { name: /^Makes a key/ });
  expect(making).toHaveTextContent("CreateKey");
  expect(making).toHaveTextContent("Symmetric keys");
  expect(within(making).getByText("AES 128, 192, 256")).toBeInTheDocument();
  expect(within(calls).getByRole("row", { name: /^Gives random bytes/ })).toHaveTextContent(
    "Any, or it is not about a key",
  );
  expect(screen.queryByRole("heading", { name: "Libraries of others" })).toBeNull();
  expect(await screen.findByText("The server announces no profile")).toBeInTheDocument();
  await expectAccessible(container);
  // What the server is does not change while it runs.
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(asked.map(({ path }) => path).sort()).toEqual([
    "/api/v1/plugin",
    "/api/v1/plugin",
    "/api/v1/server",
  ]);
});

const why = "the token does not answer" as Sentence;
test.each<[Schemas["BackendState"]["state"], string, string]>([
  ["down", "The backend does not answer", "El backend no responde"],
  [
    "degraded",
    "The backend works, and says that something is wrong",
    "El backend funciona, y dice que algo va mal",
  ],
  [
    "settling",
    "The backend is back, and is not used yet",
    "El backend ha vuelto, y todavía no se usa",
  ],
])("a backend that is %s says why, in both languages", async (state, english, spanish) => {
  const { unmount } = open({ json: { ...plugin, backend: { state, why } } });
  expect(await screen.findByText(english)).toBeInTheDocument();
  expect(screen.getByText(why)).toHaveAttribute("lang", "en");
  expect(screen.queryAllByRole("link", { name: "See the journal" })).toHaveLength(
    state === "settling" ? 1 : 0,
  );
  unmount();
  language.choose("es");
  open({ json: { ...plugin, backend: { state, why } } });
  expect(await screen.findByText(spanish)).toBeInTheDocument();
  expect(screen.getByText(why)).toHaveAttribute("lang", "en");
});

test("a plugin apart, with what it keeps, what it loaded and a call that this page does not know", async () => {
  const sha256 = "ab".repeat(32);
  const { container } = open(
    {
      json: {
        ...plugin,
        process: { socket: "/run/plugin.sock", user_id: 994 },
        capabilities: {
          ...plugin.capabilities,
          storage: "Resident",
          keeps: ["State", "CryptographicUsageMask"],
          supports: [{ call: "Derive", class: "Symmetric", algorithm: null, lengths: [] }],
          loaded: [{ path: "/usr/lib/token.so", sha256 }],
        },
      },
    },
    {
      json: {
        ...server,
        kmip: { ...server.kmip, profiles: [{ name: "Baseline Server", version: "2.1" }] },
      },
    },
  );
  expect(await screen.findByText("/run/plugin.sock")).toBeInTheDocument();
  expect(screen.getByText("In a process of its own, of the user 994")).toBeInTheDocument();
  expect(screen.getByText("CryptographicUsageMask")).toBeInTheDocument();
  expect(screen.getByRole("row", { name: /^Derive/ })).toHaveTextContent("Symmetric keys");
  expect(screen.getByRole("row", { name: /^\/usr\/lib\/token\.so/ })).toHaveTextContent(sha256);
  expect(await screen.findByRole("row", { name: "Baseline Server 2.1" })).toBeInTheDocument();
  await expectAccessible(container);
});

test("in Spanish", async () => {
  language.choose("es");
  open();
  expect(await screen.findByText("Dentro del servidor")).toBeInTheDocument();
  const calls = screen.getByRole("table", { name: "Cada llamada, con las claves que admite" });
  expect(within(calls).getByRole("row", { name: /^Crea una clave\s*CreateKey/ })).toHaveTextContent(
    "Claves simétricas",
  );
  expect(await screen.findByText("El servidor no anuncia ningún perfil")).toBeInTheDocument();
});

test("what the server does in KMIP is said, and each operation with its versions when it is opened", async () => {
  open({ json: plugin });
  const kmip = within(await screen.findByRole("region", { name: "What the server does in KMIP" }));
  const { object_types, operations } = example("getServer").kmip;
  expect(kmip.getByText(object_types.join(", "))).toBeInTheDocument();
  await userEvent.click(kmip.getByText("Each operation, and in which versions of KMIP"));
  expect(await kmip.findAllByRole("row")).toHaveLength(operations.length + 1);
});

test("a plugin with no optional call says so", async () => {
  open({ json: { ...plugin, capabilities: { ...plugin.capabilities, supports: [] } } });
  expect(await screen.findByText("None but those that every plugin answers.")).toBeInTheDocument();
});

test("while it comes it says so, and each part fails by itself", async () => {
  open(
    { status: 500, code: "internal" },
    { status: 503, code: "catalogue_unavailable", detail: "no route" },
  );
  expect(screen.getAllByRole("status").map((it) => it.textContent)).toEqual([
    "Loading the plugin",
    "Loading the profiles",
  ]);
  const failed = await screen.findAllByRole("alert");
  expect(failed).toHaveLength(2);
  expect(failed[0]).toHaveTextContent("The server failed, and its log says why.");
  expect(failed[1]).toHaveTextContent("The catalogue of the server does not answer.");
  expect(screen.getAllByRole("button", { name: "Try again" })).toHaveLength(2);
});
