import { beforeEach, expect, test, vi } from "vitest";

import { language } from "#i18n";
import {
  act,
  type Asked,
  example,
  expectAccessible,
  fireEvent,
  notYet,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  waitFor,
  where,
  within,
} from "#test";

import { ConfigurationScreen } from "./ConfigurationScreen";
import { everySetting, placesOf, type Setting, type Whole } from "./settings";
import { type Block, type Value, valueAt } from "./tree";

const { settings } = example("describeConfiguration");
const configuration = example("getConfiguration");

type Answers = Parameters<typeof serve>[0];

/** The server, with the configuration of the contract unless another is said. */
const serveWith = (more: Answers = {}, changed: Partial<typeof configuration> = {}) =>
  serve({
    "GET /api/v1/configuration": { json: { ...configuration, ...changed } },
    "GET /api/v1/configuration/description": { json: { settings } },
    ...more,
  });

const look = { may: ["look" as const], client: { name: "operators" } };
const change = { may: ["look" as const, "change" as const], client: { name: "operators" } };

const draw = (as = change, setting?: string) =>
  render(<ConfigurationScreen />, {
    at: `/configuration${setting === undefined ? "" : `?setting=${encodeURIComponent(setting)}`}`,
    as,
  });

const placed = (path: string) =>
  document.querySelector<HTMLElement>(`[data-path="${CSS.escape(path)}"]`);

/** Goes to a setting as another screen would, and gives what has the focus there. */
async function at(path: string) {
  await waitFor(() => {
    expect(document.activeElement).toHaveAttribute("data-path", path);
  });
  return document.activeElement as HTMLElement;
}

/** The group of the list with that name in the file. */
const tab = (group: string) => screen.getByRole("tab", { name: new RegExp(`\\b${group}\\b`) });

/** Goes through every group, and opens all that is closed in each. */
async function openAll() {
  await settle();
  for (const group of screen.getAllByRole("tab")) {
    fireEvent.click(group);
    await waitFor(() => {
      expect(group).toHaveAttribute("aria-selected", "true");
    });
    for (;;) {
      const closed = document.querySelectorAll<HTMLDetailsElement>(
        "[role=tabpanel][id] details:not([open])",
      );
      if (closed.length === 0) break;
      await act(async () => {
        // What is inside is drawn when the browser says that it opened, which on a machine with work takes its time.
        await Promise.all(
          Array.from(closed, (it) => {
            const opened = new Promise((resolve) => {
              it.addEventListener("toggle", resolve, { once: true });
            });
            it.open = true;
            return opened;
          }),
        );
      });
    }
  }
}

const settle = () => screen.findByRole("tab", { name: /\blisten\b/ });

beforeEach(() => {
  // jsdom has no CSS.escape, and the paths of the tests need none.
  vi.stubGlobal("CSS", { escape: (text: string) => text });
});

/**
 * A file with everything that is described: every block, one of each list, and of what may be several things the one
 * that `nth` says, or the last there is.
 */
function filled(of: readonly Setting[], nth: number): Block {
  const pick = <It,>(all: readonly It[]) => all[Math.min(nth, all.length - 1)] as It;
  const valueOf = (setting: Setting): Value => {
    switch (setting.kind) {
      case "boolean":
        return !setting.default;
      case "integer":
      case "duration":
      case "size":
        return setting.minimum;
      case "choice":
        return pick(setting.choices).value;
      case "list":
        return [valueOf(setting.items)];
      case "block":
        return filled(setting.settings, nth);
      case "secret":
      case "free":
        return { secret: "set", from: setting.path };
      default:
        return "x";
    }
  };
  return Object.fromEntries(
    of.flatMap((setting) => {
      if (setting.kind === "one_of") return Object.entries(filled([pick(setting.options)], nth));
      const settled = setting.kind === "cases" ? pick(setting.cases).setting : setting;
      return [[setting.key ?? "", valueOf(settled)]];
    }),
  );
}

/** The files that together have every setting: one for each case of the plugin. */
function wholes(): Whole[] {
  const plugins: Block[] = [
    { name: "acme" },
    { name: "software" },
    { name: "kmip" },
    { name: "b" },
  ];
  return plugins.map((plugin, nth) => {
    const tree = filled(settings, nth);
    const { process, ...inside } = tree.plugin as Block;
    // `process` is what makes the first case.
    return {
      settings,
      tree: { ...tree, plugin: { ...inside, ...(nth === 0 && { process }), ...plugin } },
    };
  });
}

test.each([
  ["with its control for who may change it", change],
  ["with its value for who may only look", look],
])(
  "every setting that the server describes is drawn, %s",
  async (_, as) => {
    const drawn = new Set<string>();
    for (const whole of wholes()) {
      serveWith(
        {},
        {
          configuration: whole.tree as typeof configuration.configuration,
          waits_for_a_restart: [],
        },
      );
      const { unmount } = draw(as);
      await openAll();
      for (const { setting, path } of placesOf(whole)) {
        // Of what is one of several, the one that this file has: the others are of another.
        if (valueAt(whole.tree, path) === undefined) continue;
        if (setting.kind === "one_of") {
          // It is not written itself: its place is that of the one that is chosen.
          const inside = placed(path)?.parentElement ?? document.body;
          const called = within(inside).queryAllByText("Certificate", { exact: false });
          expect(called, setting.id).not.toHaveLength(0);
        } else {
          // A machine with work takes its time to draw what was opened.
          await waitFor(() => {
            expect(placed(path), `${setting.id} at ${path}`).not.toBeNull();
          });
          const boxOf = (place: Element | null | undefined) =>
            place?.localName === "summary" ? place.parentElement : place;
          if (as === change) {
            const controls = "input, select, textarea, button";
            // Nor is what a part has inside drawn with the part.
            await waitFor(() => {
              const box = boxOf(placed(path));
              expect(
                box?.matches(controls) === true || box?.querySelector(controls),
                path,
              ).toBeTruthy();
            });
          } else {
            const box = boxOf(placed(path));
            expect(box?.querySelector("input:not([type=search]), select, textarea")).toBeNull();
          }
        }
        drawn.add(setting.id);
        // One of a list with no blocks has the control of the list, which says what each is.
        if (setting.kind === "list" && setting.items.kind !== "block") {
          expect(
            screen.getAllByText(setting.items.summary.replaceAll("`", "")).length,
          ).toBeGreaterThan(0);
          drawn.add(setting.items.id);
        }
      }
      unmount();
    }
    // Counted in what the contract says, and not with the code that draws it. `cases` is what its case is.
    const all = JSON.stringify(settings).match(/"id":/g) ?? [];
    const cases = everySetting(settings).filter((it) => it.kind === "cases");
    expect(drawn.size).toBe(all.length - cases.length);
  },
  60_000,
);

/** A setting that nobody has seen, of a kind. */
const unseen = (kind: string, more: object = {}, key: string | null = `new_${kind}`) => ({
  id: `new.${key ?? kind}`,
  key,
  path: `new.${key ?? kind}`,
  kind,
  summary: `What ${key ?? kind} does.`,
  required: false,
  takes_effect: "restart",
  page: "docs/new.md",
  ...more,
});

const news = [
  unseen("boolean", { default: false }),
  unseen("integer", { default: 3, minimum: 1, maximum: 9, unit: "bits" }),
  unseen("duration", { minimum: 1, maximum: null }),
  unseen("size", { default: 1024, minimum: 1, maximum: null }),
  unseen("text", { known: [{ value: "a" }] }),
  unseen("choice", { choices: [{ value: "one" }, { value: "two" }] }),
  unseen("choice", { choices: [{ value: "red", summary: "Red." }] }, "new_explained"),
  unseen("file", { private: true, whole_path: true }),
  unseen("address", { names: false }),
  unseen("fingerprint"),
  unseen("secret", { format: "password_hash" }),
  unseen("free"),
  unseen("list", { minimum_items: 0, items: unseen("text", {}, null) }),
  unseen(
    "list",
    { minimum_items: 0, items: unseen("integer", { minimum: 1, maximum: 9 }, null) },
    "new_numbers",
  ),
  unseen(
    "list",
    {
      minimum_items: 0,
      items: unseen("block", { turns_on: false, settings: [unseen("text", {}, "inside")] }, null),
    },
    "new_blocks",
  ),
  unseen("block", { turns_on: true, settings: [unseen("text", {}, "within")] }),
  unseen(
    "one_of",
    {
      title: "One of them",
      options: [
        unseen("integer", { minimum: 1, maximum: 9 }, "this"),
        unseen("boolean", { default: false }, "that"),
      ],
    },
    null,
  ),
  unseen("cases", { cases: [{ name: "all", when: [], setting: unseen("text", {}, "new_cases") }] }),
  // One that a server of tomorrow has.
  unseen("colour"),
];

const newGroup = {
  ...unseen("block", { turns_on: false, settings: news }, "new"),
  path: "new",
};

test("a setting that nobody has seen is drawn by its kind, and can be changed", async () => {
  const answers = { "GET /api/v1/configuration/description": { json: { settings: [newGroup] } } };
  const asked = serveWith(
    {
      ...answers,
      "POST /api/v1/configuration/validate": { json: { ...example("validateConfiguration") } },
    },
    { configuration: {}, waits_for_a_restart: [], not_read_again: null },
  );
  const { container } = draw(change, "new");
  await userEvent.click(await screen.findByRole("checkbox", { name: "What new_boolean does" }));
  await userEvent.type(screen.getByRole("textbox", { name: "What new_integer does" }), "5");
  await userEvent.type(screen.getByRole("textbox", { name: "What new_duration does" }), "90");
  await userEvent.type(screen.getByRole("textbox", { name: "What new_size does" }), "2");
  await userEvent.type(screen.getByRole("combobox", { name: "What new_text does" }), "b");
  await userEvent.selectOptions(
    screen.getByRole("combobox", { name: "What new_choice does" }),
    "two",
  );
  await userEvent.click(screen.getByRole("radio", { name: "red" }));
  await userEvent.type(screen.getByRole("textbox", { name: "What new_file does" }), "/new.pem");
  await userEvent.type(
    screen.getByRole("textbox", { name: "What new_address does" }),
    "127.0.0.1:1",
  );
  fireEvent.change(screen.getByRole("textbox", { name: "What new_fingerprint does" }), {
    target: { value: "5f".repeat(32) },
  });
  expect(screen.getByRole("group", { name: "What new_secret does" })).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Add to new_list" }));
  await userEvent.type(screen.getByRole("textbox", { name: "What new_list does, 1" }), "first");
  await userEvent.click(screen.getByRole("button", { name: "Add to new_numbers" }));
  await userEvent.type(screen.getByRole("textbox", { name: "What new_numbers does, 1" }), "7");
  await userEvent.click(screen.getByRole("button", { name: "Add to new_blocks" }));
  await userEvent.type(await screen.findByRole("textbox", { name: "What inside does" }), "in");
  await userEvent.click(screen.getByRole("switch", { name: "What new_block does" }));
  await userEvent.type(screen.getByRole("textbox", { name: "What within does" }), "in");
  await userEvent.click(screen.getByRole("radio", { name: "What that does" }));
  await userEvent.click(screen.getByRole("radio", { name: "What this does" }));
  await userEvent.type(screen.getByRole("textbox", { name: /^What this does/ }), "4");
  await userEvent.type(screen.getByRole("textbox", { name: "What new_cases does" }), "case");
  const free = within(screen.getByRole("group", { name: "What new_free does" }));
  fireEvent.change(free.getByRole("textbox"), { target: { value: '{"pin": 1}' } });
  await userEvent.click(free.getByRole("button", { name: "Use this one" }));
  expect(screen.getByText("What new_colour does")).toBeInTheDocument();
  expect(screen.getByText(/does not know this kind of setting/)).toBeInTheDocument();
  await expectAccessible(container);

  await userEvent.click(screen.getByRole("button", { name: "Check the change" }));
  await screen.findByText(/thing to mend/);
  expect(asked.at(-1)?.body).toEqual({
    version: configuration.version,
    configuration: {
      new: {
        new_boolean: true,
        new_integer: 5,
        new_duration: 90,
        new_size: 2,
        new_text: "b",
        new_choice: "two",
        new_explained: "red",
        new_file: "/new.pem",
        new_address: "127.0.0.1:1",
        new_fingerprint: "5f".repeat(32),
        new_free: { pin: 1 },
        new_list: ["first"],
        new_numbers: [7],
        new_blocks: [{ inside: "in" }],
        new_block: { within: "in" },
        this: 4,
        new_cases: "case",
      },
    },
  });
});

test("a secret is not drawn, though it is a text", async () => {
  const hash = "$pbkdf2-sha256$i=600000$salt$hash";
  const answers = { "GET /api/v1/configuration/description": { json: { settings: [newGroup] } } };
  const written = { configuration: { new: { new_secret: hash } }, waits_for_a_restart: [] };
  for (const as of [look, change]) {
    serveWith(answers, written);
    const { container, unmount } = draw(as, "new");
    await at("new");
    expect(await screen.findByText("What new_secret does")).toBeInTheDocument();
    expect(container).not.toHaveTextContent("salt");
    unmount();
  }
});

test("one of an unseen kind, and one that is not described, are seen by who may only look too", async () => {
  const running = { new: { new_colour: { secret: "set", from: "new.new_colour" } } };
  serveWith(
    { "GET /api/v1/configuration/description": { json: { settings: [newGroup] } } },
    {
      configuration: { ...running, forgotten: { secret: "set", from: "forgotten" } },
      waits_for_a_restart: [],
    },
  );
  draw(look, "new");
  await at("new");
  expect(await screen.findByText("What new_colour does")).toBeInTheDocument();
  await userEvent.click(tab("forgotten"));
  expect(await screen.findByText(/does not describe this setting/)).toBeInTheDocument();
});

test.each([
  ["GET /api/v1/configuration", "the configuration"],
  ["GET /api/v1/configuration/description", "the description of the settings"],
])(
  "while %s is coming it says so, and when it fails why and how to try again",
  async (call, what) => {
    let answer: (said: Said) => void = () => undefined;
    let times = 0;
    serveWith({
      [call]: () => {
        times += 1;
        return times === 1
          ? new Promise<Said>((resolve) => (answer = resolve))
          : { json: call.endsWith("description") ? { settings } : configuration };
      },
    });
    draw(look);
    await waitFor(() => {
      expect(screen.getByRole("status")).toHaveTextContent(what);
    });
    answer({ status: 503, code: "catalogue_unavailable", detail: "the catalogue is not there" });
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("The catalogue of the server does not answer.");
    expect(alert).toHaveTextContent("catalogue_unavailable");
    await userEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await settle()).toBeInTheDocument();
  },
);

test("a server that describes nothing", async () => {
  serveWith({ "GET /api/v1/configuration/description": { json: { settings: [] } } });
  draw();
  expect(await screen.findByText("The server describes no setting")).toBeInTheDocument();
});

test("what there is to know of the file is said before anything else", async () => {
  serveWith({}, { changed_since: true });
  const { container } = draw();
  await settle();
  expect(screen.getByText(/refused when it was read again/)).toBeInTheDocument();
  expect(screen.getByText("clients[1].name")).toBeInTheDocument();
  expect(screen.getByText("is missing")).toHaveAttribute("lang", "en");
  expect(screen.getByText("The file is another now than the one that was refused.")).toBeVisible();
  const row = within(screen.getByRole("table", { name: "What waits for a restart" }));
  expect(row.getByRole("row", { name: /limits\.max_connections 256 512/ })).toBeInTheDocument();
  // The list of the groups is worth reading.
  expect(tab("limits")).toHaveAccessibleName(
    "How much a client may take limits 1 waits 1 not default",
  );
  expect(tab("clients")).toHaveAccessibleName(/4 entries$/);
  expect(tab("journal")).toHaveAccessibleName("What was left half done journal");
  await expectAccessible(container);
});

test("somebody wrote in the file, and nobody has read it", async () => {
  serveWith({}, { changed_since: true, not_read_again: null });
  draw();
  expect(
    await screen.findByText("Somebody has written in the file since it was read"),
  ).toBeVisible();
});

test("a lab has no file: nothing is offered that it cannot do", async () => {
  serveWith({}, { file: null });
  draw();
  expect(await screen.findByText(/This server is a lab/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Read the file again" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Check the change" })).toBeNull();
});

test("who may only look sees values, and what each is", async () => {
  serveWith();
  const { container } = draw(look, "limits.max_connections");
  const row = await at("limits.max_connections");
  // What it runs with, and not what the file says.
  expect(row).toHaveTextContent("256");
  expect(row).toHaveTextContent("Waits for a restartThe file says: 512");
  expect(row).toHaveTextContent("It is the default.");
  expect(row).toHaveTextContent("At least 1.");
  // What is of the whole group is said once.
  expect(row).not.toHaveTextContent("restart.");
  expect(screen.getAllByText("What is changed here needs a restart.")).toHaveLength(1);
  expect(screen.queryByRole("button", { name: "Check the change" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Read the file again" })).toBeNull();
  expect(screen.getByText(/To change something, the client needs/)).toBeInTheDocument();
  await userEvent.click(tab("clients"));
  await userEvent.click(await screen.findByText("reports"));
  await userEvent.click(await screen.findByText("ana"));
  expect(await screen.findByText("Set, and not shown")).toBeInTheDocument();
  await expectAccessible(container);
});

test("an address goes to a setting of a client by its name, and says it if there is none", async () => {
  serveWith();
  const { unmount } = render(<ConfigurationScreen />, {
    at: "/configuration?setting=clients[].users[].name&name=reports&name=ana",
    as: change,
  });
  expect(await at("clients[2].users[0].name")).toHaveValue("ana");
  unmount();
  render(<ConfigurationScreen />, {
    at: "/configuration?setting=clients[].operations&name=gone",
    as: change,
  });
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "There is no clients[].operations in this configuration",
  );
});

test("a search finds a setting by its name, its place or a word, and goes to it", async () => {
  serveWith();
  draw();
  await settle();
  const box = screen.getByRole("searchbox", { name: "Find a setting" });
  await userEvent.type(box, "nesting");
  const found = within(screen.getByRole("table", { name: "1 setting has it" }));
  await userEvent.click(found.getByRole("link", { name: /limits\.max_depth$/ }));
  expect(await at("limits.max_depth")).toHaveValue("32");
  expect(where()).toContain("setting=limits.max_depth");
  expect(box).toHaveValue("");
  await userEvent.type(box, "ana password_hash");
  expect(
    screen.getByRole("link", { name: /clients\[2\]\.users\[0\]\.password_hash$/ }),
  ).toBeVisible();
  await userEvent.clear(box);
  await userEvent.type(box, "the");
  expect(screen.getByRole("table", { name: /these are the first 30/ })).toBeInTheDocument();
  await userEvent.clear(box);
  await userEvent.type(box, "nothing like this");
  expect(screen.getByText("No setting has that")).toBeInTheDocument();
});

test("a search is in the language of the page too, with accents or without", async () => {
  act(() => {
    language.choose("es");
  });
  serveWith();
  draw();
  await settle();
  await userEvent.type(screen.getByRole("searchbox", { name: "Buscar un ajuste" }), "sesion mucho");
  expect(screen.getByRole("link", { name: /console\.session_longest_seconds$/ })).toBeVisible();
  expect(tab("limits")).toHaveAccessibleName(/^Cuánto puede ocupar un cliente limits/);
});

test("a group that is chosen by hand is in the address, and the focus stays where it is", async () => {
  serveWith();
  draw();
  await settle();
  await userEvent.click(tab("hash"));
  await waitFor(() => {
    expect(where()).toBe("/configuration?setting=hash");
  });
  const md5 = await screen.findByRole("checkbox", { name: "Whether it hashes with MD5" });
  await userEvent.click(md5);
  expect(md5).toHaveFocus();
});

/** What the server says of a good change: `would` with `apply: false`, and `done` with `apply: true`. */
const good = (would: object = {}, done: Said = { json: {} }): Answers => ({
  "POST /api/v1/configuration/validate": {
    json: { valid: true, errors: [], warnings: [], not_checked: [] },
  },
  "POST /api/v1/configuration/change": ({ body }: Asked) => {
    const it = { ...example("changeConfiguration"), ...would };
    if (!(body as { apply: boolean }).apply) return { json: it };
    return "json" in done ? { json: { ...it, applied: true, ...(done.json as object) } } : done;
  },
});

/** Writes another number in `limits.max_depth`, and checks it. */
async function changeDepth(to = "8") {
  const depth = await at("limits.max_depth");
  await userEvent.clear(depth);
  await userEvent.type(depth, to);
  await userEvent.click(screen.getByRole("button", { name: "Check the change" }));
}

test("a change is checked, then said what it does, and then done, in that order", async () => {
  const asked = serveWith(good());
  draw(change, "limits.max_depth");
  await at("limits.max_depth");
  // With nothing changed there is nothing to press.
  expect(screen.getByText("Nothing is changed.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Check the change" })).toBeNull();
  await changeDepth();
  const dialog = await screen.findByRole("dialog", { name: "Write this change in the file?" });
  expect(
    within(dialog).getByRole("region", { name: "What changes in the file" }),
  ).toHaveTextContent("max_connections: 1024");
  expect(dialog).toHaveTextContent(
    /When the server starts again.*limits\.max_connections is changed/,
  );
  expect(dialog).toHaveTextContent(/reads the file again when it writes it.*clients\[3\]/);
  await expectAccessible(dialog);
  await userEvent.click(within(dialog).getByRole("button", { name: "Write it in the file" }));
  expect(await screen.findByText("The change is in the file")).toBeInTheDocument();
  expect(screen.getByText("1 setting of it waiting for a restart.")).toBeInTheDocument();
  expect(screen.getByText("Nothing is changed.")).toBeInTheDocument();
  // The button that was pressed is not there any more.
  expect(screen.getByRole("heading", { level: 1 })).toHaveFocus();
  const posts = asked.filter((it) => it.method === "POST");
  expect(posts.map((it) => it.path.split("/").at(-1))).toEqual(["validate", "change", "change"]);
  // From what the file says, with what waits for a restart, and each secret as it came.
  const { configuration: sent, version } = posts[2]?.body as typeof configuration;
  expect(version).toBe(configuration.version);
  expect(sent).toEqual({
    ...configuration.configuration,
    limits: {
      ...(configuration.configuration.limits as Block),
      max_connections: 512,
      max_depth: 8,
    },
  });
  expect(posts.map((it) => (it.body as { apply?: boolean }).apply)).toEqual([
    undefined,
    false,
    true,
  ]);
});

test("what is wrong is at its control and at the top, and nothing goes on", async () => {
  const validation = example("validateConfiguration");
  const asked = serveWith({ "POST /api/v1/configuration/validate": { json: validation } });
  draw(change, "limits.max_depth");
  await changeDepth();
  const top = await screen.findByText("1 thing to mend");
  expect(top.closest("[tabindex='-1']")).toHaveFocus();
  expect(screen.getByText("1 warning")).toBeInTheDocument();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(asked.filter((it) => it.path.endsWith("/change"))).toHaveLength(0);
  await userEvent.click(
    screen.getByRole("button", { name: "clients[2].kmip_users.groups[0].operations" }),
  );
  await at("clients[2].kmip_users.groups[0].operations");
  expect(document.activeElement).toHaveAccessibleDescription(/a group may ask for nothing/);
});

test("who may only look can have the file checked, and is told what was not looked at", async () => {
  let said: object = { valid: true, errors: [], warnings: [], not_checked: ["audit.key_file"] };
  const asked = serveWith({ "POST /api/v1/configuration/validate": () => ({ json: said }) });
  draw(look);
  await userEvent.click(await screen.findByRole("button", { name: "Check what the file says" }));
  expect(await screen.findByText("What was checked of the file is valid")).toBeInTheDocument();
  expect(screen.getByText("Not checked, because this client may only look")).toBeInTheDocument();
  expect(screen.getByText("audit.key_file")).toBeInTheDocument();
  // What the file says, and not what the server runs with.
  const { body } = asked.find(({ method }) => method === "POST") ?? {};
  expect((body as typeof configuration).configuration).toMatchObject({
    limits: { max_connections: 512 },
  });
  said = example("validateConfiguration");
  await userEvent.click(screen.getByRole("button", { name: "Check what the file says" }));
  const alert = await screen.findByText("What the file says is not valid");
  expect(alert.closest("[role=alert]")).toHaveTextContent(/a group may ask for nothing/);
});

test("a group that is one setting has its value in the list", async () => {
  serveWith({}, {});
  draw();
  await settle();
  const { log_level: level } = configuration.configuration as { log_level?: string };
  expect(tab("log_level")).toHaveTextContent(level ?? "info");
  expect(tab("status_socket")).toHaveTextContent(/Not written|\//);
});

test("the warnings and what was not checked are said before it is decided", async () => {
  serveWith({
    ...good({ warnings: [{ path: "limits", why: "it is too much" }] }),
    "POST /api/v1/configuration/validate": {
      json: {
        valid: true,
        errors: [],
        warnings: [{ path: null, why: "a thief" }],
        not_checked: ["audit.key_file"],
      },
    },
  });
  draw(change, "limits.max_depth");
  await changeDepth();
  const dialog = await screen.findByRole("dialog", { name: "Write this change in the file?" });
  expect(dialog).toHaveTextContent("2 things the server warns of");
  expect(dialog).toHaveTextContent("a thief");
  expect(dialog).toHaveTextContent("it is too much");
  expect(dialog).toHaveTextContent(
    /Not checked, because this client may only look.*audit\.key_file/,
  );
});

test("what can shut somebody out says so, and asks to type the name of the file", async () => {
  const asked = serveWith(good());
  draw(change, "clients[0]");
  await at("clients[0]");
  await userEvent.click(await screen.findByRole("button", { name: "Take out of clients" }));
  const question = await screen.findByRole("dialog", { name: /Take out of clients/ });
  await userEvent.click(within(question).getByRole("button", { name: "Take out of clients" }));
  await userEvent.click(screen.getByRole("button", { name: "Check the change" }));
  const dialog = await screen.findByRole("dialog", { name: "Write this change in the file?" });
  expect(dialog).toHaveTextContent("It can shut somebody out");
  expect(dialog).toHaveTextContent("“backup” is taken out.");
  const write = within(dialog).getByRole("button", { name: "Write it in the file" });
  expect(write).toBeDisabled();
  await userEvent.type(within(dialog).getByRole("textbox"), "server.yaml");
  await userEvent.click(write);
  await screen.findByText("The change is in the file");
  const done = asked.find((it) => (it.body as { apply?: boolean } | undefined)?.apply === true);
  const { clients } = (done?.body as typeof configuration).configuration;
  expect((clients as Block[]).map(({ name }) => name)).toEqual(["app", "reports", "operators"]);
});

test("if the server may not write its file, the change is given to be made by hand", async () => {
  const asked = serveWith(good({ not_writable: "it is mounted read only" }));
  draw(change, "limits.max_depth");
  await changeDepth();
  const dialog = await screen.findByRole("dialog", { name: "The server may not write its file" });
  expect(dialog).toHaveTextContent("it is mounted read only");
  expect(dialog).toHaveTextContent("/etc/kmipkit-server/server.yaml");
  expect(within(dialog).getByRole("button", { name: "Copy the change" })).toBeInTheDocument();
  // The diff of the example has a password.
  expect(dialog).toHaveTextContent("Where it says <secret> goes the new one");
  expect(within(dialog).queryByRole("button", { name: "Write it in the file" })).toBeNull();
  const [close] = within(dialog).getAllByRole("button", { name: "Close" });
  if (close !== undefined) await userEvent.click(close);
  // What was written stays.
  expect(placed("limits.max_depth")).toHaveValue("8");
  expect(asked.some((it) => (it.body as { apply?: boolean } | undefined)?.apply === true)).toBe(
    false,
  );
});

test("if the file is another, it begins again from it and keeps what was written here", async () => {
  let now = configuration;
  serveWith({
    "GET /api/v1/configuration": () => ({ json: now }),
    "POST /api/v1/configuration/validate": () => {
      now = {
        ...configuration,
        version: "r8",
        waits_for_a_restart: [],
        configuration: { ...configuration.configuration, log_level: "warn" },
      };
      return { status: 409, code: "configuration_changed", detail: "it is not the last" };
    },
  });
  draw(change, "limits.max_depth");
  await changeDepth();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "This starts again from what the file is now",
  );
  expect(placed("limits.max_depth")).toHaveValue("8");
  await userEvent.click(tab("log_level"));
  expect(placed("log_level")).toHaveTextContent(/warn/);
  expect(screen.getByRole("button", { name: "Check the change" })).toBeEnabled();
});

test("if nobody has read the other file, it says that it has to be read, and reading it keeps what was written", async () => {
  const after = { ...configuration, version: "r8", not_read_again: null, waits_for_a_restart: [] };
  let now: typeof configuration = { ...configuration, not_read_again: null };
  serveWith({
    "GET /api/v1/configuration": () => ({ json: now }),
    ...good({}, { status: 409, code: "configuration_changed", detail: "somebody wrote in it" }),
    "POST /api/v1/configuration/read-again": () => {
      now = after;
      return { json: after };
    },
  });
  draw(change, "limits.max_depth");
  await changeDepth();
  const dialog = await screen.findByRole("dialog", { name: "Write this change in the file?" });
  now = { ...now, changed_since: true };
  await userEvent.click(within(dialog).getByRole("button", { name: "Write it in the file" }));
  expect(await within(dialog).findByRole("alert")).toHaveTextContent("read it again");
  await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
  expect(screen.getByText("Somebody has written in the file since it was read")).toBeVisible();
  await userEvent.click(screen.getByRole("button", { name: "Read the file again" }));
  const question = await screen.findByRole("dialog", { name: "Read the file again?" });
  await userEvent.click(within(question).getByRole("button", { name: "Read it again" }));
  expect(await screen.findByText("The file was read again")).toBeInTheDocument();
  expect(placed("limits.max_depth")).toHaveValue("8");
});

test("a file that is refused when it is read again says why, and the page knows it", async () => {
  let now: typeof configuration = { ...configuration, not_read_again: null };
  serveWith({
    "GET /api/v1/configuration": () => ({ json: now }),
    "POST /api/v1/configuration/read-again": () => {
      now = configuration;
      return { status: 422, code: "configuration_invalid", detail: "clients[1].name: is missing" };
    },
  });
  draw();
  await userEvent.click(await screen.findByRole("button", { name: "Read the file again" }));
  await userEvent.click(await screen.findByRole("button", { name: "Read it again" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The configuration is not valid.");
  expect(await screen.findByText(/refused when it was read again/)).toBeInTheDocument();
});

test("the changes can be discarded, and the page asks before it is left with them", async () => {
  serveWith();
  draw(change, "limits.max_depth");
  const depth = await at("limits.max_depth");
  await userEvent.clear(depth);
  await userEvent.type(depth, "8");
  expect(screen.getByText("Not saved")).toBeInTheDocument();
  expect(screen.getByText("The file says: 32")).toBeInTheDocument();
  expect(screen.getByText("1 change not saved")).toBeInTheDocument();
  expect(tab("limits")).toHaveAccessibleName(/limits 1 changed/);
  const event = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(event);
  expect(event.defaultPrevented).toBe(true);
  await userEvent.click(screen.getByRole("button", { name: "Discard the changes" }));
  await userEvent.click(await screen.findByRole("button", { name: "Discard" }));
  await waitFor(() => {
    expect(placed("limits.max_depth")).toHaveValue("32");
  });
  expect(await at("limits.max_depth")).toHaveValue("32");
  expect(screen.getByText("Nothing is changed.")).toBeInTheDocument();
});

test("a secret is kept as it came or given anew, and what is turned off comes back as it was", async () => {
  const asked = serveWith({
    "POST /api/v1/configuration/validate": { json: example("validateConfiguration") },
  });
  draw(change, "clients[2].users[0].password_hash");
  const group = within(await at("clients[2].users[0].password_hash"));
  await userEvent.click(group.getByRole("button", { name: "Give another" }));
  await userEvent.type(group.getByLabelText(/^New password/), "a long password");
  await userEvent.type(group.getByLabelText(/^The same password/), "a long password");
  await userEvent.click(group.getByRole("button", { name: "Use this one" }));
  await group.findByText("A new one, not saved yet");
  await userEvent.click(tab("metrics"));
  const metrics = await screen.findByRole("switch", { name: "Numbers for Prometheus" });
  await userEvent.click(metrics);
  expect(
    screen.queryByRole("checkbox", {
      name: "Whether the address may be one that other machines reach",
    }),
  ).toBeNull();
  await userEvent.click(metrics);
  await userEvent.click(screen.getByRole("button", { name: "Check the change" }));
  await screen.findByText("1 thing to mend");
  const { clients, metrics: sent } = (asked.at(-1)?.body as typeof configuration).configuration;
  const [, , reports, operators] = clients as Block[];
  const [ana] = reports?.users as Block[];
  expect(ana?.password_hash).toMatch(/^\$pbkdf2-sha256\$i=600000\$/);
  expect(operators).toEqual((configuration.configuration.clients as Block[])[3]);
  expect(sent).toEqual(configuration.configuration.metrics);
});

test("the settings of another plugin are seen, and can be taken out to write the new ones", async () => {
  const from = { secret: "set", from: "plugin.settings" };
  serveWith(
    {},
    {
      configuration: {
        ...configuration.configuration,
        plugin: { name: "software", settings: from },
      },
      waits_for_a_restart: [],
    },
  );
  draw(change, "plugin.settings");
  expect(await screen.findByText(/This was set for something else/)).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Take out settings" }));
  expect(
    await screen.findByRole("textbox", {
      name: "The number of the master key that seals the new keys",
    }),
  ).toHaveValue("");
});

test("what was written stays when the configuration is asked for again and does not come", async () => {
  let said: Said = { json: configuration };
  serveWith({ "GET /api/v1/configuration": () => said });
  draw(change, "limits.max_depth");
  const depth = await at("limits.max_depth");
  await userEvent.clear(depth);
  await userEvent.type(depth, "8");
  said = { status: 503, code: "catalogue_unavailable", detail: "the catalogue is not there" };
  await userEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("The catalogue of the server");
  expect(placed("limits.max_depth")).toHaveValue("8");
  expect(screen.getByRole("button", { name: "Check the change" })).toBeEnabled();
});

test("what is written while a change is being checked is not lost when that change is done", async () => {
  let answer: (said: Said) => void = () => undefined;
  let now = configuration;
  const limits = configuration.configuration.limits as Block;
  serveWith({
    ...good(),
    "GET /api/v1/configuration": () => ({ json: now }),
    "POST /api/v1/configuration/validate": () => new Promise<Said>((resolve) => (answer = resolve)),
  });
  draw(change, "limits.max_depth");
  await changeDepth();
  const items = screen.getByRole("textbox", { name: "The most items in one request" });
  await userEvent.clear(items);
  await userEvent.type(items, "7");
  answer({ json: { valid: true, errors: [], warnings: [], not_checked: [] } });
  const dialog = await screen.findByRole("dialog", { name: "Write this change in the file?" });
  now = {
    ...configuration,
    version: "r8",
    configuration: {
      ...configuration.configuration,
      limits: { ...limits, max_depth: 8 },
    },
  };
  await userEvent.click(within(dialog).getByRole("button", { name: "Write it in the file" }));
  await screen.findByText("The change is in the file");
  expect(placed("limits.max_depth")).toHaveValue("8");
  expect(placed("limits.max_batch_items")).toHaveValue("7");
  expect(screen.getByText("1 change not saved")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Check the change" })).toBeEnabled();
});

test("only what is not the default is a list of its own, whole, that a word makes shorter", async () => {
  serveWith();
  const { container } = draw(look);
  await settle();
  await userEvent.click(screen.getByRole("switch", { name: "Only what is not the default" }));
  const all = within(screen.getByRole("table", { name: /settings not at the default$/ }));
  expect(all.getByRole("row", { name: /catalogue\.host db\.example\.com None$/ })).toBeVisible();
  expect(all.getByRole("row", { name: /console\.allow_changes Yes No$/ })).toBeVisible();
  expect(all.queryByRole("link", { name: /limits\.max_depth$/ })).toBeNull();
  // It takes the place of the group, which is a press away.
  expect(screen.getAllByRole("tab", { selected: false })).toHaveLength(settings.length);
  await expectAccessible(container);
  const box = screen.getByRole("searchbox", { name: "Find a setting" });
  await userEvent.type(box, "postgresql schema");
  const [, ...rows] = screen.getAllByRole("row");
  expect(rows.length).toBeLessThan(5);
  await userEvent.clear(box);
  await userEvent.type(box, "nothing like this");
  expect(screen.getByText("No setting has that")).toBeInTheDocument();
  await userEvent.click(tab("limits"));
  expect(await screen.findByText("limits.max_depth")).toBeVisible();
  expect(screen.getByRole("switch", { name: "Only what is not the default" })).not.toBeChecked();
});

test("what was changed is seen one by one before anything is asked, and each takes to its place", async () => {
  const asked = serveWith();
  draw(change, "limits.max_depth");
  const depth = await at("limits.max_depth");
  await userEvent.clear(depth);
  await userEvent.type(depth, "8");
  await userEvent.click(tab("hash"));
  await userEvent.click(
    await screen.findByRole("checkbox", { name: "Whether it hashes with MD5" }),
  );
  // What looks in the page sends nothing.
  await userEvent.type(screen.getByRole("searchbox", { name: "Find a setting" }), "x{Enter}");
  await userEvent.clear(screen.getByRole("searchbox", { name: "Find a setting" }));
  expect(screen.getByText("2 changes not saved")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "See the difference" }));
  const dialog = await screen.findByRole("dialog", { name: "What is changed here and not saved" });
  expect(within(dialog).getByRole("row", { name: /limits\.max_depth 32 8$/ })).toBeInTheDocument();
  expect(within(dialog).getByRole("row", { name: /hash\.md5 No Yes$/ })).toBeInTheDocument();
  await expectAccessible(dialog);
  await userEvent.click(within(dialog).getByRole("link", { name: /limits\.max_depth$/ }));
  expect(await at("limits.max_depth")).toHaveValue("8");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(asked.filter((it) => it.method === "POST")).toEqual([]);
});

test("a secret that was given again is said to be another, and neither is shown", async () => {
  serveWith();
  draw(change, "clients[2].users[0].password_hash");
  const group = within(await at("clients[2].users[0].password_hash"));
  await userEvent.click(group.getByRole("button", { name: "Give another" }));
  await userEvent.type(group.getByLabelText(/^New password/), "a long password");
  await userEvent.type(group.getByLabelText(/^The same password/), "a long password");
  await userEvent.click(group.getByRole("button", { name: "Use this one" }));
  await group.findByText("A new one, not saved yet");
  await userEvent.click(screen.getByRole("button", { name: "See the difference" }));
  const dialog = await screen.findByRole("dialog", { name: "What is changed here and not saved" });
  expect(dialog).toHaveTextContent("a secret, which is not shownanother one, which is not shown");
  expect(dialog).not.toHaveTextContent("pbkdf2");
});

test("while the server runs with what the file says, that is what is said of it", async () => {
  serveWith({}, { not_read_again: null, waits_for_a_restart: [] });
  draw(look);
  expect(await screen.findByText("The server runs with what its file says")).toBeInTheDocument();
  expect(screen.getByText("/etc/kmipkit-server/server.yaml")).toBeInTheDocument();
});

test("in a group each setting says only what is not of all of them", async () => {
  serveWith();
  draw(change, "console.address");
  await at("console.address");
  expect(screen.getByText("What is changed here needs a restart.")).toBeVisible();
  expect(screen.getAllByText("It needs no restart.")).toHaveLength(3);
  expect(screen.queryByText("It needs a restart.")).toBeNull();
  expect(screen.getAllByText("* The file is not valid without it.")).toHaveLength(1);
  expect(screen.queryByText("The file is not valid without it.")).toBeNull();
});

test("a server that does not change its file yet shows it, and says so in one sentence", async () => {
  serveWith({
    "PUT /api/v1/configuration/change": notYet,
    "PUT /api/v1/configuration/read-again": notYet,
  });
  draw();
  await settle();
  expect(screen.getByText("This server does not do this yet.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /Read the file again|Try again/ })).toBeNull();
  expect(screen.queryByRole("switch", { name: /TLS/ })).toBeNull();
});

test.each([
  ["who may only look", look],
  ["who may change it", change],
])(
  "a block that is not in the file shows what would hold in it, and one goes to each: %s",
  async (_, as) => {
    const without = { ...configuration.configuration };
    delete without.console;
    delete without.metrics;
    serveWith({}, { configuration: without, waits_for_a_restart: [] });
    draw(as, "console.max_sessions");
    const row = await at("console.max_sessions");
    expect(row).toHaveTextContent("Not written: its default holds, 64.");
    expect(screen.getByText(/^It is off: nothing of it is in the file/)).toBeInTheDocument();
  },
);

test("a port has no separator of thousands", async () => {
  serveWith();
  draw(look, "catalogue.port");
  expect(await at("catalogue.port")).toHaveTextContent("5432");
  expect(document.body.textContent).not.toMatch(/65,535|5,432/);
});
