import { afterEach, expect, test, vi } from "vitest";

import { language } from "#i18n";
import {
  example,
  expectAccessible,
  pass,
  render,
  type Said,
  screen,
  serve,
  userEvent,
  within,
} from "#test";

import type { Metrics } from "./history";
import { MetricsScreen } from "./MetricsScreen";

afterEach(() => {
  vi.useRealTimers();
});

const metrics = example("getMetrics");

/** The answer of some seconds later, with some of its numbers changed: the first sample of each. */
function later(seconds: number, values: Record<string, number> = {}): Metrics {
  const next = structuredClone(metrics);
  next.at = new Date(Date.parse(metrics.at) + seconds * 1000).toISOString();
  for (const metric of next.items) {
    const [first] = metric.samples;
    const value = values[metric.name];
    if (value !== undefined && first !== undefined && "value" in first) first.value = value;
  }
  return next;
}

function open(said: Said | (() => Said) = { json: metrics }) {
  return { asked: serve({ "GET /api/v1/metrics": said }), ...render(<MetricsScreen />) };
}

/** What a row of the alarms says: its number, whether it is fine and its alarm. */
const tile = (label: string) => screen.getByText(label, { selector: "dt" }).parentElement;

test("the numbers to watch, each with its alarm and where it is seen", async () => {
  const { container } = open();
  expect(await screen.findByText("The server can serve", { selector: "dt" })).toBeInTheDocument();
  expect(tile("The server can serve")).toHaveTextContent("Yes");
  expect(tile("The backend")).toHaveTextContent("Working");
  expect(tile("The oldest operation open in the journal")).toHaveTextContent(
    "12.5 secondsFineAlarm: more than 15 minutes, for 5 minutes",
  );
  expect(tile("Connections refused in 5 minutes")).toHaveTextContent("Not known now");
  const keys = within(tile("Keys that are gone or different") ?? container);
  expect(keys.getByText("Look at this")).toBeInTheDocument();
  expect(keys.getByRole("link", { name: "1" })).toHaveAttribute("href", "/comparison");
  // What has to be looked at goes first, and then what is not known.
  expect(
    within(screen.getByRole("region", { name: "What to watch" }))
      .getAllByRole("term")
      .slice(0, 2)
      .map((it) => it.textContent),
  ).toEqual(["Keys that are gone or different", "Connections refused in 5 minutes"]);
  expect(screen.getByText(/^The lines are of the last hour at most/)).toBeInTheDocument();
  expect(screen.getAllByRole("heading", { level: 2 }).map((it) => it.textContent)).toEqual([
    "What to watch",
    "Requests",
    "How long the requests take, since it started",
    "Requests answered, since it started",
    "Connections",
    "The plugin and the backend",
    "The catalogue, the journal and the audit trail",
    "The comparison with the backend",
    "The server",
  ]);
  await expectAccessible(container);
});

test("a backend that is settling is not said to be fine", async () => {
  open({
    json: {
      ...metrics,
      items: metrics.items.map((it) =>
        it.name === "kmipkit_backend_state" && it.type !== "histogram"
          ? {
              ...it,
              samples: it.samples.map(({ labels }) => ({
                labels,
                value: labels.state === "settling" ? 1 : 0,
              })),
            }
          : it,
      ),
    },
  });
  await screen.findByText("The backend", { selector: "dt" });
  expect(tile("The backend")).toHaveTextContent("Look at this");
  expect(tile("The backend")).not.toHaveTextContent("Fine");
});

test("what has labels is said by each, and how long things took is said of all or of one", async () => {
  open();
  const results = await screen.findByRole("list", { name: "Requests answered, since it started" });
  expect(
    within(results)
      .getAllByRole("listitem")
      .map((it) => it.textContent),
  ).toEqual([
    "Get30,211",
    "Sign5,120",
    "SignatureVerify5,098",
    "Create1,204",
    "Get · PermissionDenied3",
    "Get · AuthenticationNotSuccessful1",
  ]);
  const refused = screen.getByRole("list", { name: "Connections refused, since it started" });
  expect(within(refused).getAllByRole("listitem")[0]).toHaveTextContent(
    "It ended before it said anything9,120",
  );
  const took = () =>
    within(screen.getByRole("list", { name: "How long the requests take, since it started" }))
      .getAllByRole("listitem")
      .map((it) => it.textContent);
  expect(took()[0]).toBe("Up to 1 millisecond≤ 1 ms730");
  expect(screen.getAllByText("Half of them")[0]?.parentElement).toHaveTextContent(
    /Up to \S+ milliseconds$/,
  );
  const [which] = screen.getAllByRole("combobox", { name: "Of which" });
  if (which === undefined) throw new Error("There is nothing to choose.");
  await userEvent.selectOptions(which, "Create");
  expect(took()[0]).toBe("Up to 1 millisecond≤ 1 ms24");
  const [mean] = screen.getAllByText("On average");
  expect(mean?.parentElement).toHaveTextContent("4.1 milliseconds");
  // The same as a table, with how many had ended by then.
  const [values] = screen.getAllByText("The values", { selector: "summary *" });
  if (values !== undefined) await userEvent.click(values);
  const table = await screen.findByRole("table", {
    name: "How long the requests take, since it started",
  });
  expect(within(table).getAllByRole("row").at(-1)).toHaveTextContent("100%");
});

test("the lines grow with what comes, and a counter is said by the minute", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let said: Said = { json: metrics };
  const { asked } = open(() => said);
  const figure = (name: string) => screen.getByText(name).closest("figure");
  await screen.findByText("Connections open, of 256 at most");
  expect(asked).toHaveLength(1);
  // Before there is a line, what is known already.
  expect(figure("Requests answered, in a minute")).toHaveTextContent(
    "41,637 since it started. The line begins after 2 more answers",
  );
  expect(figure("Connections let in, in a minute")).toHaveTextContent("1,834 since it started");
  expect(figure("Connections open, of 256 at most")).toHaveTextContent(
    "9The line begins with the second value.",
  );
  said = {
    json: later(15, {
      kmipkit_connections_accepted_total: 1844,
      kmipkit_connections_open: 11,
      kmipkit_connections_refused_total: 3,
      kmipkit_can_serve: 0,
      kmipkit_audit_failing: 1,
    }),
  };
  await pass(15);
  expect(asked).toHaveLength(2);
  // One rate is known, and a line needs two.
  expect(figure("Requests answered, in a minute")).toHaveTextContent(
    "The line begins with the next answer, and one comes every 15 seconds.",
  );
  expect(figure("Connections open, of 256 at most")).toHaveTextContent("11");
  expect(figure("Connections let in, in a minute")).toHaveTextContent("40");
  expect(tile("Connections refused in 5 minutes")).toHaveTextContent("3");
  expect(tile("The server can serve")).toHaveTextContent("No");
  expect(tile("The oldest audit line waits")).toHaveTextContent(
    "Alarm: the last try to chain and send them failed",
  );
  // The same answer again is no other moment.
  await pass(15);
  expect(tile("Connections refused in 5 minutes")).toHaveTextContent("3");
  expect(figure("Requests answered, in a minute")).toHaveTextContent("The line begins with");
  said = { json: later(45) };
  await pass(15);
  expect(figure("Requests answered, in a minute")).not.toHaveTextContent("The line begins");
});

test("what the server adds is there by itself, with its own text", async () => {
  const name = "kmipkit_moons";
  const help = "Moons in the sky.";
  open({
    json: {
      ...metrics,
      items: [{ name, type: "gauge", help, samples: [{ labels: {}, value: 2 }] }],
    },
  });
  const server = await screen.findByRole("region", { name: "The server" });
  expect(within(server).getByText("Moons in the sky. (kmipkit_moons)")).toBeInTheDocument();
  expect(tile("The backend")).toHaveTextContent("Not known now");
  expect(screen.queryByRole("region", { name: "Requests" })).toBeNull();
});

test("in Spanish, with the names of KMIP as they are", async () => {
  language.choose("es");
  open();
  const refused = await screen.findByRole("list", {
    name: "Conexiones rechazadas, desde que arrancó",
  });
  expect(within(refused).getAllByRole("listitem")[0]).toHaveTextContent(
    "Terminó antes de decir nada9120",
  );
  expect(screen.getByText("Get · PermissionDenied")).toBeInTheDocument();
  expect(tile("El backend")).toHaveTextContent("FuncionaEn ordenAlarma: 1 minuto caído");
  // Every metric of the contract has its name.
  for (const { help } of metrics.items) expect(screen.queryByText(help)).toBeNull();
});

test("while it comes it says so, and if there is none it says what would be here", async () => {
  open({ json: { ...metrics, items: [] } });
  expect(screen.getByRole("status")).toHaveTextContent("Loading the metrics");
  expect(await screen.findByText("The server gives no metric")).toBeInTheDocument();
});

test("if it fails it says why; what there was stays, and it says that it is old", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  let said: Said = { status: 500, code: "internal" };
  open(() => said);
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "The server failed, and its log says why.",
  );
  said = { json: metrics };
  await pass(15);
  expect(screen.getByText("Connections open, of 256 at most")).toBeInTheDocument();
  said = { status: 500, code: "internal" };
  await pass(15);
  expect(screen.getByRole("alert")).toHaveTextContent("The server failed");
  expect(screen.getByText("Connections open, of 256 at most")).toBeInTheDocument();
});

test("the metrics of the console have their names, and one that is not known has its own whole", async () => {
  const plain = (name: string, labels: Record<string, string> = {}, help = "What it says.") => ({
    name,
    help,
    type: "gauge" as const,
    samples: [{ labels, value: 3 }],
  });
  const now = example("getMetrics");
  serve({
    "GET /api/v1/metrics": {
      json: {
        ...now,
        items: [
          ...now.items,
          plain("kmipkit_console_sessions"),
          plain("kmipkit_console_connections_refused_total", { reason: "no_console" }),
          plain("kmipkit_something_that_nobody_has_seen_before_in_this_page"),
        ],
      },
    },
  });
  render(<MetricsScreen />);
  const group = within(await screen.findByRole("region", { name: "The console" }));
  expect(group.getByText("Users signed in to the console")).toBeInTheDocument();
  expect(group.getByText("Its client has not the console")).toBeInTheDocument();
  expect(
    screen.getByText("What it says. (kmipkit_something_that_nobody_has_seen_before_in_this_page)"),
  ).toBeInTheDocument();
});
