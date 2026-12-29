import { afterEach, beforeEach, expect, test, vi } from "vitest";

import {
  act,
  drawHook,
  example,
  notYet,
  pass,
  renderAlone as render,
  type Said,
  serve,
} from "#test";

import { ApiProvider } from "./ApiProvider";
import type { Input } from "./calls";
import { useAction, useAnswer, useDoes, usePages, useWatched, VisitContext } from "./queries";

beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

const failed: Said = { status: 503, code: "catalogue_unavailable" };

test("an answer is asked for once: a failure is not tried again, and time and the window ask nothing", async () => {
  const asked = serve({ "GET /api/v1/nodes": failed });
  const { now } = drawHook(() => useAnswer("listNodes", {}));
  await pass(1);
  expect(now().error?.code).toBe("catalogue_unavailable");
  await act(async () => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("online"));
    await vi.advanceTimersByTimeAsync(3_600_000);
  });
  expect(asked).toHaveLength(1);
});

test("what to ask for may not be known yet", async () => {
  const asked = serve({});
  drawHook(() => [useAnswer("getObject", undefined), usePages("listTickets", undefined)]);
  await pass(1);
  expect(asked).toHaveLength(0);
});

test("one of the three that may be is asked again on its timer, also after a failure", async () => {
  const status = example("getStatus");
  let said: Said = { json: status };
  const asked = serve({ "GET /api/v1/status": () => said });
  const { now } = drawHook(() => useWatched("getStatus"));
  await pass(1);
  expect(now().data).toEqual(status);
  said = failed;
  await pass(15);
  expect(now().error?.code).toBe("catalogue_unavailable");
  expect(now().data).toEqual(status);
  said = { json: { ...status, can_serve: false } };
  await pass(15);
  expect(now().data?.can_serve).toBe(false);
  expect(asked).toHaveLength(3);
});

const proposed: Input<"validateConfiguration"> = { version: "a secret name", configuration: {} };

test("an action is never done twice, and what it was given is forgotten", async () => {
  const asked = serve({ "POST /api/v1/configuration/validate": failed });
  const { now, client, unmount } = drawHook(() => useAction("validateConfiguration"));
  act(() => {
    now().mutate(proposed);
  });
  await pass(3600);
  expect(now().error?.code).toBe("catalogue_unavailable");
  expect(asked).toHaveLength(1);
  unmount();
  await pass(1);
  expect(client.getMutationCache().getAll()).toEqual([]);
});

test("an action gives what it answers to who reads the same, and what it makes old is asked for again", async () => {
  const run = example("getComparisonRun");
  const asked = serve({
    "GET /api/v1/comparison/run": { json: run },
    "POST /api/v1/comparison/run": { json: example("runComparison") },
    "GET /api/v1/journal": { json: example("listJournal") },
    "GET /api/v1/nodes": { json: example("listNodes") },
  });
  const { now } = drawHook(() => ({
    run: useAnswer("getComparisonRun", {}),
    journal: usePages("listJournal", {}),
    nodes: useAnswer("listNodes", {}),
    begin: useAction("runComparison", { is: "getComparisonRun", makesOld: ["listJournal"] }),
  }));
  await pass(1);
  expect(now().run.data).toEqual(run);
  act(() => {
    now().begin.mutate({});
  });
  await pass(1);
  expect(now().run.data).toEqual(example("runComparison"));
  expect(asked.map(({ method, path }) => `${method} ${path}`).slice(3)).toEqual([
    "POST /api/v1/comparison/run",
    "GET /api/v1/journal",
  ]);
});

test("what makes something old may depend on what it answered, and a failure makes nothing old", async () => {
  const changed = example("changeConfiguration");
  let said: Said = { json: { ...changed, applied: false } };
  const asked = serve({
    "GET /api/v1/nodes": { json: example("listNodes") },
    "POST /api/v1/configuration/change": () => said,
  });
  const { now } = drawHook(() => ({
    nodes: useAnswer("listNodes", {}),
    change: useAction("changeConfiguration", {
      makesOld: ({ applied }) => (applied ? ["listNodes"] : []),
    }),
  }));
  const change = async () => {
    act(() => {
      now().change.mutate({ ...proposed, apply: true });
    });
    await pass(1);
    return asked.filter(({ method }) => method === "GET").length;
  };
  await pass(1);
  expect(await change()).toBe(1);
  said = failed;
  expect(await change()).toBe(1);
  said = { json: { ...changed, applied: true } };
  expect(await change()).toBe(2);
});

/** A server with three pages of a client's lines: two, none and one. Each takes a while. */
function threePages() {
  const whole = example("listAuditLines");
  const page = (from: number, to: number, next: string | null) => ({
    json: { ...whole, items: whole.items.slice(from, to), next },
  });
  const pages: Record<string, Said> = {
    first: page(0, 2, "a/b"),
    second: page(0, 0, "c"),
    third: page(2, 3, null),
  };
  const path = "GET /api/v1/audit?client=app";
  const later = (name: string) => () =>
    new Promise<Said>((resolve) => {
      setTimeout(() => {
        resolve(pages[name] ?? failed);
      }, 500);
    });
  const asked = serve({
    [path]: later("first"),
    [`${path}&cursor=a%2Fb`]: later("second"),
    [`${path}&cursor=c`]: later("third"),
  });
  return { whole, pages, asked };
}

test("a list gives its pages by their cursor, one more each time that somebody asks", async () => {
  const { whole, asked } = threePages();
  const { now } = drawHook(() => usePages("listAuditLines", { client: "app" }));
  expect(now()).toMatchObject({ data: undefined, isFetching: true, foot: { more: false } });
  await pass(3600);
  expect(asked).toHaveLength(1);
  expect(now().data).toMatchObject({ items: whole.items.slice(0, 2), whole: false });
  expect(now().foot).toMatchObject({ shown: 2, more: true, busy: false });

  act(() => {
    now().foot.onMore();
  });
  await pass(0.1);
  expect(now()).toMatchObject({ isFetching: false, foot: { busy: true } });
  await pass(1);
  // A page with nothing, and more behind it.
  expect(now().data?.items).toHaveLength(2);
  expect(now().foot.more).toBe(true);

  act(() => {
    now().foot.onMore();
  });
  await pass(1);
  expect(now().data).toMatchObject({ items: whole.items.slice(0, 3), whole: true });
  expect(now().data?.pages).toHaveLength(3);
  expect(now().foot).toMatchObject({ shown: 3, more: false });
  expect(asked).toHaveLength(3);
});

test("a page that does not come leaves the others, and may be asked for again", async () => {
  const { pages, asked } = threePages();
  const { second } = pages;
  delete pages.second;
  const { now } = drawHook(() => usePages("listAuditLines", { client: "app" }));
  await pass(1);
  act(() => {
    now().foot.onMore();
  });
  await pass(3600);
  expect(now()).toMatchObject({ error: null, foot: { shown: 2, more: true } });
  expect(now().foot.error?.code).toBe("catalogue_unavailable");
  if (second !== undefined) pages.second = second;
  act(() => {
    now().foot.onMore();
  });
  await pass(1);
  expect(now().foot.error).toBeNull();
  expect(now().data?.pages).toHaveLength(2);
  expect(asked).toHaveLength(3);
});

test("a list that is asked for again begins by its first page, and keeps it if that fails", async () => {
  const { pages, asked } = threePages();
  const { now, client, unmount } = drawHook(() => usePages("listAuditLines", { client: "app" }));
  await pass(1);
  act(() => {
    now().foot.onMore();
  });
  await pass(1);
  act(() => {
    now().refetch();
  });
  await pass(0.1);
  expect(now()).toMatchObject({ isFetching: true, data: { items: [{}, {}] } });
  await pass(1);
  expect(asked).toHaveLength(3);
  expect(now().data?.pages).toHaveLength(1);
  delete pages.first;
  act(() => {
    now().refetch();
  });
  await pass(1);
  expect(now().error?.code).toBe("catalogue_unavailable");
  expect(now().data?.items).toHaveLength(2);
  unmount();
  await pass(3600);
  expect(client.getQueryCache().getAll()).toEqual([]);
});

test("who goes back to a list finds its pages with nothing asked, and any other visit begins by the first", async () => {
  const { asked } = threePages();
  let visit = "first";
  let isHere = true;
  let list: ReturnType<typeof usePages<"listAuditLines">> | undefined;
  function List() {
    list = usePages("listAuditLines", { client: "app" });
    return <>{list.data?.items.length}</>;
  }
  const page = () => (
    <ApiProvider>
      <VisitContext value={visit}>{isHere && <List />}</VisitContext>
    </ApiProvider>
  );
  const { rerender } = render(page());
  await pass(1);
  act(() => list?.foot.onMore());
  await pass(1);
  act(() => list?.foot.onMore());
  await pass(1);
  expect(list?.foot.shown).toBe(3);
  isHere = false;
  visit = "an object";
  rerender(page());
  await pass(60);
  isHere = true;
  visit = "first";
  rerender(page());
  await pass(1);
  expect(list?.foot).toMatchObject({ shown: 3, more: false });
  expect(asked).toHaveLength(3);
  isHere = false;
  rerender(page());
  isHere = true;
  visit = "again";
  rerender(page());
  await pass(1);
  expect(list?.foot).toMatchObject({ shown: 2, more: true });
  expect(asked).toHaveLength(4);
});

test("whether the server does a call is asked once in a session for each path, however long after", async () => {
  vi.useFakeTimers();
  let asked = 0;
  serve({
    "PUT /api/v1/adoption": () => {
      asked += 1;
      return notYet;
    },
  });
  let isHere = true;
  function Part() {
    useDoes("adoptKeys");
    // It is of the same path.
    useDoes("stopAdoption");
    return null;
  }
  const page = () => <ApiProvider>{isHere && <Part />}</ApiProvider>;
  const { rerender } = render(page());
  // Who leaves before the answer comes does not make it be asked again.
  for (const minutes of [0, 1, 60]) {
    isHere = false;
    rerender(page());
    await pass(minutes * 60);
    isHere = true;
    rerender(page());
    await pass(1);
  }
  expect(asked).toBe(1);
});

test("whether the server does a call is asked once, and what nobody says is taken as done", async () => {
  serve({ "PUT /api/v1/adoption": notYet, "PUT /api/v1/restored/accept": failed });
  const { now } = drawHook(() => [
    useDoes("adoptKeys"),
    useDoes("runComparison"),
    useDoes("acceptRestored"),
    useDoes(undefined),
  ]);
  expect(now()[0]).toBeUndefined();
  await pass(1);
  expect(Object.values(now())).toEqual([false, true, true, undefined]);
});
