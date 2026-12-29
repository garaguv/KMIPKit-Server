import {
  type InfiniteData,
  QueryCache,
  QueryClient,
  queryOptions,
  skipToken,
  useInfiniteQuery,
  useMutation,
  type UseMutationResult,
  useQuery,
  useQueryClient,
  type UseQueryResult,
} from "@tanstack/react-query";

import { createContext, use, useEffect, useState } from "react";

import { defaultTenant, tenantsIn } from "#lib/tenant";

import { api, type ApiPath, type Call, type Input, type Result } from "./calls";
import { type ApiError, isThere } from "./request";
import { calls } from "./schema";

/*
 * Who asks the server, and when.
 *
 * Almost every call prolongs the session, and those of one thing leave a line in the audit trail, so the page asks when the
 * user goes to a screen or presses "Refresh", and never by itself: nothing is tried again, nor asked again
 * because the window has the focus. A few calls say only how the server is, leave no line and prolong
 * nothing. They, and no other, are asked on a timer: `everySeconds` is the whole list.
 *
 * And a list may be brought up to date by itself while it is seen, if it is in `refreshedEvery`: it says so to the server
 * (`refresh`), which does not take it for somebody (decision 0106).
 *
 * What the server said of a call is kept under its operationId and what it was given.
 */
const everySeconds = {
  getSession: 60,
  getStatus: 15,
  getMetrics: 15,
  getSummary: 10,
  getInfrastructure: 10,
} as const satisfies Partial<Record<Call, number>>;

export type Watched = keyof typeof everySeconds;

/** The lists that take `refresh`, and in how many seconds each is asked for again. */
const refreshedEvery: Partial<Record<Call, number>> = { listObjects: 5 };
/** While nobody answers, each time is twice as long, up to this. */
const longestSeconds = 60;
/** The items that a page has, and the most that it may have. */
const inPage = 50;
const mostInPage = 200;

const tenantsKey = ["tenants"];
const none: readonly string[] = [];

/**
 * Keeps the tenants besides `default` that an answer names. The session says those of the file, and what is of one that was
 * removed names it still.
 */
function rememberTenants(client: QueryClient, answer: unknown) {
  const known = client.getQueryData<readonly string[]>(tenantsKey) ?? none;
  const all = new Set([...known, ...tenantsIn(answer).filter((it) => it !== defaultTenant)]);
  if (all.size > known.length) client.setQueryData(tenantsKey, [...all].sort());
}

/** The tenants besides `default` that what the server answered names. For `useTenants`, which has those of the session too. */
export function useSeenTenants(): readonly string[] {
  const { data = none } = useQuery<readonly string[]>({ queryKey: tenantsKey, queryFn: skipToken });
  return data;
}

export function newQueryClient(): QueryClient {
  const client = new QueryClient({
    queryCache: new QueryCache({
      onSuccess: (answer) => {
        rememberTenants(client, answer);
      },
    }),
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        refetchOnReconnect: false,
        // Two parts of a screen that ask for the same thing ask once.
        staleTime: 10_000,
        // The server may be in a network that is not the Internet: whether there is one says nothing.
        networkMode: "always",
      },
      mutations: { retry: false, networkMode: "always" },
    },
  });
  return client;
}

const question = <Id extends Call>(id: Id, input: Input<Id> | undefined) =>
  queryOptions<Result<Id>, ApiError>({
    queryKey: [id, input],
    queryFn: input === undefined ? skipToken : ({ signal }) => api[id](input, signal),
  });

/** Asks for something when it is first needed. `undefined` waits: what to ask for is not known yet. */
export const useAnswer = <Id extends Call>(
  id: Id,
  input: Input<Id> | undefined,
): UseQueryResult<Result<Id>, ApiError> => useQuery(question(id, input));

/**
 * Whether this server does a call of the contract: a page may be ahead of its server, and what it does not do yet is not
 * offered. It is asked once in each session, and leaves no line in the audit trail. `undefined` is that it is not known yet,
 * or that no call was given; if nobody says it, it is offered and the call itself will say why not.
 */
export function useDoes(call: Call | undefined): boolean | undefined {
  // Several calls may have one path, and what is said is of the path.
  const path = call && (`/api/v1${calls[call][1]}` as ApiPath);
  const { data, error } = useQuery({
    queryKey: ["does", path],
    // Without the signal: who leaves the screen before the answer comes does not make it be asked again.
    queryFn: path === undefined ? skipToken : () => isThere(path),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data ?? (error === null ? undefined : true);
}

/** Gives the function that says what a call answered, and asks for it only if nobody did yet. For what does not change. */
export function useKept() {
  const client = useQueryClient();
  return <Id extends Call>(id: Id, input: Input<Id>): Promise<Result<Id>> =>
    client.query({ ...question(id, input), staleTime: "static" });
}

/** The lists that come in pages, which are those with a `next`. */
export type Paged = {
  [Id in Call]: Result<Id> extends { items: unknown[]; next: string | null } ? Id : never;
}[Call];

/** What a list may be asked for. Its pages are of `usePages`. */
export type Filters<Id extends Paged> = Omit<Input<Id>, "cursor" | "limit" | "refresh">;

type ItemOf<Answer> = Answer extends { items: (infer Item)[] } ? Item : never;

/** A page of a list, as the server gives it. */
interface Page {
  items: unknown[];
  next: string | null;
}

/** What is known of a list, page after page. */
export interface Pages<Id extends Paged> {
  /** Those of every page that came, one after another. */
  items: ItemOf<Result<Id>>[];
  /** The pages as they came, for what each says besides: the `found` of the first, the `back_to` of the last. */
  pages: Result<Id>[];
  /** Whether there is no other. A page with nothing may have more behind it. */
  whole: boolean;
}

/** The pages as one list, and what goes under it: made for `DataView` and for the foot of a list. */
export interface List<Id extends Paged> {
  data: Pages<Id> | undefined;
  error: ApiError | null;
  isFetching: boolean;
  /** Asks for the first page again, and forgets the others. */
  refetch: () => void;
  foot: {
    shown: number;
    more: boolean;
    /** Asks for the next page. */
    onMore: () => void;
    busy: boolean;
    /** Why the next page did not come. What was shown stays. */
    error: ApiError | null;
  };
  /** How it is brought up to date by itself, for `Live`. */
  live: {
    at: number;
    /** `long` is that more is shown than one question may bring, and `failing` that nobody answers. */
    state: "on" | "paused" | "failing" | "long";
    onPause: (paused: boolean) => void;
  };
}

/** `undefined`, which changes nothing, unless there is more than one. */
const firstPage = (data: InfiniteData<unknown> | undefined) =>
  data !== undefined && "pages" in data && data.pages.length > 1
    ? { pages: data.pages.slice(0, 1), pageParams: data.pageParams.slice(0, 1) }
    : undefined;

/**
 * Asks again for what some calls said, if it is on the screen. If it is not, it is asked for when somebody goes
 * there. A list begins again by its first page, because what is after it may be another.
 */
export function askAgain(client: QueryClient, calls: readonly Call[]) {
  for (const id of calls) {
    client.setQueriesData<InfiniteData<unknown>>({ queryKey: [id] }, firstPage);
    void client.invalidateQueries({ queryKey: [id] });
  }
}

/** Gives `askAgain`, for what is no `useAction`. */
export function useAskAgain() {
  const client = useQueryClient();
  return (calls: readonly Call[]) => {
    askAgain(client, calls);
  };
}

/** Which visit to a page this is, as the router knows it: who goes back is in the same one again. The shell puts it. */
export const VisitContext = createContext("");

/** For how long the pages of a list wait for whoever left it and comes back. */
const keptMs = 30 * 60_000;

/**
 * Asks for the first page of a list, and for each of the others when somebody wants more. `undefined` waits.
 * Who goes back to the list finds the pages that there were, with nothing asked again. Any other visit begins by the first.
 */
export function usePages<Id extends Paged>(
  id: Id,
  filters: Filters<Id> | undefined,
  /** It is brought up to date by itself while it is seen, if its call is one of `refreshedEvery`. */
  isLive = false,
): List<Id> {
  const client = useQueryClient();
  // The visit in which this was asked for first: what changes in the address besides asks for nothing.
  const visit = use(VisitContext);
  const asked = JSON.stringify(filters);
  const [first, setFirst] = useState({ asked, visit });
  const mine = first.asked === asked ? first : { asked, visit };
  if (mine !== first) setFirst(mine);
  const queryKey = [id, filters, mine.visit];
  const {
    data,
    dataUpdatedAt,
    error,
    isFetching,
    isFetchingNextPage,
    isFetchNextPageError,
    ...list
  } = useInfiniteQuery<Page, ApiError, InfiniteData<Page>, unknown[], string | undefined>({
    queryKey,
    queryFn: ({ pageParam: cursor, signal }) =>
      api[id]({ ...filters, cursor } as Input<Id>, signal) as Promise<Page>,
    initialPageParam: undefined,
    getNextPageParam: ({ next }) => next,
    enabled: filters !== undefined,
    gcTime: keptMs,
    staleTime: Infinity,
  });
  const items = data?.pages.flatMap((page) => page.items) ?? [];
  const shown = items.length;
  const [paused, onPause] = useState(false);
  const [failing, setFailing] = useState(false);
  const every = isLive ? refreshedEvery[id] : undefined;
  const isLong = shown > mostInPage;
  const hash = JSON.stringify(queryKey);
  // Not while something else is being asked for, whose answer this one would take away.
  const goesOn = every !== undefined && data !== undefined && !paused && !isLong && !isFetching;
  useEffect(() => {
    if (!goesOn) return undefined;
    const stop = new AbortController();
    const [, given, atVisit] = JSON.parse(hash) as [Id, Filters<Id> | undefined, string];
    const key = [id, given, atVisit];
    let timer: ReturnType<typeof setTimeout> | undefined;
    let failures = 0;
    let isAsking = false;
    const later = () => {
      clearTimeout(timer);
      const seconds = Math.min(longestSeconds, every * 2 ** failures);
      timer = setTimeout(() => void bring(), seconds * 1000);
    };
    // All that is seen, in one question: page after page it would not be a list of one moment.
    async function bring() {
      // Nobody looks. It goes on when somebody does.
      if (document.hidden || isAsking) return;
      isAsking = true;
      const limit = Math.max(inPage, Math.ceil(shown / inPage) * inPage);
      const input = { ...given, limit, refresh: true } as unknown as Input<Id>;
      try {
        const page = (await api[id](input, stop.signal)) as Page;
        if (stop.signal.aborted) return;
        failures = 0;
        setFailing(false);
        rememberTenants(client, page);
        client.setQueryData<InfiniteData<Page>>(key, { pages: [page], pageParams: [undefined] });
      } catch {
        if (stop.signal.aborted) return;
        failures += 1;
        setFailing(true);
      } finally {
        isAsking = false;
      }
      later();
    }
    const onSeen = () => {
      if (document.hidden) clearTimeout(timer);
      else void bring();
    };
    document.addEventListener("visibilitychange", onSeen);
    later();
    return () => {
      stop.abort();
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onSeen);
    };
  }, [client, every, goesOn, hash, id, shown]);
  return {
    data: data && ({ items, pages: data.pages, whole: !list.hasNextPage } as Pages<Id>),
    error: isFetchNextPageError ? null : error,
    isFetching: isFetching && !isFetchingNextPage,
    refetch: () => {
      client.setQueryData<InfiniteData<unknown>>(queryKey, firstPage);
      void list.refetch();
    },
    foot: {
      shown,
      more: list.hasNextPage,
      onMore: () => {
        void list.fetchNextPage();
      },
      busy: isFetching,
      error: isFetchNextPageError ? error : null,
    },
    live: {
      at: dataUpdatedAt,
      state: isLong ? "long" : paused ? "paused" : failing ? "failing" : "on",
      onPause,
    },
  };
}

export interface WatchOptions<Answer, Data> {
  /** What the answer means, or its failure when it is not one, given what there was before. */
  settle?: (answer: Promise<Answer>, before: () => Data | undefined) => Promise<Data>;
  /** Whether it is still worth asking, given what there is. */
  goesOn?: (now: Data) => boolean;
}

export const watchedKey = (id: Watched) => [id, {}];

/** Asks for one of the things that may be asked on a timer, and goes on asking. */
export function useWatched<Id extends Watched, Data = Result<Id>>(
  id: Id,
  {
    settle = (answer) => answer as Promise<unknown> as Promise<Data>,
    goesOn = () => true,
  }: WatchOptions<Result<Id>, Data> = {},
): UseQueryResult<Data, ApiError> {
  const queryKey = watchedKey(id);
  return useQuery<Data, ApiError>({
    queryKey,
    queryFn: ({ client, signal }) =>
      settle(api[id]({} as Input<Id>, signal), () => client.getQueryData<Data>(queryKey)),
    refetchInterval: ({ state: { data } }) =>
      data === undefined || goesOn(data) ? everySeconds[id] * 1000 : false,
    // A session that ends while nobody looks takes away what the page shows.
    refetchIntervalInBackground: id === "getSession",
  });
}

export interface Changes<Id extends Call> {
  /** The call that reads what this one answers: it has it now, and does not ask for it. */
  is?: { [Look in Call]: Result<Id> extends Result<Look> ? Look : never }[Call];
  /** The calls whose answers it makes old. */
  makesOld?: readonly Call[] | ((answer: Result<Id>) => readonly Call[]);
}

/**
 * Asks the server to do something, or to look at what it is given. It is never tried again by itself, and
 * what it was given is forgotten when the screen goes away. A password does not go through here, nor an operation
 * of KMIP, which may have a key: `useSignIn`, `useAskKmip`.
 */
export function useAction<Id extends Call>(
  id: Id,
  { is, makesOld = [] }: Changes<Id> = {},
): UseMutationResult<Result<Id>, ApiError, Input<Id>> {
  const client = useQueryClient();
  return useMutation<Result<Id>, ApiError, Input<Id>>({
    mutationFn: (input) => api[id](input),
    gcTime: 0,
    onSuccess: (answer) => {
      if (is !== undefined) client.setQueryData([is, {}], (): unknown => answer);
      askAgain(client, typeof makesOld === "function" ? makesOld(answer) : makesOld);
    },
  });
}
