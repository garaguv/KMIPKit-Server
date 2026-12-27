import {
  QueryClient,
  useMutation,
  type UseMutationResult,
  useQuery,
  type UseQueryResult,
} from "@tanstack/react-query";

import { type ApiError, type ApiPath, request } from "./request";

/*
 * Who asks the server, and when.
 *
 * Almost every call leaves a line in the audit trail and prolongs the session, so the page asks when the
 * user goes to a screen or presses "Refresh", and never by itself: nothing is tried again, nor asked again
 * because the window has the focus. Three calls say only how the server is, leave no line and prolong
 * nothing. They, and no other, are asked on a timer: `watched` is the whole list.
 */
const watched = {
  session: { path: "/api/v1/session", everySeconds: 60 },
  status: { path: "/api/v1/status", everySeconds: 15 },
  metrics: { path: "/api/v1/metrics", everySeconds: 15 },
} as const satisfies Record<string, { path: ApiPath; everySeconds: number }>;

export type Watched = keyof typeof watched;

export const newQueryClient = () =>
  new QueryClient({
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

/** Asks for something when it is first needed. `undefined` waits: what to ask for is not known yet. */
export function useAnswer<Result>(path: ApiPath | undefined): UseQueryResult<Result, ApiError> {
  return useQuery<Result, ApiError>({
    queryKey: [path],
    queryFn: ({ signal }) => request<Result>("GET", path ?? "/api/v1/", { signal }),
    enabled: path !== undefined,
  });
}

export const watchedKey = (name: Watched) => ["watched", name];

export interface WatchOptions<Result> {
  /** What the answer means, or its failure when it is not one, given what there was before. */
  settle?: (answer: Promise<unknown>, before: Result | undefined) => Promise<Result>;
  /** Whether it is still worth asking, given what there is. */
  goesOn?: (now: Result) => boolean;
}

/** Asks for one of the three things that may be asked on a timer, and goes on asking. */
export function useWatched<Result>(
  name: Watched,
  {
    settle = (answer) => answer as Promise<Result>,
    goesOn = () => true,
  }: WatchOptions<Result> = {},
): UseQueryResult<Result, ApiError> {
  const { path, everySeconds } = watched[name];
  return useQuery<Result, ApiError>({
    queryKey: watchedKey(name),
    queryFn: ({ client, signal }) =>
      settle(request("GET", path, { signal }), client.getQueryData<Result>(watchedKey(name))),
    refetchInterval: ({ state: { data } }) =>
      data === undefined || goesOn(data) ? everySeconds * 1000 : false,
    // A session that ends while nobody looks takes away what the page shows.
    refetchIntervalInBackground: name === "session",
  });
}

/**
 * Asks the server to do something, or to look at what it is given. It is never tried again by itself, and
 * what it was given is forgotten when the screen goes away. A password does not go through here: signIn.
 */
export function useAction<Input, Result>(
  action: (input: Input) => Promise<Result>,
): UseMutationResult<Result, ApiError, Input> {
  return useMutation<Result, ApiError, Input>({ mutationFn: action, gcTime: 0 });
}
