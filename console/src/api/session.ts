import { type QueryClient, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { createContext, use } from "react";

import type { Sentence } from "#lib/sentence";

import { useWatched, watchedKey } from "./queries";
import { ApiError, request } from "./request";

/** What the session may do: to look, to change the server, to ask for operations of KMIP. */
export type May = "look" | "change" | "kmip";

/**
 * Who is here, and what they may do.
 *
 * shortcut: written by hand from what the contract fixed first, until console/api/openapi.yaml is in this
 * branch; then `npm run api:types` writes schema.ts and this is the `Session` of it.
 */
export interface Session {
  product: { name: string; version: string; built_on: Sentence };
  client: { name: string };
  user: { name: string };
  /** `change` and `kmip` are there only when the server lets the console do that. There may be more one day. */
  may: May[];
  /** What the server says at each start. */
  notices: Sentence[];
  /** Seconds that are left: if nothing is asked, and whatever is done. */
  ends_in: { idle_seconds: number; longest_seconds: number };
}

/** What the page knows of the session: there is one, or there is none and somebody has to sign in. */
export type SessionState =
  | { signedIn: true; session: Session }
  | {
      signedIn: false;
      /** The name the server gives itself, if it said it. */
      product: string | undefined;
      /** There was a session, and the server ended it. */
      ended: boolean;
    };

const path = "/api/v1/session";
const key = watchedKey("session");

const signedOut = (
  before: SessionState | undefined,
  ended: boolean,
  product?: string,
): SessionState => ({
  signedIn: false,
  product: product ?? (before?.signedIn === true ? before.session.product.name : before?.product),
  ended: ended && (before?.signedIn === true || before?.ended === true),
});

/** The state of the session, for the gate of src/app/. A screen, which is behind the gate, has `useSession`. */
export function useSessionState(): UseQueryResult<SessionState, ApiError> {
  return useWatched<SessionState>("session", {
    settle: async (answer, before) => {
      try {
        return { signedIn: true, session: (await answer) as Session };
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "not_signed_in") throw error;
        return signedOut(before, true, error.problem.product?.name);
      }
    },
    goesOn: ({ signedIn }) => signedIn,
  });
}

/** Forgets everything that the server said to who was here. `ended`: the server did it, and not who was here. */
export function forget(client: QueryClient, ended: boolean) {
  client.setQueryData<SessionState>(key, (before) => signedOut(before, ended));
  client.removeQueries({ predicate: ({ queryKey }) => queryKey[1] !== key[1] });
  client.getMutationCache().clear();
}

/**
 * Gives the function that signs in. The password goes from the form to the request and nowhere else: not
 * through `useAction`, because TanStack Query keeps what a mutation was given.
 */
export function useSignIn() {
  const client = useQueryClient();
  return async (user: string, password: string) => {
    const session = await request<Session>("POST", path, { body: { user, password } });
    client.setQueryData<SessionState>(key, { signedIn: true, session });
  };
}

/** Gives the function that signs out. If the server does not answer it fails, and who is here still is. */
export function useSignOut() {
  const client = useQueryClient();
  return async () => {
    try {
      await request<undefined>("DELETE", path);
    } catch (error) {
      // It was over already, and `request` has told it.
      if (error instanceof ApiError && error.code === "not_signed_in") return;
      throw error;
    }
    forget(client, false);
  };
}

/** The gate of src/app/ puts the session here for the screens. */
export const SessionContext = createContext<Session | undefined>(undefined);

/** Who is here. For the screens, which are all behind the gate: there is always somebody. */
export function useSession(): Session {
  const session = use(SessionContext);
  if (session === undefined)
    throw new Error("This component is not behind the gate of the session.");
  return session;
}

/** Whether who is here may do it. The page does not show what they may not; the server refuses it anyway. */
export const useMay = (what: May) => useSession().may.includes(what);
