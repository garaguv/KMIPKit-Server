import { type QueryClient, useQueryClient, type UseQueryResult } from "@tanstack/react-query";
import { createContext, use } from "react";

import { defaultTenant } from "#lib/tenant";

import { api, type Schemas } from "./calls";
import { useSeenTenants, useWatched, watchedKey } from "./queries";
import { ApiError } from "./request";

export type Session = Schemas["Session"];
export type May = Session["may"][number];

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

const key = watchedKey("getSession");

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
  return useWatched<"getSession", SessionState>("getSession", {
    settle: async (answer, before) => {
      try {
        return { signedIn: true, session: await answer };
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "not_signed_in") throw error;
        return signedOut(before, true, error.problem?.product?.name);
      }
    },
    goesOn: ({ signedIn }) => signedIn,
  });
}

/** Forgets everything that the server said to who was here. `ended`: the server did it, and not who was here. */
export function forget(client: QueryClient, ended: boolean) {
  client.setQueryData<SessionState>(key, (before) => signedOut(before, ended));
  client.removeQueries({ predicate: ({ queryKey }) => queryKey[0] !== key[0] });
  client.getMutationCache().clear();
}

/**
 * Gives the function that signs in. The password goes from the form to the request and nowhere else: not
 * through `useAction`, because TanStack Query keeps what a mutation was given.
 */
export function useSignIn() {
  const client = useQueryClient();
  return async (user: string, password: string) => {
    const session = await api.signIn({ user, password });
    client.setQueryData<SessionState>(key, { signedIn: true, session });
  };
}

/** Gives the function that signs out. If the server does not answer it fails, and who is here still is. */
export function useSignOut() {
  const client = useQueryClient();
  return async () => {
    try {
      await api.signOut({});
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

export interface Tenants {
  /** Those of the server, or none if there is only `default`: most servers have one, and it is not named. */
  all: readonly string[];
  /** The tenant of something, to be said beside it. `undefined` if there is only `default`. */
  of: (tenant: string) => string | undefined;
}

/** The tenants of the server: those the session says, which are of its file, and any other that an answer named. */
export function useTenants(): Tenants {
  const all = new Set([...useSession().tenants, ...useSeenTenants()]);
  all.delete(defaultTenant);
  const isAlone = all.size === 0;
  return {
    all: isAlone ? [] : [defaultTenant, ...[...all].sort()],
    of: (tenant) => (isAlone ? undefined : tenant),
  };
}
