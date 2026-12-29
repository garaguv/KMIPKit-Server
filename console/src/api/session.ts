import {
  type QueryClient,
  type QueryKey,
  useQueryClient,
  type UseQueryResult,
} from "@tanstack/react-query";
import { createContext, use } from "react";

import { forgetSecrets } from "#lib/forgotten";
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
      /** Whose it was, if they were writing something: it waits for them, out of sight, and for nobody else. */
      kept?: Session | undefined;
    };

const key = watchedKey("getSession");

const signedOut = (
  before: SessionState | undefined,
  ended: boolean,
  product?: string,
): Extract<SessionState, { signedIn: false }> => ({
  signedIn: false,
  product: product ?? (before?.signedIn === true ? before.session.product.name : before?.product),
  ended: ended && (before?.signedIn === true || before?.ended === true),
  kept: ended && before?.signedIn === false ? before.kept : undefined,
});

/** The state of the session, for the gate of src/app/. A screen, which is behind the gate, has `useSession`. */
export function useSessionState(): UseQueryResult<SessionState, ApiError> {
  return useWatched<"getSession", SessionState>("getSession", {
    settle: async (answer, before) => {
      try {
        return { signedIn: true, session: await answer };
      } catch (error) {
        if (!(error instanceof ApiError) || error.code !== "not_signed_in") throw error;
        return signedOut(before(), true, error.problem?.product?.name);
      }
    },
    goesOn: ({ signedIn }) => signedIn,
  });
}

const isOther = ({ queryKey }: { queryKey: QueryKey }) => queryKey[0] !== key[0];

/**
 * Forgets everything that the server said to who was here. `ended`: the server did it, and not who was here. If they were
 * writing something then, the page waits for them as it was, but for its secrets.
 */
export function forget(client: QueryClient, ended: boolean, isWriting = () => false) {
  const before = client.getQueryData<SessionState>(key);
  // Several questions may be told the same.
  if (ended && before?.signedIn === false) return;
  const kept = ended && before?.signedIn === true && isWriting() ? before.session : undefined;
  client.setQueryData<SessionState>(key, { ...signedOut(before, ended), kept });
  client.getMutationCache().clear();
  if (kept === undefined) {
    client.removeQueries({ predicate: isOther });
    return;
  }
  forgetSecrets();
  // What the form is drawn with is there when they come back, however long it takes.
  for (const query of client.getQueryCache().findAll({ predicate: isOther }))
    query.setOptions({ ...query.options, gcTime: Infinity });
}

/** Whether two sessions are of the same user of the same client. */
const isSame = (one: Session, other: Session) =>
  one.client.name === other.client.name && one.user.name === other.user.name;

/**
 * Gives the function that signs in. The password goes from the form to the request and nowhere else: not
 * through `useAction`, because TanStack Query keeps what a mutation was given.
 */
export function useSignIn() {
  const client = useQueryClient();
  return async (user: string, password: string) => {
    const session = await api.signIn({ user, password });
    const before = client.getQueryData<SessionState>(key);
    const kept = before?.signedIn === false ? before.kept : undefined;
    // What waited is asked for again when it is drawn; nobody else finds anything of it.
    if (kept !== undefined && isSame(kept, session))
      await client.invalidateQueries({ predicate: isOther });
    else client.removeQueries({ predicate: isOther });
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
