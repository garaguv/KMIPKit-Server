import { type ReactNode, useEffect, useRef } from "react";

import { SessionContext, useSessionState } from "#api";
import { SignInScreen } from "#features/sign-in";
import { ErrorState, PlainPage, Spinner, Text } from "#ui";

import { SessionEnd } from "./SessionEnd";
import { useTexts } from "./texts";

/** Nothing of the console is drawn until the server says who is here. */
export function SessionGate({ children }: { children: ReactNode }) {
  const t = useTexts();
  const { data: state, error, isFetching, refetch } = useSessionState();

  // The form that signed in is gone, or the button that signed out, and the focus was in it: it goes where a change of route
  // takes it.
  const signedIn = state?.signedIn;
  const before = useRef(signedIn);
  useEffect(() => {
    if (before.current === signedIn) return;
    if (before.current !== undefined) document.querySelector("h1")?.focus();
    before.current = signedIn;
  }, [signedIn]);

  if (state === undefined) {
    return error === null ? (
      <PlainPage title={t.gate.title}>
        <Spinner label={t.gate.asking} />
      </PlainPage>
    ) : (
      <PlainPage title={t.gate.title}>
        <ErrorState
          title={t.gate.failed}
          error={error}
          busy={isFetching}
          onRetry={() => {
            void refetch();
          }}
        />
      </PlainPage>
    );
  }
  if (!state.signedIn) return <SignInScreen product={state.product} ended={state.ended} />;

  const { session } = state;
  if (!session.may.includes("look")) {
    return (
      <PlainPage product={session.product.name} title={t.mayNot.title}>
        <Text>{t.mayNot.why(session.client.name)}</Text>
      </PlainPage>
    );
  }
  return (
    <SessionContext value={session}>
      <SessionEnd left={session.ends_in} />
      {children}
    </SessionContext>
  );
}
