import { type ReactNode, useEffect, useRef } from "react";

import { SessionContext, useSessionState } from "#api";
import { SignInScreen } from "#features/sign-in";
import { ErrorState, PlainPage, Spinner, Text } from "#ui";

import { SessionEnd } from "./SessionEnd";

/** Nothing of the console is drawn until the server says who is here. */
export function SessionGate({ children }: { children: ReactNode }) {
  const { data: state, error, isFetching, refetch } = useSessionState();

  // The form that signed in is gone, and the focus was in it: it goes where a change of route takes it.
  const signedIn = state?.signedIn;
  const signing = useRef(false);
  useEffect(() => {
    if (signedIn === true && signing.current) document.querySelector("h1")?.focus();
    signing.current = signedIn === false;
  }, [signedIn]);

  if (state === undefined) {
    return error === null ? (
      <PlainPage title="Console">
        <Spinner label="Asking the server who is here" />
      </PlainPage>
    ) : (
      <PlainPage title="Console">
        <ErrorState
          title="Could not ask the server who is here"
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
      <PlainPage product={session.product.name} title="You may not use the console">
        <Text>
          The client {session.client.name} is known to the server, and its configuration does not
          give it the console.
        </Text>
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
