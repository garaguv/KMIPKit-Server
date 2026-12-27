import { useState } from "react";

import { ApiError, useSignIn } from "#api";
import { duration } from "#lib/duration";
import { Alert, Form, PlainPage, TextInput } from "#ui";

export interface SignInScreenProps {
  /** The name the server gives itself, if it said it. */
  product: string | undefined;
  /** There was a session, and the server ended it. */
  ended: boolean;
}

/** Asks for a user and a password. The certificate, which is needed too, was given by the browser already. */
export function SignInScreen({ product, ended }: SignInScreenProps) {
  const signIn = useSignIn();
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");

  async function send() {
    // It is not kept, whatever the server answers.
    setPassword("");
    try {
      await signIn(user, password);
    } catch (error) {
      if (error instanceof ApiError && error.retryAfter !== undefined) {
        throw new Error(`Too many attempts. Try again in ${duration(error.retryAfter)}.`, {
          cause: error,
        });
      }
      throw error;
    }
  }

  return (
    <PlainPage product={product} title="Sign in" description="With a user of your client.">
      {ended && <Alert tone="info" title="Your session ended. Sign in again to go on." announce />}
      <Form submitLabel="Sign in" onSubmit={send}>
        <TextInput label="User" autoComplete="username" required value={user} onChange={setUser} />
        <TextInput
          label="Password"
          type="password"
          autoComplete="current-password"
          required
          value={password}
          onChange={setPassword}
        />
      </Form>
    </PlainPage>
  );
}
