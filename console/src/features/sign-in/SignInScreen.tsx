import { useState } from "react";

import { useSignIn } from "#api";
import { Alert, Form, PlainPage, Text, TextInput } from "#ui";

import { useTexts } from "./texts";

export interface SignInScreenProps {
  /** The name the server gives itself, if it said it. */
  product: string | undefined;
  /** There was a session, and the server ended it. */
  ended: boolean;
  /** Who was writing something then, which waits for them. */
  kept?: string | undefined;
}

/** Asks for a user and a password. The certificate, which is needed too, was given by the browser already. */
export function SignInScreen({ product, ended, kept }: SignInScreenProps) {
  const t = useTexts();
  const signIn = useSignIn();
  const [user, setUser] = useState("");
  const [password, setPassword] = useState("");

  async function send() {
    // It is not kept, whatever the server answers.
    setPassword("");
    await signIn(user, password);
  }

  return (
    <PlainPage plate product={product} title={t.title} description={t.description}>
      {ended && (
        <Alert tone="info" title={t.ended} announce>
          {kept !== undefined && <Text>{t.kept(kept)}</Text>}
        </Alert>
      )}
      <Form submitLabel={t.submit} onSubmit={send}>
        <TextInput
          label={t.user}
          autoComplete="username"
          required
          value={user}
          onChange={setUser}
        />
        <TextInput
          label={t.password}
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
