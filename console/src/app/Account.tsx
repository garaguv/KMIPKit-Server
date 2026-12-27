import { useState } from "react";

import { useSession, useSignOut } from "#api";
import { Button, Inline, Text, useToast } from "#ui";

/** Who is here, and how to leave. */
export function Account() {
  const { user, client } = useSession();
  const signOut = useSignOut();
  const toast = useToast();
  const [leaving, setLeaving] = useState(false);

  async function leave() {
    setLeaving(true);
    try {
      await signOut();
    } catch (error) {
      setLeaving(false);
      toast({
        tone: "danger",
        title: `Could not sign out: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  return (
    <Inline>
      <Text inline>
        {user.name}{" "}
        <Text inline muted>
          of {client.name}
        </Text>
      </Text>
      <Button
        label="Sign out"
        icon="sign-out"
        size="small"
        busy={leaving}
        onPress={() => {
          void leave();
        }}
      />
    </Inline>
  );
}
