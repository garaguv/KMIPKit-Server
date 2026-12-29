import { useState } from "react";

import { useSession, useSignOut } from "#api";
import { useFailureText } from "#i18n";
import { Button, ConfirmDialog, hasUnsaved, Inline, Text, useToast } from "#ui";

import { useTexts } from "./texts";

/** Who is here, and how to leave. */
export function Account() {
  const t = useTexts();
  const say = useFailureText();
  const { user, client } = useSession();
  const signOut = useSignOut();
  const toast = useToast();
  const [leaving, setLeaving] = useState(false);
  const [asking, setAsking] = useState(false);

  async function leave() {
    setLeaving(true);
    try {
      await signOut();
    } catch (error) {
      setLeaving(false);
      const { text, detail } = say(error);
      toast({ tone: "danger", title: t.account.signOutFailed(text), detail });
    }
  }

  return (
    <Inline>
      <Text inline muted>
        {t.account.who(user.name, client.name)}
      </Text>
      <Button
        label={t.account.signOut}
        icon="sign-out"
        tone="quiet"
        size="small"
        busy={leaving}
        onPress={() => {
          if (hasUnsaved()) setAsking(true);
          else void leave();
        }}
      />
      <ConfirmDialog
        open={asking}
        onClose={() => {
          setAsking(false);
        }}
        title={t.account.leave.title}
        confirmLabel={t.account.signOut}
        onConfirm={leave}
      >
        <Text>{t.account.leave.lost}</Text>
      </ConfirmDialog>
    </Inline>
  );
}
