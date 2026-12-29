import { useState } from "react";

import { useSession, useSignOut } from "#api";
import { useFailureText } from "#i18n";
import {
  Button,
  ConfirmDialog,
  Divider,
  hasUnsaved,
  Inline,
  KeyValueList,
  LanguageSwitch,
  Profile,
  Stack,
  Text,
  ThemeSwitch,
  useToast,
} from "#ui";

import { About } from "./About";
import { useTexts } from "./texts";

/** Who is here, what they may do, their language and their theme, and how to leave. Under it, what this server is. */
export function Account() {
  const t = useTexts();
  const say = useFailureText();
  const { user, client, product, may, ends_in: left } = useSession();
  const signOut = useSignOut();
  const toast = useToast();
  const [leaving, setLeaving] = useState(false);
  const [asking, setAsking] = useState(false);
  const [about, setAbout] = useState(false);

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
    <>
      <Profile name={user.name} of={client.name}>
        {(close) => (
          <Stack>
            <KeyValueList
              aside
              items={[
                { label: t.account.user, value: user.name },
                { label: t.account.client, value: client.name },
                { label: t.account.may, value: t.account.mayDo(may) },
                {
                  label: t.account.ends,
                  value: t.account.endsIn(left.idle_seconds, left.longest_seconds),
                },
              ]}
            />
            <Divider />
            <LanguageSwitch />
            <ThemeSwitch />
            <Divider />
            <Button
              label={t.account.signOut}
              icon="sign-out"
              busy={leaving}
              onPress={() => {
                if (hasUnsaved()) {
                  close();
                  setAsking(true);
                } else void leave();
              }}
            />
            <Inline gap="tiny">
              <Text inline size="small" muted>
                {t.version(product.version)}
              </Text>
              <Button
                label={t.about.open}
                tone="quiet"
                size="small"
                onPress={() => {
                  close();
                  setAbout(true);
                }}
              />
            </Inline>
          </Stack>
        )}
      </Profile>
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
      <About
        open={about}
        onClose={() => {
          setAbout(false);
        }}
      />
    </>
  );
}
