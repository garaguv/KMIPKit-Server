import { useState } from "react";

import { useReadConfigurationAgain } from "#api";
import { Button, ConfirmDialog, Text, useToast } from "#ui";

import { useTexts } from "./texts";

/** Has the server read its file again, for who may change it. `onFailed`: it was refused, and the server knows why. */
export function ReadAgain({ onFailed }: { onFailed: () => unknown }) {
  const t = useTexts();
  const toast = useToast();
  const readAgain = useReadConfigurationAgain();
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button
        label={t.readAgain.label}
        onPress={() => {
          setOpen(true);
        }}
      />
      <ConfirmDialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title={t.readAgain.title}
        confirmLabel={t.readAgain.confirm}
        onConfirm={async () => {
          try {
            await readAgain.mutateAsync({});
          } catch (error) {
            onFailed();
            throw error;
          }
          toast({ tone: "success", title: t.readAgain.done });
        }}
      >
        <Text>{t.readAgain.does}</Text>
        <Text>{t.readAgain.node}</Text>
      </ConfirmDialog>
    </>
  );
}
