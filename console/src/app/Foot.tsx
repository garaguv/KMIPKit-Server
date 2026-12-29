import { useState } from "react";

import { useSession } from "#api";
import { Button, Code, Dialog, Inline, Text } from "#ui";

import { useTexts } from "./texts";

/** The version, and behind a button what the server says of itself: how it was built, its licence and its source. */
export function Foot() {
  const t = useTexts();
  const { product } = useSession();
  const [open, setOpen] = useState(false);
  return (
    <Inline gap="tiny">
      <Text inline size="small" muted>
        {t.version(product.version)}
      </Text>
      <Button
        label={t.about.open}
        tone="quiet"
        size="small"
        onPress={() => {
          setOpen(true);
        }}
      />
      <Dialog
        open={open}
        onClose={() => {
          setOpen(false);
        }}
        title={t.about.title}
      >
        <Text strong>
          {product.name}, {t.version(product.version)}
        </Text>
        <Text fromServer>{product.built_on}</Text>
        {product.source !== null && (
          <Text>
            {t.about.source} <Code>{product.source}</Code>
          </Text>
        )}
      </Dialog>
    </Inline>
  );
}
