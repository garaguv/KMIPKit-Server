import { useSession } from "#api";
import { Code, Dialog, Text } from "#ui";

import { useTexts } from "./texts";

export interface AboutProps {
  open: boolean;
  onClose: () => void;
}

/** What the server says of itself: how it was built, its licence and its source. */
export function About({ open, onClose }: AboutProps) {
  const t = useTexts();
  const { product } = useSession();
  return (
    <Dialog open={open} onClose={onClose} title={t.about.title}>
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
  );
}
