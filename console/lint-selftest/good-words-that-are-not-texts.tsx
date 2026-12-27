// src/features/example/Example.tsx breaks nothing
import { DataView, Icon, Link, Text } from "#ui";

import { useTexts } from "./texts";

export function Example({ id, name }: { id: string; name: string }) {
  const t = useTexts();
  return (
    <Text size="small">
      <Icon name="objects" label={t.object} />
      <Link to={`/objects/${encodeURIComponent(id)}`}>{`${id} · ${name}`}</Link> ({t.found(3)})
      <DataView answer={t.answer} what={t.what} skeleton="table" empty="never">
        {() => id}
      </DataView>
    </Text>
  );
}
