import { useServer } from "#api";
import { Code, DataView, Disclosure, KeyValueList, Moment, Text } from "#ui";

import { useTexts } from "./texts";

/** What the server is, for who looks for it. It does not change while it runs, and is asked for when it is opened. */
export function About() {
  const t = useTexts();
  return (
    <Disclosure title={t.server.title}>
      <Facts />
    </Disclosure>
  );
}

function Facts() {
  const t = useTexts();
  const server = useServer();
  return (
    <DataView answer={server} what={t.server.what} empty="never">
      {({ product, node, kmip, in_lab }) => (
        <KeyValueList
          items={[
            ...(in_lab ? [{ label: t.server.lab, value: t.server.inLab }] : []),
            { label: t.server.product, value: `${product.name} ${product.version}` },
            { label: t.server.versions, value: kmip.versions.join(", ") },
            { label: t.server.node, value: <Code>{node.id}</Code> },
            { label: t.server.started, value: <Moment at={node.started_at} /> },
            { label: t.server.vendor, value: product.vendor },
            { label: t.server.builtOn, value: <Text fromServer>{product.built_on}</Text> },
            { label: t.server.source, value: product.source },
          ]}
        />
      )}
    </DataView>
  );
}
