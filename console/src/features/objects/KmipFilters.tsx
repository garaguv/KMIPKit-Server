import { useDescribeKmip, useMay, usePlugin } from "#api";
import { MaskInput, Select, TextInput } from "#ui";

import type { ObjectFilters } from "./filters";
import { useTexts } from "./texts";

interface KmipFiltersProps {
  written: ObjectFilters;
  onWrite: (filters: ObjectFilters) => void;
}

/** What is chosen by its name in KMIP: from the description of who may ask for it, or from what the backend does. */
export const KmipFilters = (props: KmipFiltersProps) =>
  useMay("kmip") ? <Described {...props} /> : <OfTheBackend {...props} />;

function Described(props: KmipFiltersProps) {
  const { enumerations, masks } = useDescribeKmip().data ?? {};
  return (
    <Both
      {...props}
      algorithms={enumerations?.CryptographicAlgorithm}
      usages={masks?.CryptographicUsageMask}
    />
  );
}

function OfTheBackend(props: KmipFiltersProps) {
  const supports = usePlugin().data?.capabilities.supports;
  const algorithms = supports?.flatMap(({ algorithm }) => algorithm ?? []);
  return <Both {...props} algorithms={algorithms && [...new Set(algorithms)].sort()} />;
}

/** While the names do not come, or if nobody gives them, each is written. */
function Both({
  written,
  onWrite,
  algorithms,
  usages,
}: KmipFiltersProps & {
  algorithms?: readonly string[] | undefined;
  usages?: readonly string[] | undefined;
}) {
  const t = useTexts();
  const algorithm = written.algorithm ?? "";
  // One of a key that was brought here may be none of those of the backend.
  const names = new Set([...(algorithms ?? []), ...(algorithm === "" ? [] : [algorithm])]);
  const chosen = written.usage?.split("|").filter(Boolean) ?? [];
  return (
    <>
      {algorithms === undefined || algorithms.length === 0 ? (
        <TextInput
          label={t.filters.algorithm}
          hint={t.like("AES")}
          code
          path="algorithm"
          value={algorithm}
          onChange={(name) => {
            onWrite({ algorithm: name });
          }}
        />
      ) : (
        <Select
          label={t.filters.algorithm}
          path="algorithm"
          options={[
            { value: "", label: t.any },
            ...[...names].map((it) => ({ value: it, label: it })),
          ]}
          value={algorithm}
          onChange={(name) => {
            onWrite({ algorithm: name === "" ? undefined : name });
          }}
        />
      )}
      {usages === undefined ? (
        <TextInput
          label={t.filters.usage}
          hint={t.like("Encrypt|Decrypt")}
          code
          path="usage"
          value={written.usage ?? ""}
          onChange={(usage) => {
            onWrite({ usage });
          }}
        />
      ) : (
        <MaskInput
          label={t.filters.usage}
          path="usage"
          bits={[...new Set([...usages, ...chosen])]}
          value={written.usage}
          onChange={(usage) => {
            onWrite({ usage });
          }}
        />
      )}
    </>
  );
}
