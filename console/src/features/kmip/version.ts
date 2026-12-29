import { useSearchParams } from "react-router";

import type { Version } from "./KmipPage";

export const versions: readonly Version[] = ["3.0", "2.1", "2.0"];

/** The version of KMIP that is asked for, which is in the address: `?version=2.1`. */
export function useVersion() {
  const [search, setSearch] = useSearchParams();
  const version = versions.find((it) => it === search.get("version")) ?? "3.0";
  return [
    version,
    (chosen: Version) => {
      setSearch(
        (now) => {
          now.set("version", chosen);
          return now;
        },
        { replace: true },
      );
    },
  ] as const;
}
