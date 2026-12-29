import { useKmip, useMay } from "#api";
import type { ConsolePath } from "#lib/path";
import type { JumpPlace } from "#ui";

import { lettersOf } from "./operations";
import { useTexts } from "./texts";
import { small } from "./uses";

/** What has a form of its own. */
export interface Task {
  operation: string;
  to: ConsolePath;
  title: string;
  description: string;
}

export function useTasks(): Task[] {
  const t = useTexts();
  return [
    { operation: "Create", to: "/kmip/create", ...t.create },
    { operation: "CreateKeyPair", to: "/kmip/create-pair", ...t.pair },
    { operation: "Register", to: "/kmip/register", ...t.register },
    { operation: "Locate", to: "/kmip/find", ...t.find },
    ...small.map((it): Task => ({ operation: it, to: `/kmip/use/${it}`, ...t.use[it] })),
  ];
}

/**
 * What who is signed in may ask of KMIP, for the Jump of the bar: what has a form of its own, and any operation by its name
 * once something is written. Which ones the client may is asked for when somebody `looks`; until it is known the forms are there.
 */
export function useKmipPlaces(looks: boolean) {
  const t = useTexts();
  const tasks = useTasks();
  const may = useMay("kmip");
  const { data, error } = useKmip(may && looks);
  const operations = data?.operations ?? [];
  return {
    forms:
      may && error === null
        ? tasks
            .filter(({ operation }) => data === undefined || operations.includes(operation))
            // By the name of KMIP too, which is beside it.
            .map(({ operation, to, title }): JumpPlace => ({
              label: title,
              icon: "kmip",
              to,
              group: operation,
            }))
        : [],
    like: (text: string) => {
      const letters = lettersOf(text);
      return operations
        .filter((it) => letters !== "" && lettersOf(it).includes(letters))
        .map((it): JumpPlace => ({
          label: it,
          icon: "kmip",
          to: `/kmip/operations/${encodeURIComponent(it)}`,
          group: t.operations.one,
        }));
    },
  };
}
