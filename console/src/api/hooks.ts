// A hook for each call of the contract, but those of the session (session.ts) and the one that sends KMIP (kmip.ts).
import { useEffect, useRef } from "react";

import { defaultTenant } from "#lib/tenant";

import type { Call, Input, Schemas } from "./calls";
import {
  type Filters,
  useAction,
  useAnswer,
  useAskAgain,
  useKept,
  usePages,
  useWatched,
} from "./queries";

// How the server is. These four are asked for by themselves, on a timer.
export const useStatus = () => useWatched("getStatus");
export const useMetrics = () => useWatched("getMetrics");
export const useSummary = () => useWatched("getSummary");
export const useInfrastructure = () => useWatched("getInfrastructure");
export const useServer = () => useAnswer("getServer", {});
export const usePlugin = () => useAnswer("getPlugin", {});
export const useNodes = () => useAnswer("listNodes", {});

// The configuration.
export const useConfiguration = () => useAnswer("getConfiguration", {});
export const useDescribeConfiguration = () => useAnswer("describeConfiguration", {});
export const useValidateConfiguration = () => useAction("validateConfiguration");

/** What is made of the configuration file. */
const ofTheFile = [
  "getClient",
  "getConfiguration",
  "getKmip",
  "getSession",
  "getStatus",
  "listClients",
  "listDeniedCertificates",
  "listKmipUsers",
  "listTickets",
] as const satisfies Call[];

/** With `apply: false` it only says what it would do. */
export const useChangeConfiguration = () =>
  useAction("changeConfiguration", { makesOld: ({ applied }) => (applied ? ofTheFile : []) });
export const useReadConfigurationAgain = () =>
  useAction("readConfigurationAgain", {
    is: "getConfiguration",
    makesOld: ofTheFile.filter((it) => it !== "getConfiguration"),
  });

// The clients. A name that is not known yet waits.
export const useClients = () => useAnswer("listClients", {});
export const useClient = (name: string | undefined) => useAnswer("getClient", of({ name }));
export const useKmipUsers = (name: string | undefined) => usePages("listKmipUsers", of({ name }));
export const useTickets = (name: string | undefined) => usePages("listTickets", of({ name }));
export const useDeniedCertificates = () => useAnswer("listDeniedCertificates", {});

// The objects.
/** `null` waits. `isLive`: it is brought up to date by itself while it is seen. */
export const useObjects = (filters: Filters<"listObjects"> | null = {}, isLive = false) =>
  usePages("listObjects", filters ?? undefined, isLive);
/** Two tenants may have the same identifier. Nothing is said of `default`, which is what the server takes without one. */
export const useObject = (id: string | undefined, tenant: string = defaultTenant) =>
  useAnswer(
    "getObject",
    id === undefined ? undefined : { id, ...(tenant !== defaultTenant && { tenant }) },
  );

/** Gives the function that asks for an object of `default` when something is pressed, for what it is tied to. */
export function useAskObject() {
  const kept = useKept();
  return (id: string) => kept("getObject", { id });
}

// KMIP.
/** With `false` it waits. */
export const useKmip = (asks = true) => useAnswer("getKmip", asks ? {} : undefined);
export const useDescribeKmip = (version: Input<"describeKmip">["version"] = "3.0") =>
  useAnswer("describeKmip", { version });

// The audit trail.
export const useAuditLines = (filters: Filters<"listAuditLines"> = {}) =>
  usePages("listAuditLines", filters);
export const useAuditChain = () => useAnswer("getAuditChain", {});
export const useAuditVerification = () =>
  useRun("getAuditVerification", "audit_verification", ["getAuditChain"]);
export const useVerifyAudit = () =>
  useAction("verifyAudit", { is: "getAuditVerification", makesOld: ["getStatus"] });

// The catalogue and the backend.
export const useJournal = (filters: Filters<"listJournal"> = {}) =>
  usePages("listJournal", filters);
export const useComparison = () => useAnswer("getComparison", {});
export const useComparisonRun = () => useRun("getComparisonRun", "comparison");
export const useRunComparison = () =>
  useAction("runComparison", { is: "getComparisonRun", makesOld: ["getStatus"] });
export const useStopComparison = () =>
  useAction("stopComparison", { is: "getComparisonRun", makesOld: ["getStatus"] });
export const useAdoption = () => useRun("getAdoption", "adoption", ["getObject", "listObjects"]);
export const useAdoptKeys = () =>
  useAction("adoptKeys", { is: "getAdoption", makesOld: ["getStatus"] });
export const useStopAdoption = () =>
  useAction("stopAdoption", { is: "getAdoption", makesOld: ["getStatus"] });
export const useAcceptRestored = () =>
  useAction("acceptRestored", {
    makesOld: ["getObject", "getStatus", "listJournal", "listObjects"],
  });

/** What is asked for, unless some of it is not known yet. */
function of<Name extends string>(input: Record<Name, string | undefined>) {
  return Object.values(input).includes(undefined) ? undefined : (input as Record<Name, string>);
}

type Task = Schemas["Status"]["under_way"][number];

/** Whether somebody asked for something that takes long and it has not ended, as the status says. */
export const useUnderWay = (task: Task) => useStatus().data?.under_way.includes(task) === true;

/**
 * How something that takes long went. The status says when it ends, and then this asks for it, once:
 * `underWay` is `true` until then. What was found so far is asked for with "Refresh".
 */
function useRun<Id extends "getAdoption" | "getAuditVerification" | "getComparisonRun">(
  id: Id,
  task: Task,
  makesOld: readonly Call[] = [],
) {
  const askAgain = useAskAgain();
  const run = useAnswer(id, {} as Input<Id>);
  const status = useStatus();
  // It may have begun after the status was asked for: what it was then says nothing of it.
  const { state } = (run.data ?? {}) as Partial<Pick<Schemas["ComparisonRun"], "state">>;
  const begun = state === "running" && status.dataUpdatedAt <= run.dataUpdatedAt;
  const underWay = begun || status.data?.under_way.includes(task) === true;
  const was = useRef(false);
  useEffect(() => {
    if (was.current && !underWay) askAgain([id, ...makesOld]);
    was.current = underWay;
  });
  return { ...run, underWay };
}
