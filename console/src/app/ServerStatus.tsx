import { type Schemas, useStatus } from "#api";
import { StatusBadge, Tooltip } from "#ui";

import { useTexts } from "./texts";

/** Whether the server can serve, always in sight. Why not is in the overview, and it goes there. */
export function ServerStatus() {
  const t = useTexts();
  const { data, error } = useStatus();
  function said({ can_serve, degraded }: Schemas["Status"]) {
    if (!can_serve) return { tone: "danger", ...t.server.unavailable } as const;
    if (degraded.length > 0) return { tone: "warning", ...t.server.withWarnings } as const;
    return { tone: "success", ...t.server.available } as const;
  }
  // What it said before is not how it is now.
  const now =
    error !== null ? ({ tone: "danger", ...t.server.unreachable } as const) : data && said(data);
  if (now === undefined) return null;
  const { tone, label, means } = now;
  return (
    <Tooltip to="/" hint={means}>
      <StatusBadge label={label} tone={tone} />
    </Tooltip>
  );
}
