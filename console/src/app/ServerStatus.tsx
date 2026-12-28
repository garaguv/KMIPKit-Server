import { useStatus } from "#api";
import { StatusBadge } from "#ui";

import { useTexts } from "./texts";

/** Whether the server can serve, always in sight. Why not is in the overview. */
export function ServerStatus() {
  const t = useTexts();
  const { data, error } = useStatus();
  // What it said before is not how it is now.
  if (error !== null) return <StatusBadge label={t.server.noAnswer} tone="danger" />;
  if (data === undefined) return null;
  if (!data.can_serve) return <StatusBadge label={t.server.notServing} tone="danger" />;
  return data.degraded.length > 0 ? (
    <StatusBadge label={t.server.withProblems} tone="warning" />
  ) : (
    <StatusBadge label={t.server.serving} tone="success" />
  );
}
