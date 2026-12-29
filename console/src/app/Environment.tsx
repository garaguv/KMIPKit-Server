import { useSession } from "#api";
import { EnvironmentLabel, Text } from "#ui";

import { useTexts } from "./texts";

/** That it is not for production, always in sight, and behind it the notices of the server, whole. Without any, nothing. */
export function Environment() {
  const t = useTexts();
  const { notices } = useSession();
  if (notices.length === 0) return null;
  return (
    <EnvironmentLabel
      label={t.environment.notForProduction}
      tone="warning"
      title={t.environment.notices}
    >
      {notices.map((notice) => (
        <Text key={notice} fromServer>
          {notice}
        </Text>
      ))}
    </EnvironmentLabel>
  );
}
