import { useStatus } from "#api";
import { DataView, PageHeader, Split } from "#ui";

import { Answer } from "./Answer";
import { ServerFacts, StatusFacts } from "./Facts";
import { Numbers } from "./Numbers";
import { useTexts } from "./texts";

/** Whether it serves, and what is wrong; then how much it is used, and beside it what it is. */
export function OverviewScreen() {
  const t = useTexts();
  const status = useStatus();
  return (
    <>
      <PageHeader title={t.title} />
      <Split
        aside={
          <>
            {status.data !== undefined && <StatusFacts status={status.data} />}
            <ServerFacts />
          </>
        }
      >
        <DataView answer={status} what={t.status} empty="never">
          {(now) => <Answer status={now} />}
        </DataView>
        <Numbers />
      </Split>
    </>
  );
}
