import { useStatus } from "#api";
import { DataView, PageHeader, Stack } from "#ui";

import { About } from "./About";
import { Answer } from "./Answer";
import { Last } from "./Last";
import { Machine } from "./Machine";
import { useTexts } from "./texts";
import { Use } from "./Use";

/** Whether it serves, and what is wrong; how much it is used; what it runs on; and what it is. It comes again by itself. */
export function OverviewScreen() {
  const t = useTexts();
  const status = useStatus();
  return (
    <>
      <PageHeader title={t.title} />
      <Stack gap="vast">
        <DataView answer={status} what={t.status} empty="never">
          {/* What it was is no answer to how it is. */}
          {(now) => <Answer status={now} isOld={status.error !== null} />}
        </DataView>
        <Use />
        <Machine />
        {status.data !== undefined && <Last status={status.data} />}
        <About />
      </Stack>
    </>
  );
}
