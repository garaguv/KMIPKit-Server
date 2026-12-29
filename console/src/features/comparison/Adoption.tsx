import { type ComponentProps, useState } from "react";

import {
  type Schemas,
  useAdoption,
  useAdoptKeys,
  useMay,
  usePlugin,
  useStatus,
  useStopAdoption,
} from "#api";
import { cut, visible } from "#lib/visible";
import {
  Alert,
  Button,
  ConfirmDialog,
  DataView,
  ErrorState,
  Inline,
  Progress,
  Prose,
  RefreshButton,
  Section,
  Stack,
  Text,
} from "#ui";

import { AdoptionForm } from "./AdoptionForm";
import { AdoptionLines, AdoptionWent } from "./AdoptionWent";
import { useTexts } from "./texts";

/** What is written in the form, and what is written now. */
type Drafted = Pick<ComponentProps<typeof AdoptionForm>, "draft" | "onDraft">;
type Request = Schemas["AdoptionRequest"];

/**
 * Makes objects of keys that the backend had: first what it would do, and then the same, once somebody has seen it
 * and typed whose they will be.
 */
export function Adoption({ draft, onDraft }: Drafted) {
  const t = useTexts();
  const may = useMay("change");
  const run = useAdoption();
  const adopt = useAdoptKeys();
  const stop = useStopAdoption();
  /** What is about to be done, if somebody says yes, and how many keys it was when it was tried. */
  const [asking, setAsking] = useState<{ request: Request; count: number }>();
  return (
    <Stack>
      {may && (
        <Section title={t.adopt.title} description={t.adopt.description}>
          <Ask draft={draft} onDraft={onDraft} busy={run.underWay} onTry={adopt.mutateAsync} />
        </Section>
      )}
      <Section
        title={t.adopt.last}
        description={t.adopt.lastDescription}
        actions={
          <Inline>
            <RefreshButton answer={run} />
            {may && run.underWay && (
              <Button
                label={t.adopt.stop}
                busy={stop.isPending}
                onPress={() => {
                  stop.mutate({});
                }}
              />
            )}
          </Inline>
        }
      >
        <Stack gap="medium">
          {run.underWay && stop.error !== null && (
            <ErrorState title={t.notStopped} error={stop.error} />
          )}
          <DataView
            answer={run}
            what={t.adopt.what}
            empty={{
              when: ({ state }) => state === "never" && !run.underWay,
              title: t.adopt.none.title,
              description: t.adopt.none.description,
            }}
          >
            {(last) =>
              run.underWay ? (
                <Going last={last} />
              ) : may ? (
                <ToApply
                  last={last}
                  onApply={(request, count) => {
                    setAsking({ request, count });
                  }}
                />
              ) : (
                <AdoptionWent last={last} />
              )
            }
          </DataView>
        </Stack>
      </Section>
      <ConfirmDialog
        open={asking !== undefined}
        onClose={() => {
          setAsking(undefined);
        }}
        title={t.adopt.question(cut(visible(asking?.request.owner ?? "")))}
        confirmLabel={t.adopt.apply}
        tone="accent"
        name={asking?.request.owner ?? ""}
        onConfirm={async () => {
          if (asking !== undefined) await adopt.mutateAsync({ ...asking.request, apply: true });
        }}
      >
        {asking !== undefined && (
          <Prose>
            {t.adopt.means(
              asking.count,
              cut(visible(asking.request.owner)),
              asking.request.keys.length > 0,
            )}
          </Prose>
        )}
      </ConfirmDialog>
    </Stack>
  );
}

/** How the last one went and the way to do it, unless the server would refuse it now: then, why. */
function ToApply({
  last,
  onApply,
}: {
  last: Schemas["Adoption"];
  onApply: (request: Request, count: number) => void;
}) {
  const t = useTexts();
  const listing = usePlugin().data?.capabilities.listing;
  const status = useStatus().data;
  const cannot =
    listing === "No"
      ? t.adopt.cannot
      : (status?.restored ?? null) === null
        ? undefined
        : t.adopt.held.title;
  // Until the backend says that it lists them it is not known whether it can be done.
  const isKnown = listing !== undefined && status !== undefined;
  return (
    <AdoptionWent
      last={last}
      onApply={isKnown && cannot === undefined ? onApply : undefined}
      cannot={cannot}
    />
  );
}

/** The form, if there is something to adopt and it can be done now. */
function Ask({
  draft,
  onDraft,
  busy,
  onTry,
}: Drafted & {
  busy: boolean;
  onTry: (request: Request) => Promise<unknown>;
}) {
  const t = useTexts();
  const plugin = usePlugin();
  const restored = (useStatus().data?.restored ?? null) !== null;
  if (restored) {
    return (
      <Alert tone="warning" title={t.adopt.held.title}>
        <Text>{t.adopt.held.what}</Text>
      </Alert>
    );
  }
  return (
    <DataView
      answer={plugin}
      what={t.adopt.backend}
      empty={{
        when: ({ capabilities }) => capabilities.listing === "No",
        title: t.adopt.notListed.title,
        description: t.adopt.notListed.description,
      }}
    >
      {({ capabilities }) => (
        <AdoptionForm
          keepsState={capabilities.keeps.includes("State")}
          draft={draft}
          onDraft={onDraft}
          busy={busy}
          onTry={onTry}
        />
      )}
    </DataView>
  );
}

/** What it had done when it was last asked for. Only "Refresh" asks for it: each time is a line of the audit trail. */
function Going({ last }: { last: Schemas["Adoption"] }) {
  const t = useTexts();
  // If somebody else began this one, what is known is of the one before.
  const own = last.state === "running" ? last : undefined;
  const lines = own === undefined ? 0 : own.lines.length + own.lines_left_out;
  const applies = own?.asked?.apply === true;
  return (
    <Stack gap="medium">
      <Progress
        label={applies ? t.adopt.goes : t.adopt.tries}
        hint={lines === 0 ? t.wait : t.adopt.soFar(lines)}
      />
      {applies && <Text>{t.adopt.stopMeans}</Text>}
      {own !== undefined && <AdoptionLines last={own} />}
    </Stack>
  );
}
