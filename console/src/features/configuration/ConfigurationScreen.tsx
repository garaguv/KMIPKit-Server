import { useState } from "react";
import { useLocation, useSearchParams } from "react-router";

import {
  ApiError,
  type Schemas,
  useChangeConfiguration,
  useConfiguration,
  useDescribeConfiguration,
  useMay,
  useSession,
  useValidateConfiguration,
} from "#api";
import type { ConsolePath } from "#lib/path";
import {
  Alert,
  Button,
  Code,
  ConfirmDialog,
  DataView,
  Form,
  GoTo,
  PageHeader,
  Prose,
  RefreshButton,
  Stack,
  Text,
} from "#ui";

import { AroundContext } from "./around";
import { dangersOf } from "./dangers";
import { useEdit } from "./edit";
import { FileState } from "./FileState";
import { Finder } from "./Finder";
import { Groups } from "./Groups";
import { ReadAgain } from "./ReadAgain";
import { type Checked, Review } from "./Review";
import { pathOf, type Setting, type Whole } from "./settings";
import { useTexts } from "./texts";
import { fileOf, isIn } from "./tree";

/** The whole configuration of the server, as the server describes it: this page knows no setting. */
export function ConfigurationScreen() {
  const t = useTexts();
  const may = useMay("change");
  const description = useDescribeConfiguration();
  const configuration = useConfiguration();
  // A lab has no file to change nor to read again.
  const file = configuration.data?.file ?? null;
  const refetch = async () => (await configuration.refetch()).data;
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={
          <>
            {may && file !== null && <ReadAgain onFailed={configuration.refetch} />}
            <RefreshButton answer={configuration} />
          </>
        }
      />
      <DataView
        answer={description}
        what={t.settings}
        empty={{ when: ({ settings }) => settings.length === 0, ...t.noSetting }}
      >
        {({ settings }) => (
          <DataView answer={configuration} what={t.what} empty="never">
            {(it) =>
              may && file !== null ? (
                <Changed settings={settings} configuration={it} file={file} refetch={refetch} />
              ) : (
                <Looked settings={settings} configuration={it} />
              )
            }
          </DataView>
        )}
      </DataView>
    </>
  );
}

interface PartProps {
  settings: readonly Setting[];
  configuration: Schemas["Configuration"];
}

/** For who may only look: what the server runs with, as values. */
function Looked({ settings, configuration }: PartProps) {
  const t = useTexts();
  const { version, configuration: running } = configuration;
  const whole: Whole = { settings, tree: running };
  const { missing, goTo, onOpen, addressOf } = usePlace(whole);
  return (
    <AroundContext
      value={{ whole, file: fileOf(configuration), running, version, editable: false }}
    >
      <Stack>
        {missing}
        <FileState {...{ configuration, settings, addressOf }} />
        {configuration.file !== null && <Prose>{t.look}</Prose>}
        <Finder addressOf={addressOf} />
        <Groups waits={configuration.waits_for_a_restart} onOpen={onOpen} onChange={nothing} />
        {goTo}
      </Stack>
    </AroundContext>
  );
}

const nothing = () => undefined;

/** For who may change it: what the file says, in a form. It is checked, then said what it would do, and then done. */
function Changed({
  settings,
  configuration,
  file: path,
  refetch,
}: PartProps & {
  file: string;
  /** Asks for the configuration again, and gives it. */
  refetch: () => Promise<Schemas["Configuration"] | undefined>;
}) {
  const t = useTexts();
  const { client } = useSession();
  const { version, configuration: running } = configuration;
  const edit = useEdit(settings, configuration);
  const whole: Whole = { settings, tree: edit.tree };
  const { missing, goTo, goAgain, onOpen, addressOf } = usePlace(whole);
  const validate = useValidateConfiguration();
  const change = useChangeConfiguration();
  const [found, setFound] = useState<Schemas["Validation"]>();
  const [checked, setChecked] = useState<Checked>();
  const [discarding, setDiscarding] = useState(false);
  /** What was written in a control and is not worth anything yet goes away with the form it is in. */
  const [form, setForm] = useState(0);

  /** Says why something was not done, unless the file is another: then it begins again from it, and that is said. */
  async function fail(error: unknown) {
    if (error instanceof ApiError && error.code === "configuration_changed") {
      const now = await refetch();
      if (now !== undefined && now.version !== version) return;
    }
    throw error;
  }

  async function check() {
    setFound(undefined);
    const { asked } = edit;
    try {
      const validation = await validate.mutateAsync(asked);
      setFound(validation);
      if (!validation.valid) return;
      const would = await change.mutateAsync({ ...asked, apply: false });
      const dangers = dangersOf(settings, edit.file, asked.configuration, client.name);
      setChecked({ asked, validation, would, dangers });
    } catch (error) {
      await fail(error);
    }
  }

  // What is valid is said with what it would do, where it is decided.
  const wrong = found?.valid === false && checked === undefined ? found : undefined;
  return (
    <AroundContext value={{ whole, file: edit.file, running, version, editable: true }}>
      <Stack>
        {missing}
        <FileState {...{ configuration, settings, addressOf }} />
        {edit.lost !== undefined && <Moved lost={edit.lost} />}
        <Finder addressOf={addressOf} />
        <Form
          key={form}
          long
          submitLabel={t.submit}
          submitDisabled={!edit.changed}
          onSubmit={check}
          changed={edit.changed}
          errors={wrong?.errors}
          warnings={wrong?.warnings}
          actions={
            edit.changed ? (
              <Button
                label={t.discard.label}
                onPress={() => {
                  setDiscarding(true);
                }}
              />
            ) : (
              <Text muted>{t.nothingChanged}</Text>
            )
          }
        >
          <Groups
            waits={configuration.waits_for_a_restart}
            onOpen={onOpen}
            onChange={edit.change}
          />
        </Form>
        {goTo}
      </Stack>
      <ConfirmDialog
        open={discarding}
        onClose={() => {
          setDiscarding(false);
        }}
        title={t.discard.title}
        confirmLabel={t.discard.confirm}
        onConfirm={() => {
          edit.leave();
          setFound(undefined);
          setForm(form + 1);
          goAgain();
        }}
      >
        <Text>{t.discard.lost}</Text>
      </ConfirmDialog>
      <Review
        file={path}
        checked={checked}
        onClose={() => {
          setChecked(undefined);
        }}
        onDone={() => {
          edit.leave();
          setFound(undefined);
        }}
        onFailed={fail}
      />
    </AroundContext>
  );
}

/** The file changed while somebody was writing here. */
function Moved({ lost }: { lost: readonly string[] }) {
  const t = useTexts();
  return (
    <Alert tone="warning" title={t.moved.title} announce>
      <Text>{t.moved.kept}</Text>
      {lost.length > 0 && (
        <Stack gap="tiny">
          <Text>{t.moved.lost}</Text>
          {lost.map((path) => (
            <Text key={path}>
              <Code>{path}</Code>
            </Text>
          ))}
        </Stack>
      )}
    </Alert>
  );
}

/** What a group that was opened by hand leaves in the address: the page is there already. */
const byHand = { openedByHand: true };
const isByHand = (state: unknown) =>
  typeof state === "object" && state !== null && "openedByHand" in state;

/**
 * The place that the address asks for: `?setting=` and, for one of a list, a `name=` for each block. A group that is
 * opened by hand is in the address too, so that who comes back finds it open.
 */
function usePlace(whole: Whole) {
  const t = useTexts();
  const [query, setQuery] = useSearchParams();
  const location = useLocation();
  const { key } = location;
  const wasByHand = isByHand(location.state);
  const setting = query.get("setting");
  const find = () => ({
    key,
    path: setting === null ? undefined : pathOf(whole, setting, query.getAll("name")),
  });
  // It is looked for once in each visit: afterwards the place of a block may be of another.
  const [went, setWent] = useState(find);
  let now = went;
  if (went.key !== key) {
    now = wasByHand ? { key, path: undefined } : find();
    setWent(now);
  }

  const queryOf = (path: string) => {
    const next = new URLSearchParams(query);
    next.delete("name");
    next.set("setting", path);
    return next;
  };
  return {
    goTo: <GoTo key={key} path={now.path} />,
    /** That there is no such place, if there is none. */
    missing: setting !== null && now.path === undefined && !wasByHand && (
      <Alert tone="warning" title={t.nowhere.title(setting)} announce>
        <Text>{t.nowhere.does}</Text>
      </Alert>
    ),
    /** Goes to where the address says, because what was there was drawn again. */
    goAgain: () => {
      if (setting !== null) setQuery(query, { replace: true });
    },
    onOpen: (group: string) => {
      // What went to a place opened it.
      if (now.path !== undefined && isIn(now.path, group)) return;
      setQuery(queryOf(group), { replace: true, state: byHand });
    },
    addressOf: (path: string): ConsolePath => `/configuration?${queryOf(path).toString()}`,
  };
}
