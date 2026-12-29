import { useState } from "react";
import { useLocation, useSearchParams } from "react-router";

import {
  ApiError,
  type Schemas,
  useChangeConfiguration,
  useConfiguration,
  useDescribeConfiguration,
  useDoes,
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
  ErrorState,
  Form,
  GoTo,
  Inline,
  NotYet,
  PageHeader,
  Prose,
  RefreshButton,
  Stack,
  Text,
} from "#ui";

import { AroundContext } from "./around";
import { dangersOf } from "./dangers";
import { Difference } from "./Difference";
import { useEdit } from "./edit";
import { FileState } from "./FileState";
import { Finder, Found, isAsked, useAsked } from "./Finder";
import { Groups } from "./Groups";
import { ReadAgain } from "./ReadAgain";
import { type Checked, Checks, Findings, Review } from "./Review";
import { changesOf, pathOf, type Setting, type Whole, writtenOf } from "./settings";
import { useTexts } from "./texts";
import { fileOf } from "./tree";

/** The whole configuration of the server, as the server describes it: this page knows no setting. */
export function ConfigurationScreen() {
  const t = useTexts();
  const may = useMay("change");
  const description = useDescribeConfiguration();
  const configuration = useConfiguration();
  // A lab has no file to change nor to read again.
  const file = configuration.data?.file ?? null;
  const mayChange = may && file !== null;
  const changes = useDoes(mayChange ? "changeConfiguration" : undefined);
  const readsAgain = useDoes(mayChange ? "readConfigurationAgain" : undefined);
  const refetch = async () => (await configuration.refetch()).data;
  return (
    <>
      <PageHeader
        title={t.title}
        description={t.description}
        actions={
          <>
            {readsAgain === true && <ReadAgain onFailed={configuration.refetch} />}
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
          <DataView
            // What is drawn depends on whether it can be changed, and is not changed for another under who reads.
            answer={
              mayChange && changes === undefined
                ? { ...configuration, data: undefined }
                : configuration
            }
            what={t.what}
            empty="never"
          >
            {(it) =>
              changes === true && file !== null ? (
                <Changed settings={settings} configuration={it} file={file} refetch={refetch} />
              ) : (
                <Looked settings={settings} configuration={it} isNotYet={changes === false} />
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
function Looked({
  settings,
  configuration,
  isNotYet,
}: PartProps & {
  /** Who is here may change it, and the server does not do it yet. */
  isNotYet: boolean;
}) {
  const t = useTexts();
  const { version, configuration: running } = configuration;
  const whole: Whole = { settings, tree: running };
  const { missing, goTo, group, onChoose, addressOf } = usePlace(whole);
  const [asked, ask] = useAsked();
  return (
    <AroundContext
      value={{ whole, file: fileOf(configuration), running, version, editable: false }}
    >
      <Stack>
        {missing}
        <FileState {...{ configuration, settings, addressOf }} />
        {configuration.file !== null && (
          <>
            {isNotYet ? (
              <Inline gap="tiny">
                <Text inline muted>
                  {t.fromHere}
                </Text>
                <NotYet />
              </Inline>
            ) : (
              <Prose muted>{t.look}</Prose>
            )}
            <CheckFile
              key={version}
              asked={{
                version,
                configuration: writtenOf({ settings, tree: fileOf(configuration) }) as Asked,
              }}
            />
          </>
        )}
        <Groups
          chosen={group}
          waits={configuration.waits_for_a_restart}
          onChoose={onChoose}
          onChange={nothing}
          finder={<Finder asked={asked} onAsk={ask} />}
          found={isAsked(asked) ? <Found asked={asked} addressOf={addressOf} /> : undefined}
        />
        {goTo}
      </Stack>
    </AroundContext>
  );
}

const nothing = () => undefined;

type Asked = Schemas["ConfigurationTree"];

/** Whether what the file says is valid, for who may look and change nothing: the server says too what it did not look at for them. */
function CheckFile({ asked }: { asked: Schemas["ProposedConfiguration"] }) {
  const t = useTexts();
  const validate = useValidateConfiguration();
  const found = validate.data;
  return (
    <Stack gap="medium">
      <Inline>
        <Button
          label={t.check.begin}
          busy={validate.isPending}
          onPress={() => {
            validate.mutate(asked);
          }}
        />
      </Inline>
      {validate.error !== null && <ErrorState title={t.check.notChecked} error={validate.error} />}
      {found !== undefined && (
        <>
          <Alert
            tone={found.valid ? "success" : "danger"}
            title={found.valid ? t.check.valid(found.not_checked.length > 0) : t.check.notValid}
            announce
          >
            {!found.valid && <Findings of={found.errors} />}
          </Alert>
          <Checks warnings={found.warnings} unchecked={found.not_checked} />
        </>
      )}
    </Stack>
  );
}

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
  const { missing, goTo, goAgain, group, onChoose, addressOf } = usePlace(whole);
  const [asked, ask] = useAsked();
  const changes = edit.changed ? changesOf(whole, edit.file) : [];
  const validate = useValidateConfiguration();
  const change = useChangeConfiguration();
  /** What was wrong when it was checked. */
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
      // What is valid is said with what it would do, where it is decided.
      if (!validation.valid) {
        setFound(validation);
        return;
      }
      const would = await change.mutateAsync({ ...asked, apply: false });
      const dangers = dangersOf(settings, edit.file, asked.configuration, client.name);
      setChecked({ asked, validation, would, dangers });
    } catch (error) {
      await fail(error);
    }
  }

  return (
    <AroundContext value={{ whole, file: edit.file, running, version, editable: true }}>
      <Stack>
        {missing}
        <FileState {...{ configuration, settings, addressOf }} />
        {edit.lost !== undefined && <Moved lost={edit.lost} />}
        <Form
          key={form}
          long
          submitLabel={t.submit}
          idle={!edit.changed}
          onSubmit={check}
          changed={edit.changed}
          errors={found?.errors}
          warnings={found?.warnings}
          actions={
            edit.changed ? (
              <>
                <Text strong>{t.changes(changes.length)}</Text>
                {/* Away from the one that goes on. */}
                <Button
                  label={t.discard.label}
                  onPress={() => {
                    setDiscarding(true);
                  }}
                />
                <Difference changes={changes} addressOf={addressOf} />
              </>
            ) : (
              <Text muted>{t.nothingChanged}</Text>
            )
          }
        >
          <Groups
            chosen={group}
            waits={configuration.waits_for_a_restart}
            changes={changes}
            onChoose={onChoose}
            onChange={edit.change}
            finder={<Finder asked={asked} onAsk={ask} />}
            found={isAsked(asked) ? <Found asked={asked} addressOf={addressOf} /> : undefined}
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
        onDone={edit.wrote}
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

/** What a group that was chosen by hand leaves in the address: the page is there already. */
const byHand = { chosenByHand: true };
const isByHand = (state: unknown) =>
  typeof state === "object" && state !== null && "chosenByHand" in state;

/** The group that a place is in: `clients` for `clients[1].name`. */
const groupOf = (path: string | undefined) => path && /^[^.[]*/.exec(path)?.[0];

/**
 * The place that the address asks for: `?setting=` and, for one of a list, a `name=` for each block. A group that is
 * chosen by hand is in the address too, so that who comes back finds it there.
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
    now = find();
    setWent(now);
  }

  const queryOf = (path: string) => {
    const next = new URLSearchParams(query);
    next.delete("name");
    next.set("setting", path);
    return next;
  };
  return {
    // Who chose a group by hand goes on from its name in the list.
    goTo: <GoTo key={key} path={wasByHand ? undefined : now.path} />,
    /** The group to be seen. Without one, the first. */
    group: groupOf(now.path),
    /** That there is no such place, if there is none. */
    missing: setting !== null && now.path === undefined && (
      <Alert tone="warning" title={t.nowhere.title(setting)} announce>
        <Text>{t.nowhere.does}</Text>
      </Alert>
    ),
    /** Goes to where the address says, because what was there was drawn again. */
    goAgain: () => {
      if (setting !== null) setQuery(query, { replace: true });
    },
    onChoose: (group: string) => {
      setQuery(queryOf(group), { replace: true, state: byHand });
    },
    addressOf: (path: string): ConsolePath => `/configuration?${queryOf(path).toString()}`,
  };
}
