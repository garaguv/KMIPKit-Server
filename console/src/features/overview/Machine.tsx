import { type Schemas, useInfrastructure } from "#api";
import { useFormats } from "#i18n";
import {
  Card,
  DataView,
  Grid,
  KeyValueList,
  Link,
  Meter,
  Section,
  Stack,
  StatusBadge,
  Text,
} from "#ui";

import { Services } from "./Services";
import { useTexts } from "./texts";

type Infrastructure = Schemas["Infrastructure"];

/** What this node runs on, and whether there is room; and then all that listens. */
export function Machine() {
  const t = useTexts();
  const { duration } = useFormats();
  const infrastructure = useInfrastructure();
  const { data } = infrastructure;
  return (
    <DataView answer={infrastructure} what={t.machine.what} empty="never">
      {(now) => (
        <Stack gap="vast">
          <Section
            title={t.machine.title}
            description={data && t.machine.up(duration(data.up_seconds))}
            actions={<Link to="/nodes">{t.machine.nodes}</Link>}
          >
            <Grid fill>
              <Node {...now} />
              <Database {...now} />
              <Backend {...now} />
            </Grid>
          </Section>
          <Services services={now.services} />
        </Stack>
      )}
    </DataView>
  );
}

const partOf = (some: number | null, all: number | null) =>
  some === null || all === null || all === 0 ? undefined : some / all;

function Node({ processor, memory, disks, files }: Infrastructure) {
  const t = useTexts();
  const { number, percent, size, list } = useFormats();
  const { cores, used, used_by_server, load } = processor;
  const known = <Value,>(value: Value | null, write: (value: Value) => string) =>
    value === null ? t.unknown : write(value);
  const limited = [processor, memory].some(({ within }) => within === "limit");
  return (
    <Card level={3} title={limited ? t.machine.limit : t.machine.machine}>
      <Stack>
        <Meter
          label={cores === null ? t.machine.processor : t.machine.cores(cores)}
          value={known(used, percent)}
          part={used ?? undefined}
          hint={[
            used_by_server === null ? undefined : t.machine.byServer(percent(used_by_server)),
            load === null ? undefined : t.machine.load(load.map((it) => number(it))),
          ]
            .filter((it) => it !== undefined)
            .join(" ")}
        />
        <Meter
          label={t.machine.memory}
          value={
            memory.used_bytes === null || memory.total_bytes === null
              ? t.unknown
              : t.machine.of(size(memory.used_bytes), size(memory.total_bytes))
          }
          part={partOf(memory.used_bytes, memory.total_bytes)}
          hint={
            memory.server_bytes === null ? undefined : t.machine.byServer(size(memory.server_bytes))
          }
        />
        {disks.map(({ used_for, used_bytes, free_bytes }) => (
          <Meter
            key={used_for.join()}
            label={t.machine.disk(list(used_for.map((it) => t.machine.disks[it])))}
            value={t.machine.free(size(free_bytes))}
            part={partOf(used_bytes, used_bytes + free_bytes)}
          />
        ))}
        {disks.length === 0 && <Meter label={t.machine.aDisk} value={t.unknown} />}
        <Meter
          label={t.machine.files}
          value={
            files.open === null || files.most === null
              ? known(files.open, number)
              : t.machine.of(number(files.open), number(files.most))
          }
          part={partOf(files.open, files.most)}
        />
      </Stack>
    </Card>
  );
}

function Database({ postgresql }: Infrastructure) {
  const t = useTexts();
  const { number, size, brief } = useFormats();
  if (postgresql === null)
    return (
      <Card level={3} title={t.services.names.postgresql}>
        <StatusBadge tone="danger" label={t.database.silent} />
        <Text>{t.catalogue}</Text>
      </Card>
    );
  const { version, answer_seconds, database_bytes, connections } = postgresql;
  return (
    <Card level={3} title={t.database.title(version)}>
      <Stack>
        <Meter
          label={t.database.connections}
          value={t.machine.of(number(connections.open), number(connections.most))}
          part={partOf(connections.open, connections.most)}
          hint={t.database.ofAll}
        />
        <KeyValueList
          items={[
            { label: t.database.answers, value: brief(answer_seconds) },
            { label: t.database.size, value: size(database_bytes) },
          ]}
        />
      </Stack>
    </Card>
  );
}

function Backend({ plugin }: Infrastructure) {
  const t = useTexts();
  const { number, brief } = useFormats();
  const { backend, calls, work } = plugin;
  return (
    <Card level={3} title={t.backend.title} actions={<Link to="/backend">{t.mend.backend}</Link>}>
      <Stack>
        <StatusBadge kind="backend" name={backend.state} />
        <Meter
          label={t.backend.running}
          value={t.machine.of(number(calls.running), number(calls.at_once))}
          part={partOf(calls.running, calls.at_once)}
          hint={t.backend.waiting(calls.waiting)}
        />
        <KeyValueList
          items={[
            { label: t.backend.plugin, value: `${plugin.name} ${plugin.version}` },
            { label: t.backend.calls, value: number(work.count) },
            { label: t.backend.failed, value: number(work.failed) },
            {
              label: t.backend.mean,
              value: work.mean_seconds === null ? t.use.none : brief(work.mean_seconds),
            },
          ]}
        />
      </Stack>
    </Card>
  );
}
