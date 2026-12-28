import { formats } from "#i18n";

const { count, duration, number } = formats.en;

export const en = {
  alarms: {
    audit: {
      alarm: "Alarm: more than 1 minute, or that the last try to send them fails",
      failing: "Alarm: the last try to chain and send them failed",
      label: "The oldest audit line waits",
    },
    backend: { alarm: "Alarm: 1 minute down", label: "The backend" },
    description:
      "The numbers that are worth an alarm, with the one that the guide of the metrics proposes for each. The console sends none: it is set in Prometheus.",
    journal: {
      alarm: "Alarm: more than 15 minutes, for 5 minutes",
      label: "The oldest operation open in the journal",
    },
    keys: { alarm: "Alarm: any", label: "Keys that are gone or different" },
    refused: {
      alarm:
        "By a limit, by the system or with a denied certificate, as far as this screen has seen. Alarm: any",
      label: "Connections refused in 5 minutes",
    },
    serves: { alarm: "Alarm: 1 minute without serving", label: "The server can serve" },
    title: "What to watch",
  },
  atMost: (name: string, most: number) => `${name}, of ${number(most)} at most`,
  description: "How much this node is used, how long it takes, and what fails.",
  groups: {
    backend: "The plugin and the backend",
    catalogue: "The catalogue, the journal and the audit trail",
    comparison: "The comparison with the backend",
    connections: "Connections",
    requests: "Requests",
    server: "The server",
  },
  kept: "The lines have what this screen has seen since it was opened, for an hour at most. Nothing else keeps it: they begin again when somebody comes back.",
  metrics: "the metrics",
  no: "No",
  none: {
    description:
      "The numbers of the server would be here. They come by themselves every 15 seconds.",
    title: "The server gives no metric",
  },
  perMinute: (name: string) => `${name}, in a minute`,
  since: "What is counted is of this node, since it started:",
  sinceItStarted: (name: string) => `${name}, since it started`,
  title: "Metrics",
  took: {
    all: "All",
    average: (times: number, seconds: number) =>
      `${count(times, { one: "time", other: "times" })}, and ${duration(seconds)} on average.`,
    longer: (than: string) => `Longer than ${than}`,
    none: "None yet.",
    of: "Of which",
    upTo: (bound: string) => `Up to ${bound}`,
  },
  unknown: "Not known now",
  yes: "Yes",
};
