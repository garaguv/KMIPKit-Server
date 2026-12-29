import { formats } from "#i18n";

const { number } = formats.en;

export const en = {
  alarms: {
    audit: {
      alarm: "Alarm: more than 1 minute, or that the last try to send them fails",
      failing: "Alarm: the last try to chain and send them failed",
      label: "The oldest audit line waits",
    },
    backend: { alarm: "Alarm: 1 minute down", label: "The backend" },
    description: "The console sends no alarm: these are to be set in Prometheus.",
    fine: "Fine",
    journal: {
      alarm: "Alarm: more than 15 minutes, for 5 minutes",
      label: "The oldest operation open in the journal",
    },
    look: "Look at this",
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
    console: "The console",
    requests: "Requests",
    server: "The server",
  },
  kept: "The lines are of the last hour at most, and only since this screen was opened: nothing else keeps them.",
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
  soFar: (total: number) => `${number(total)} since it started`,
  soon: (total: number, answers: number) =>
    `${number(total)} since it started. ${
      answers > 1
        ? `The line begins after ${number(answers)} more answers, and one comes every 15 seconds.`
        : "The line begins with the next answer, and one comes every 15 seconds."
    }`,
  title: "Metrics",
  took: {
    all: "All",
    half: "Half of them",
    longer: (than: string) => `Longer than ${than}`,
    mean: "On average",
    nearly: "95 of each 100",
    none: "None yet.",
    of: "Of which",
    soFar: "Up to here",
    times: "How many",
    took: "How long",
    upTo: (bound: string) => `Up to ${bound}`,
    values: "The values",
  },
  unknown: "Not known now",
  yes: "Yes",
};
