import type { GalleryEntry } from "../gallery";
import { KeyValueList } from "../KeyValueList/KeyValueList";
import { type Answer, DataView } from "./DataView";

type Nodes = string[];

const answer: Answer<Nodes> = {
  data: undefined,
  error: null,
  isFetching: false,
  refetch: () => undefined,
};
const error = Object.assign(new Error("The catalogue does not answer."), {
  code: "catalogue_unavailable",
});

const Sample = (given: Partial<Answer<Nodes>>) => (
  <DataView
    answer={{ ...answer, ...given }}
    what="the nodes"
    skeleton="table"
    empty={{
      when: (nodes) => nodes.length === 0,
      title: "This server has one node",
      description: "Others appear here when they start with the same catalogue.",
    }}
  >
    {(nodes) => <KeyValueList items={nodes.map((name) => ({ label: name, value: "Serving" }))} />}
  </DataView>
);

export const gallery: GalleryEntry = {
  component: "DataView",
  about:
    "The one way of showing what the server gives. It takes what the hook of #api gave, and draws the state it is in.",
  samples: [
    { title: "It is coming", show: () => <Sample isFetching /> },
    { title: "It failed", show: () => <Sample error={error} /> },
    { title: "There is none", show: () => <Sample data={[]} /> },
    { title: "It is here", show: () => <Sample data={["node-1", "node-2"]} /> },
    {
      title: "It was here, and asking again failed",
      show: () => <Sample data={["node-1"]} error={error} />,
    },
  ],
};
