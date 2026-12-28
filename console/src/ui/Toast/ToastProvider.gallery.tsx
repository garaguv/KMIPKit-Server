import { Button } from "../Button/Button";
import type { GalleryEntry } from "../gallery";
import { Inline } from "../Inline/Inline";
import { useToast } from "./toast";

function Sample() {
  const toast = useToast();
  return (
    <Inline>
      <Button
        label="It ended well"
        onPress={() => {
          toast({ tone: "success", title: "The comparison ended, and nothing differs." });
        }}
      />
      <Button
        label="It goes on"
        onPress={() => {
          toast({ tone: "info", title: "The comparison began." });
        }}
      />
      <Button
        label="Something to know"
        onPress={() => {
          toast({ tone: "warning", title: "Your session ends in two minutes." });
        }}
      />
      <Button
        label="It failed"
        onPress={() => {
          toast({ tone: "danger", title: "Could not sign out: the server does not answer." });
        }}
      />
    </Inline>
  );
}

export const gallery: GalleryEntry = {
  component: "ToastProvider",
  about:
    "A toast says once how an action ended, over the page: `useToast()({ tone, title })`. What has to be seen until it is over is an Alert; what failed in a form is said by the form.",
  samples: [
    {
      title: "Those that go by themselves, and those that stay until they are closed",
      show: () => <Sample />,
    },
  ],
};
