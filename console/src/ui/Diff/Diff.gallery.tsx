import type { GalleryEntry } from "../gallery";
import { Diff } from "./Diff";

export const gallery: GalleryEntry = {
  component: "Diff",
  about:
    "What a change would do to the configuration file, before it is done, or to bring it to where the file is kept.",
  samples: [
    {
      title: "Two places of a file, and a secret in the second",
      show: () => (
        <Diff
          label="The change of the file"
          diff={
            "@@ -14 +14,2 @@\n-  max_connections: 512\n+  max_connections: 1024\n+  max_connections_per_client: 32\n@@ -66 +67 @@\n-        password_hash: <secret>\n+        password_hash: <secret>\n"
          }
        />
      ),
    },
  ],
};
