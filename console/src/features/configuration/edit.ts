import { useMemo, useState } from "react";

import type { Schemas } from "#api";

import { rebase } from "./rebase";
import { type Setting, writtenOf } from "./settings";
import { type Block, fileOf, same } from "./tree";

interface Edit {
  /** The reading of the file that it was begun from. */
  version: string;
  /** What the file said then. */
  file: Block;
  /** The same, with what was changed here. */
  tree: Block;
  /** The file changed under it. The places where what was written here did not fit any more. */
  lost?: string[] | undefined;
}

/**
 * What somebody is changing of the file. When the server reads another file it begins again from what that one says,
 * with what was changed here on it where it still fits.
 */
export function useEdit(settings: readonly Setting[], configuration: Schemas["Configuration"]) {
  const { version } = configuration;
  const file = useMemo(() => fileOf(configuration), [configuration]);
  const [kept, setKept] = useState<Edit>({ version, file, tree: file });
  let edit = kept;
  if (kept.version !== version) {
    const untouched = same(kept.tree, kept.file);
    const { tree, lost } = untouched
      ? { tree: file, lost: undefined }
      : rebase(settings, kept.file, kept.tree, file);
    // Each reading has its version, though the file says the same.
    edit = { version, file, tree, lost: same(kept.file, file) ? kept.lost : lost };
    setKept(edit);
  }

  const asked = writtenOf({ settings, tree: edit.tree });
  return {
    ...edit,
    /** What is sent to the server. */
    asked: { version, configuration: asked as Schemas["ConfigurationTree"] },
    changed: !same(asked, writtenOf({ settings, tree: edit.file })),
    change: (tree: Block) => {
      setKept({ ...edit, tree });
    },
    /** Back to what the file says: it was written, or nobody wants it. */
    leave: () => {
      setKept({ version, file: edit.file, tree: edit.file });
    },
  };
}
