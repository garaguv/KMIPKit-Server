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
  const isChanged = ({ file: before, tree }: Edit) =>
    !same(writtenOf({ settings, tree }), writtenOf({ settings, tree: before }));
  if (kept.version !== version) {
    const { tree, lost } = isChanged(kept)
      ? rebase(settings, kept.file, kept.tree, file)
      : { tree: file, lost: undefined };
    // Each reading has its version, though the file says the same.
    edit = { version, file, tree, lost: same(kept.file, file) ? kept.lost : lost };
    setKept(edit);
  }

  return {
    ...edit,
    /** What is sent to the server. */
    asked: {
      version,
      configuration: writtenOf({ settings, tree: edit.tree }) as Schemas["ConfigurationTree"],
    },
    changed: isChanged(edit),
    change: (tree: Block) => {
      setKept({ ...edit, tree });
    },
    /** It is in the file now. What was written here after it was checked is not, and goes on being a change. */
    wrote: ({ configuration: written }: Schemas["ProposedConfiguration"]) => {
      setKept((now) => ({ ...now, file: written, lost: undefined }));
    },
    /** Back to what the file says. */
    leave: () => {
      setKept({ version, file: edit.file, tree: edit.file });
    },
  };
}
