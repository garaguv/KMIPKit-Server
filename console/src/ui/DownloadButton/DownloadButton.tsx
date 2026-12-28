import { Button } from "../Button/Button";
import { saveFile } from "./saveFile";

export interface DownloadButtonProps {
  /** What it saves, with a verb: "Download the certificate". */
  label: string;
  /** The name of the file. The browser takes out of it what cannot be there. */
  file: string;
  /** What the file has. A text is written in UTF-8. */
  content: string | Uint8Array<ArrayBuffer>;
}

/** Gives as a file what is here already. What has to be asked for, or may be a secret, is of `saveFile`. */
export function DownloadButton({ label, file, content }: DownloadButtonProps) {
  return (
    <Button
      label={label}
      icon="download"
      onPress={() => {
        saveFile(file, content);
      }}
    />
  );
}
