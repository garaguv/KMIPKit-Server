import { Button } from "../Button/Button";

export interface DownloadButtonProps {
  /** What it saves, with a verb: "Download the certificate". */
  label: string;
  /** The name of the file. The browser takes out of it what cannot be there. */
  file: string;
  /** What the file has. A text is written in UTF-8. */
  content: string | Uint8Array<ArrayBuffer>;
}

/** Gives something as a file, which is made in the page: what is not to be drawn, or is for another program. */
export function DownloadButton({ label, file, content }: DownloadButtonProps) {
  return (
    <Button
      label={label}
      icon="download"
      onPress={() => {
        // Never a type that the browser would open.
        const address = URL.createObjectURL(
          new Blob([content], { type: "application/octet-stream" }),
        );
        const link = document.createElement("a");
        link.href = address;
        link.download = file;
        link.click();
        // Not at once: a browser may read it a moment later. And not much later: it may be a key.
        setTimeout(() => {
          URL.revokeObjectURL(address);
        }, 1000);
      }}
    />
  );
}
