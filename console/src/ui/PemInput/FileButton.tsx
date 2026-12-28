import { useRef, useState } from "react";

import { Button } from "../Button/Button";
import { Icon } from "../Icon/Icon";
import field from "../Field/Field.module.css";
import { useTexts } from "../texts";

export interface FileButtonProps {
  label: string;
  disabled?: boolean | undefined;
  /** Takes what the file has, which is read here and sent nowhere. Gives what is wrong with it, if it is. */
  onOpen: (bytes: Uint8Array<ArrayBuffer>) => Promise<string | undefined>;
}

/** Opens a file of whoever uses the page. That of the browser says its text in its own language. Only for ui/. */
export function FileButton({ label, disabled, onOpen }: FileButtonProps) {
  const t = useTexts();
  const input = useRef<HTMLInputElement>(null);
  const [wrong, setWrong] = useState<string>();

  async function open(file: File) {
    try {
      setWrong(await onOpen(new Uint8Array(await file.arrayBuffer())));
    } catch {
      setWrong(t.pemInput.failed);
    }
  }

  return (
    <div>
      <Button
        label={label}
        size="small"
        disabled={disabled}
        onPress={() => {
          input.current?.click();
        }}
      />
      <input
        ref={input}
        type="file"
        hidden
        aria-label={label}
        onChange={(event) => {
          const [file] = event.target.files ?? [];
          if (file !== undefined) void open(file);
          // So that the same one can be opened again.
          event.target.value = "";
        }}
      />
      {wrong !== undefined && (
        <p role="alert" className={field.error}>
          <Icon name="danger" />
          {wrong}
        </p>
      )}
    </div>
  );
}
