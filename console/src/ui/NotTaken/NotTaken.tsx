import { useSearchParams } from "react-router";

import { visible } from "#lib/visible";

import { Alert } from "../Alert/Alert";
import { useTexts } from "../texts";

export interface NotTakenProps {
  /** What each parameter of the address may be: one of some, or what says whether it can be. The rest is of somebody else. */
  takes: Readonly<Record<string, readonly string[] | ((value: string) => boolean)>>;
}

/** That something in the address is not what the page takes, which is as if it were not there. Nothing, if all is. */
export function NotTaken({ takes }: NotTakenProps) {
  const t = useTexts();
  const [address] = useSearchParams();
  const wrong = Object.entries(takes).flatMap(([name, may]) =>
    address
      .getAll(name)
      .filter(
        (value) => value !== "" && !(typeof may === "function" ? may(value) : may.includes(value)),
      )
      .map((value) => `${name}=${visible(value)}`),
  );
  if (wrong.length === 0) return null;
  return <Alert tone="warning" title={t.notTaken(wrong.join(", "))} announce />;
}
