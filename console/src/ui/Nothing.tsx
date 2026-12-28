import { useTexts } from "./texts";
import { VisuallyHidden } from "./VisuallyHidden";

/** What there is none of, which the server gives as `null`. Table, KeyValueList and the lists of a form put it. Only for ui/. */
export function Nothing() {
  const t = useTexts();
  return (
    <>
      <span aria-hidden>—</span>
      <VisuallyHidden>{t.nothing}</VisuallyHidden>
    </>
  );
}
