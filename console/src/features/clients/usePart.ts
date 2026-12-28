import { useSearchParams } from "react-router";

/** Which tab of a screen is seen. It is in the address, so that it is there after a reload and can be sent to somebody. */
export function usePart<Part extends string>(parts: readonly [Part, ...Part[]]) {
  const [address, setAddress] = useSearchParams();
  const part = parts.find((it) => it === address.get("part")) ?? parts[0];
  const choose = (next: Part) => {
    setAddress((now) => {
      now.set("part", next);
      return now;
    });
  };
  return [part, choose] as const;
}
